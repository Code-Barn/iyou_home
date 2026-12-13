/*
 * Copyright (C) 2026 David Byers dba Byers Brands
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

use futures_util::{SinkExt, StreamExt};
use serde_json;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tauri::{AppHandle, Emitter, Manager};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server::{
    ErrorResponse as WsErrorResponse, Request as WsRequest, Response as WsResponse,
};
use tokio_tungstenite::tungstenite::http::{HeaderValue as WsHeaderValue, StatusCode as WsStatusCode};
use tokio_tungstenite::tungstenite::Message;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;

use crate::certs::{resolve_tls_assets, ReadBuffered};

use crate::WsState;

/// Upper bound on keys per RESOLVE_PEER_ALIASES frame (harvesting guard).
const MAX_RESOLVE_KEYS: usize = 256;

/// Public view of a stored persona profile exposed over the bridge. Deliberately
/// excludes `credentials` (which may contain raw W3C payloads) and any private
/// key material — only identity metadata crosses the wire.
#[derive(serde::Serialize)]
pub struct PublicPersonaSummary {
    pub profile_id: String,
    pub profile_name: String,
    /// Alias for `profile_name`, provided for `bridge_client.js` compatibility.
    pub name: String,
    pub did: String,
    pub derivation_index: u32,
    pub nostr_pubkey_hex: String,
    pub level: u8,
    pub active: bool,
}

impl From<&crate::vault::Profile> for PublicPersonaSummary {
    fn from(p: &crate::vault::Profile) -> Self {
        PublicPersonaSummary {
            profile_id: p.profile_id.clone(),
            profile_name: p.profile_name.clone(),
            name: p.profile_name.clone(),
            did: p.did.clone(),
            derivation_index: p.derivation_index,
            nostr_pubkey_hex: p.nostr_pubkey_hex.clone(),
            level: p.level,
            active: p.active,
        }
    }
}

/// Level 0 Air-Gap Invariant: profiles at derivation_index 0, level 0, or
/// flagged system-reserved are never exposed over the external bridge.
fn is_bridge_protected(profile: &crate::vault::Profile) -> bool {
    profile.derivation_index == 0 || profile.level == 0 || profile.is_system_reserved || profile.level >= 3
}

/// Enumerate public summaries for every bridge-exposable persona (L1 and L2+).
pub fn public_persona_summaries(vault: &crate::vault::VaultStore) -> Vec<PublicPersonaSummary> {
    vault
        .profiles
        .iter()
        .filter(|p| !is_bridge_protected(p))
        .map(PublicPersonaSummary::from)
        .collect()
}

/// Resolve the profile targeted by a `set_active_profile`-style frame, supporting
/// both `profile_id` and `did` matching.
fn resolve_target_profile<'a>(
    vault: &'a crate::vault::VaultStore,
    profile_id: &str,
    did: &str,
) -> Option<&'a crate::vault::Profile> {
    if !profile_id.is_empty() {
        vault.profiles.iter().find(|p| p.profile_id == profile_id)
    } else if !did.is_empty() {
        vault.profiles.iter().find(|p| p.did == did)
    } else {
        None
    }
}

fn pipe_or_queue(app: &AppHandle, msg_json: serde_json::Value) {
    let state = app.state::<WsState>();
    let serialized = msg_json.to_string();
    let popup = state.popup_active.lock().unwrap();
    if *popup {
        state.pending_messages.lock().unwrap().push(serialized);
        println!("!!! CHALLENGE QUEUED — Popup already active !!!");
        return;
    }
    drop(popup);
    let pipe = state.challenge_channel.lock().unwrap();
    if let Some(channel) = pipe.as_ref() {
        let _ = channel.send(serialized);
        println!("!!! CHALLENGE PIPED TO REACT !!!");
    } else {
        state.pending_messages.lock().unwrap().push(serialized);
        println!("!!! CHALLENGE QUEUED — React pipe not registered yet !!!");
    }
}

/// Best-effort fan-out of a `profile_sync` frame to every active Port 9001
/// client (every open satellite tab), per RFC-006 §6.3. The requester is one
/// of the registered clients, so this also serves as its echo/ack. Dead
/// connections are pruned on send failure.
pub(crate) fn broadcast_profile_sync(app: &AppHandle, payload: &serde_json::Value) {
    let state = app.state::<WsState>();
    let serialized = payload.to_string();
    let mut clients = state.broadcast_clients.lock().unwrap();
    clients.retain(|(_conn_id, sender)| {
        sender.send(Message::Text(serialized.clone().into())).is_ok()
    });
}

/// Fail-closed access evaluation for external bridge frames. Returns the
/// denial reason when the request must not proceed. A vault that cannot be
/// loaded blocks ALL signing traffic — never fail open.
fn bridge_access_denial_reason(app: &AppHandle, profile_id: &str) -> Option<String> {
    let vault = match crate::vault::load_vault(app) {
        Ok(v) => v,
        Err(_) => {
            return Some("Access denied: Vault unavailable or uninitialized".to_string());
        }
    };

    // Empty/omitted profile_id resolves to the public persona downstream.
    if profile_id.is_empty() {
        return None;
    }

    if vault.dependents.iter().any(|d| d.dependent_id == profile_id) {
        return Some(
            "Access denied: Dependent identity is air-gapped from external signing".to_string(),
        );
    }

    if vault.roles.iter().any(|r| r.role_id == profile_id) {
        return Some(
            "Access denied: Level 3 Role identity is air-gapped from external signing".to_string(),
        );
    }

    if vault.businesses.iter().any(|b| b.business_id == profile_id) {
        return Some(
            "Access denied: Level 4 Business identity requires merchant bridge authorization".to_string(),
        );
    }

    match vault.get_profile_by_id(profile_id) {
        Some(p) if p.is_anchor() || p.is_system_reserved || p.level >= 3 => Some(
            "Access denied: Level 0 identity is air-gapped from external signing".to_string(),
        ),
        _ => None,
    }
}

fn is_websocket_upgrade_request(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data);
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() || !lines[0].starts_with("GET") {
        return false;
    }
    let lowercase_headers: Vec<String> = lines.iter().map(|l| l.trim().to_lowercase()).collect();

    let has_upgrade = lowercase_headers.iter().any(|l| l.starts_with("upgrade:"));
    let has_connection_upgrade = lowercase_headers
        .iter()
        .any(|l| l.starts_with("connection:") && l.contains("upgrade"));
    let has_ws_key = lowercase_headers
        .iter()
        .any(|l| l.starts_with("sec-websocket-key:"));

    has_upgrade && has_connection_upgrade && has_ws_key
}

fn bind_loopback_v4(port: u16) -> std::io::Result<TcpListener> {
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(unix)]
    sock.set_reuse_address(true)?;
    sock.bind(&SockAddr::from(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)))?;
    sock.listen(128)?;
    sock.set_nonblocking(true)?;
    let std_listener: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_listener)
}

fn bind_loopback_v6(port: u16) -> std::io::Result<TcpListener> {
    let sock = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    // Enforce IPV6_V6ONLY so [::1] never accepts IPv4-mapped traffic or collides with 127.0.0.1.
    sock.set_only_v6(true)?;
    #[cfg(unix)]
    sock.set_reuse_address(true)?;
    sock.bind(&SockAddr::from(SocketAddrV6::new(
        Ipv6Addr::LOCALHOST,
        port,
        0,
        0,
    )))?;
    sock.listen(128)?;
    sock.set_nonblocking(true)?;
    let std_listener: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_listener)
}

/// Bind explicit dual-loopback TCP listeners (`127.0.0.1:<port>` and `[::1]:<port>` with
/// `IPV6_V6ONLY`) without ever binding wildcard `0.0.0.0` or `[::]` interfaces.
///
/// If the host OS has IPv6 loopback disabled, logs a warning and degrades cleanly to IPv4-only.
pub fn bind_dual_loopback(port: u16) -> std::io::Result<(TcpListener, Option<TcpListener>)> {
    let listener_v4 = bind_loopback_v4(port)?;
    let target_v6_port = if port == 0 {
        listener_v4.local_addr()?.port()
    } else {
        port
    };

    let listener_v6 = match bind_loopback_v6(target_v6_port) {
        Ok(v6) => Some(v6),
        Err(e) if port == 0 && e.kind() == std::io::ErrorKind::AddrInUse => {
            match bind_loopback_v6(0) {
                Ok(v6) => Some(v6),
                Err(e2) => {
                    eprintln!(
                        "[WARN] IPv6 loopback [::1] unavailable ({}); continuing on 127.0.0.1:{} only",
                        e2, target_v6_port
                    );
                    None
                }
            }
        }
        Err(e) => {
            eprintln!(
                "[WARN] IPv6 loopback [::1]:{} unavailable ({}); continuing on 127.0.0.1:{} only",
                target_v6_port, e, target_v6_port
            );
            None
        }
    };

    Ok((listener_v4, listener_v6))
}

/// Concurrently accept the next incoming TCP connection on either `127.0.0.1` or `[::1]`.
///
/// Cancellation-safe because `TcpListener::accept` is cancellation-safe.
pub async fn accept_dual_loopback(
    listener_v4: &TcpListener,
    listener_v6: Option<&TcpListener>,
) -> std::io::Result<(TcpStream, SocketAddr)> {
    match listener_v6 {
        Some(v6) => {
            tokio::select! {
                res = listener_v4.accept() => res,
                res = v6.accept() => res,
            }
        }
        None => listener_v4.accept().await,
    }
}

fn is_valid_port(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().map(|p| p > 0).unwrap_or(false)
}

fn is_valid_subdomain_prefix(prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    prefix.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn split_authority_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b' ' | b'\t' | b'\r' | b'\n'))
    {
        return None;
    }
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        let host = &authority[..=close];
        let rest = &authority[close + 1..];
        if rest.is_empty() {
            return Some((host, None));
        }
        let port = rest.strip_prefix(':')?;
        if is_valid_port(port) {
            Some((host, Some(port)))
        } else {
            None
        }
    } else if let Some((host, port)) = authority.split_once(':') {
        if host.is_empty() || !is_valid_port(port) {
            return None;
        }
        Some((host, Some(port)))
    } else {
        Some((authority, None))
    }
}

fn normalize_origin(raw: &str, strip_trailing_slash: bool) -> Option<String> {
    let mut s = raw.trim();
    if strip_trailing_slash {
        s = s.trim_end_matches('/');
    }
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let (scheme, authority) = lower.split_once("://")?;
    if !matches!(scheme, "https" | "http" | "tauri") {
        return None;
    }
    let (host, port) = split_authority_host_port(authority)?;
    match port {
        Some(p) => Some(format!("{}://{}:{}", scheme, host, p)),
        None => Some(format!("{}://{}", scheme, host)),
    }
}

pub fn is_allowed_origin(origin: &str) -> bool {
    let origin_clean = origin.trim();
    if origin_clean.is_empty() {
        return false;
    }
    let lower = origin_clean.to_ascii_lowercase();
    let (scheme, authority) = match lower.split_once("://") {
        Some(parts) => parts,
        None => return false,
    };
    let (host, port) = match split_authority_host_port(authority) {
        Some(parts) => parts,
        None => return false,
    };

    match scheme {
        "tauri" => host == "localhost" && port.is_none(),
        "https" => {
            if host == "tauri.localhost" && port.is_none() {
                return true;
            }
            if host == "iyou.me" {
                return true;
            }
            if let Some(prefix) = host.strip_suffix(".iyou.me") {
                if is_valid_subdomain_prefix(prefix) {
                    return true;
                }
            }
            host == "localhost" || host == "127.0.0.1" || host == "[::1]"
        }
        "http" => host == "localhost" || host == "127.0.0.1" || host == "[::1]",
        _ => false,
    }
}

pub fn is_allowed_origin_with_custom(origin: &str, custom_origin: Option<&str>) -> bool {
    if is_allowed_origin(origin) {
        return true;
    }
    let Some(custom_raw) = custom_origin else {
        return false;
    };
    let Some(normalized_origin) = normalize_origin(origin, false) else {
        return false;
    };
    let Some(normalized_custom) = normalize_origin(custom_raw, true) else {
        return false;
    };
    normalized_origin == normalized_custom
}

/// Build an HTTP `OPTIONS` (PNA preflight) response strictly enforcing the origin allowlist.
/// Returns `(status_code, raw_http_response)`. Disallowed or missing origins receive `403 Forbidden`
/// with zero `Access-Control-Allow-Origin` or `Access-Control-Allow-Private-Network` headers.
pub fn build_http_preflight_response(
    http_request: &str,
    custom_origin: Option<&str>,
) -> (u16, String) {
    let origin = extract_header(http_request, "origin");
    match origin {
        Some(ref o) if is_allowed_origin_with_custom(o, custom_origin) => {
            let response = format!(
                "HTTP/1.1 200 OK\r\n\
Access-Control-Allow-Origin: {}\r\n\
Vary: Origin\r\n\
Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
Access-Control-Allow-Headers: *\r\n\
Access-Control-Allow-Private-Network: true\r\n\
Content-Length: 0\r\n\
Connection: keep-alive\r\n\r\n",
                o.trim()
            );
            (200, response)
        }
        _ => (
            403,
            "HTTP/1.1 403 Forbidden\r\n\
Content-Type: text/plain\r\n\
Content-Length: 16\r\n\
Connection: close\r\n\r\n\
Origin forbidden"
                .to_string(),
        ),
    }
}

/// Build an HTTP fallback probe response strictly enforcing the origin allowlist.
/// Disallowed or missing origins receive `403 Forbidden` with zero CORS/PNA headers.
pub fn build_http_probe_response(
    http_request: &str,
    custom_origin: Option<&str>,
) -> (u16, String) {
    let origin = extract_header(http_request, "origin");
    match origin {
        Some(ref o) if is_allowed_origin_with_custom(o, custom_origin) => {
            let response = format!(
                "HTTP/1.1 200 OK\r\n\
Access-Control-Allow-Origin: {}\r\n\
Vary: Origin\r\n\
Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
Access-Control-Allow-Headers: *\r\n\
Access-Control-Allow-Private-Network: true\r\n\
Content-Type: text/plain\r\n\
Content-Length: 2\r\n\
Connection: close\r\n\r\nOK",
                o.trim()
            );
            (200, response)
        }
        _ => (
            403,
            "HTTP/1.1 403 Forbidden\r\n\
Content-Type: text/plain\r\n\
Content-Length: 16\r\n\
Connection: close\r\n\r\n\
Origin forbidden"
                .to_string(),
        ),
    }
}

/// Validate the WebSocket upgrade `Origin` header before completing the 101 handshake,
/// returning both the upgraded `WsResponse` and the verified `Origin` string.
/// Rejects missing or non-allowlisted origins with HTTP `403 Forbidden`.
pub fn validate_ws_upgrade_origin_capturing(
    req: &WsRequest,
    mut res: WsResponse,
    custom_origin: Option<&str>,
) -> Result<(WsResponse, String), WsErrorResponse> {
    let origin_header = req
        .headers()
        .get("Origin")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);

    let allowed_origin = match origin_header {
        Some(o) if is_allowed_origin_with_custom(o, custom_origin) => o.to_string(),
        _ => {
            let mut err_res = WsErrorResponse::new(Some("Origin forbidden".to_string()));
            *err_res.status_mut() = WsStatusCode::FORBIDDEN;
            return Err(err_res);
        }
    };

    if let Ok(val) = WsHeaderValue::from_str(&allowed_origin) {
        res.headers_mut().insert("Access-Control-Allow-Origin", val);
    }
    res.headers_mut()
        .insert("Vary", WsHeaderValue::from_static("Origin"));
    res.headers_mut().insert(
        "Access-Control-Allow-Methods",
        WsHeaderValue::from_static("GET, POST, OPTIONS"),
    );
    res.headers_mut().insert(
        "Access-Control-Allow-Headers",
        WsHeaderValue::from_static("*"),
    );
    res.headers_mut().insert(
        "Access-Control-Allow-Private-Network",
        WsHeaderValue::from_static("true"),
    );
    Ok((res, allowed_origin))
}

/// Validate the WebSocket upgrade `Origin` header before completing the 101 handshake.
/// Rejects missing or non-allowlisted origins with HTTP `403 Forbidden`.
pub fn validate_ws_upgrade_origin(
    req: &WsRequest,
    res: WsResponse,
    custom_origin: Option<&str>,
) -> Result<WsResponse, WsErrorResponse> {
    validate_ws_upgrade_origin_capturing(req, res, custom_origin).map(|(r, _)| r)
}

fn extract_header(http_request: &str, header_name: &str) -> Option<String> {
    let target = format!("{}:", header_name.to_lowercase());
    for line in http_request.lines() {
        let trimmed = line.trim();
        if trimmed.to_lowercase().starts_with(&target) {
            if let Some((_, val)) = trimmed.split_once(':') {
                return Some(val.trim().to_string());
            }
        }
    }
    None
}

/// Remove a disconnected connection from the client_senders and client_origins
/// maps, and only clear response_sender if there are no remaining live connections.
pub fn unregister_client(ws_state: &WsState, conn_id: u64) {
    let mut clients = ws_state.client_senders.lock().unwrap();
    clients.remove(&conn_id);
    ws_state.client_origins.lock().unwrap().remove(&conn_id);
    if clients.is_empty() {
        *ws_state.response_sender.lock().unwrap() = None;
    } else if let Some(last_sender) = clients.values().next() {
        *ws_state.response_sender.lock().unwrap() = Some(last_sender.clone());
    }
}

fn evaluate_connection_policy(
    app: &AppHandle,
    conn_id: u64,
    target_profile: &crate::vault::Profile,
    request: &crate::grace::SigningRequestKind<'_>,
) -> crate::grace::PolicyDecision {
    let locked = crate::enclave_is_locked(app);
    let prefs = crate::load_preferences(app);
    let grace_remaining = app
        .try_state::<crate::ServiceState>()
        .and_then(|s| crate::grace::active_grace_remaining_secs(&s.grace_session));
    let verified_origin = app
        .try_state::<WsState>()
        .and_then(|ws| ws.client_origins.lock().ok().and_then(|m| m.get(&conn_id).cloned()));

    crate::grace::evaluate_signing_policy(
        locked,
        prefs.signing_grace_period_minutes,
        grace_remaining,
        verified_origin.as_deref(),
        target_profile,
        request,
    )
}

fn emit_auto_signed_event(
    app: &AppHandle,
    origin: &str,
    action: &str,
    profile_id: &str,
    did: &str,
) {
    let (auto_sign_count, grace_remaining_secs) = app
        .try_state::<crate::ServiceState>()
        .and_then(|s| crate::grace::record_grace_auto_sign(&s.grace_session))
        .unwrap_or((0, 0));
    let _ = app.emit(
        "enclave://auto-signed",
        serde_json::json!({
            "origin": origin,
            "action": action,
            "profile_id": profile_id,
            "did": did,
            "auto_sign_count": auto_sign_count,
            "grace_remaining_secs": grace_remaining_secs,
        }),
    );
    crate::emit_enclave_status_changed(app);
}

fn extract_req_id(json: &serde_json::Value) -> Option<String> {
    json.get("req_id")
        .and_then(|v| v.as_str())
        .or_else(|| json.get("id").and_then(|v| v.as_str()))
        .map(String::from)
}

fn resolve_bridge_signing_profile(
    vault: &crate::vault::VaultStore,
    profile_id: &str,
) -> Result<crate::vault::Profile, String> {
    if !profile_id.is_empty() {
        vault
            .get_profile_by_id(profile_id)
            .cloned()
            .ok_or_else(|| format!("Profile not found: '{}'", profile_id))
    } else {
        crate::vault::get_active_profile(vault)
            .or_else(|_| {
                vault
                    .public_persona()
                    .cloned()
                    .ok_or_else(|| "No eligible signing persona found in vault".to_string())
            })
    }
}

async fn handle_ws_connection<S>(stream: S, app_handle: AppHandle)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let custom_origin = crate::load_preferences(&app_handle).custom_origin;
    let captured_origin: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let captured_origin_cb = captured_origin.clone();
    let cors_callback = move |req: &WsRequest, res: WsResponse| {
        println!("DEBUG: Handshake callback triggered");
        println!("DEBUG: Request method: {:?}", req.method());
        let (ws_res, verified_origin) =
            validate_ws_upgrade_origin_capturing(req, res, custom_origin.as_deref())?;
        if let Ok(mut slot) = captured_origin_cb.lock() {
            *slot = Some(verified_origin);
        }
        Ok(ws_res)
    };

    let ws_stream = match accept_hdr_async(stream, cors_callback).await {
        Ok(ws) => {
            println!("DEBUG: WebSocket Upgrade Complete");
            ws
        }
        Err(e) => {
            eprintln!("WebSocket handshake failed: {}", e);
            return;
        }
    };

    let conn_origin = captured_origin
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_default();

    let (response_tx, response_rx) = mpsc::unbounded_channel::<Message>();

    let conn_id;
    {
        let ws_state = app_handle.state::<WsState>();
        conn_id = ws_state
            .next_conn_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *ws_state.response_sender.lock().unwrap() = Some(response_tx.clone());
        ws_state
            .client_senders
            .lock()
            .unwrap()
            .insert(conn_id, response_tx.clone());
        ws_state
            .client_origins
            .lock()
            .unwrap()
            .insert(conn_id, conn_origin.clone());

        // Register this connection in the `profile_sync` broadcast fan-out
        // registry (RFC-006 §6.3). Every open satellite tab joins here; the
        // monotonic id lets the forwarder task prune exactly this entry on
        // teardown without requiring channel equality.
        ws_state
            .broadcast_clients
            .lock()
            .unwrap()
            .push((conn_id, response_tx.clone()));
    }

    let (mut ws_sender, mut ws_receiver) = ws_stream.split();

    let app_clone = app_handle.clone();
    tokio::spawn(async move {
        println!("DEBUG: Forwarder Task started");
        let mut heartbeat = tokio::time::interval(std::time::Duration::from_secs(10));
        tokio::pin!(response_rx);
        loop {
            tokio::select! {
                msg = response_rx.recv() => {
                    let msg = match msg {
                        Some(msg) => msg,
                        None => {
                            println!("DEBUG: Forwarder exit — response_rx channel closed (all senders dropped)");
                            break;
                        }
                    };
                    println!("Sending response over WebSocket: {:?}", msg);
                    let is_critical_frame = match &msg {
                        Message::Text(t) => {
                            t.contains("\"signed_event\"")
                                || t.contains("\"profile_sync\"")
                                || t.contains("\"signature\"")
                                || t.contains("\"OMNI_SIGN_RESPONSE\"")
                                || t.contains("\"OFFLINE_CHALLENGE_RESPONSE\"")
                                || t.contains("\"OFFLINE_ASSERTION\"")
                        }
                        _ => false,
                    };
                    if let Err(e) = ws_sender.send(msg).await {
                        eprintln!("DEBUG: Forwarder exit — ws_sender.send failed: {}", e);
                        break;
                    }
                    if let Err(e) = ws_sender.flush().await {
                        eprintln!("DEBUG: Forwarder exit — ws_sender.flush failed: {}", e);
                        break;
                    }
                    if is_critical_frame {
                        // Explicitly flush outgoing frames over the TLS stream before closing any frame cycle
                        let _ = ws_sender.flush().await;
                        tokio::task::yield_now().await;
                    }
                }
                _ = heartbeat.tick() => {
                    if let Err(e) = ws_sender.send(Message::Ping(vec![])).await {
                        eprintln!("DEBUG: Forwarder exit — heartbeat ping failed: {}", e);
                        break;
                    }
                    let _ = ws_sender.flush().await;
                }
            }
        }
        // Drain any pending messages before closing the forwarder
        while let Ok(msg) = response_rx.try_recv() {
            println!("Flushing pending message before forwarder exit: {:?}", msg);
            let _ = ws_sender.send(msg).await;
            let _ = ws_sender.flush().await;
        }
        // Force TLS & TCP buffer flush before clearing sender
        let _ = ws_sender.flush().await;
        // Add a generous buffer for the OS kernel to hand off the bytes
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let ws_state = app_clone.state::<WsState>();
        unregister_client(&ws_state, conn_id);
        ws_state
            .broadcast_clients
            .lock()
            .unwrap()
            .retain(|(candidate, _)| *candidate != conn_id);
        println!("DEBUG: Forwarder Task Exited — conn {} cleaned up", conn_id);
    });

    while let Some(Ok(msg)) = ws_receiver.next().await {
        if msg.is_text() {
            let text = msg.to_text().unwrap().to_string();
            println!("Received Message: {:?}", text);
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
                println!("DEBUG: Received JSON: {}", json);

                if json["type"] == "ping" {
                    println!("DEBUG: Ping received, sending pong via response_tx");
                    let _ = response_tx.send(Message::Text("{\"type\":\"pong\"}".into()));
                    continue;
                } else if json["type"] == "ENCLAVE_DIAGNOSTIC_QUERY"
                    || json["type"] == "DIAGNOSTIC_PROBE"
                    || json["type"] == "get_diagnostics"
                {
                    println!("DEBUG: ENCLAVE_DIAGNOSTIC_QUERY request received");
                    let diag = build_enclave_diagnostics(&app_handle);
                    let _ = response_tx.send(Message::Text(diag.to_string().into()));
                    continue;
                } else if json["type"] == "get_profile" {
                    println!("DEBUG: get_profile request received");
                    match crate::vault::load_vault(&app_handle) {
                        Ok(vault) => {
                            // Un-scoped sync only ever exposes the public
                            // persona (Level 1). The Level 0 anchor is
                            // air-gapped from external bridge callers, and the
                            // projection strips credentials + imported keys.
                            let response = match vault.public_persona() {
                                Some(profile) => serde_json::json!({
                                    "type": "profile_sync",
                                    "profile": crate::vault::PublicProfileProjection::from(profile)
                                }),
                                None => serde_json::json!({
                                    "type": "error",
                                    "message": "No public persona found in vault"
                                }),
                            };
                            let _ = response_tx.send(Message::Text(response.to_string().into()));
                        }
                        Err(e) => {
                            eprintln!("DEBUG: get_profile failed to load vault: {}", e);
                            let _ = response_tx.send(Message::Text(
                                serde_json::json!({
                                    "type": "error",
                                    "message": format!("Failed to load vault: {}", e)
                                }).to_string().into()
                            ));
                        }
                    }
                    continue;
                } else if json["type"] == "set_profile_metadata"
                    || json["type"] == "SET_PROFILE_METADATA"
                {
                    println!("DEBUG: SET_PROFILE_METADATA received");
                    let profile_id = json
                        .get("profile_id")
                        .and_then(|v| if v.is_null() { None } else { v.as_str() })
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let handle = json
                        .get("handle")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let display_name = json
                        .get("display_name")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let avatar_url = json
                        .get("avatar_url")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let banner_url = json
                        .get("banner_url")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let bio = json
                        .get("bio")
                        .and_then(|v| v.as_str())
                        .map(String::from);

                    // Enclave lock gate: metadata mutation is a scoped write —
                    // fail closed while the app-lock screen is active.
                    if crate::enclave_is_locked(&app_handle) {
                        println!("DEBUG: Rejected SET_PROFILE_METADATA — enclave locked");
                        crate::focus_main_window(&app_handle);
                        let _ = response_tx.send(Message::Text(
                            crate::enclave_locked_error().to_string().into(),
                        ));
                        continue;
                    }

                    match crate::vault::load_vault(&app_handle) {
                        Ok(mut vault) => {
                            // Missing/empty/"primary" → active L1 Public
                            // Persona; explicit ids must resolve.
                            let target =
                                match crate::vault::resolve_metadata_target(&vault, &profile_id) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        let _ = response_tx.send(Message::Text(
                                            serde_json::json!({
                                                "type": "error",
                                                "code": "ERR_PROFILE_NOT_FOUND",
                                                "message": e
                                            })
                                            .to_string()
                                            .into(),
                                        ));
                                        continue;
                                    }
                                };
                            let target_id = target.profile_id.clone();

                            let updated = match crate::vault::update_profile_metadata(
                                &mut vault,
                                &target_id,
                                handle,
                                display_name,
                                avatar_url,
                                banner_url,
                                bio,
                            ) {
                                Ok(p) => p,
                                Err(e) => {
                                    // Fail-closed policy errors (air-gap,
                                    // invalid handle) never mutate the vault.
                                    let code = if e.contains("ERR_AIR_GAP_VIOLATION") {
                                        "ERR_AIR_GAP_VIOLATION"
                                    } else if e.contains("ERR_INVALID_HANDLE") {
                                        "ERR_INVALID_HANDLE"
                                    } else {
                                        "ERR_INVALID_FRAME"
                                    };
                                    let _ = response_tx.send(Message::Text(
                                        serde_json::json!({
                                            "type": "error",
                                            "code": code,
                                            "message": e
                                        })
                                        .to_string()
                                        .into(),
                                    ));
                                    continue;
                                }
                            };

                            // Atomic persistence: staging file + rename. The
                            // vault is only written after every validation
                            // gate above has passed.
                            if let Err(e) = crate::vault::save_vault(&app_handle, &vault) {
                                eprintln!(
                                    "DEBUG: SET_PROFILE_METADATA failed to persist vault: {}",
                                    e
                                );
                                let _ = response_tx.send(Message::Text(
                                    serde_json::json!({
                                        "type": "error",
                                        "message": format!("Failed to persist vault: {}", e)
                                    })
                                    .to_string()
                                    .into(),
                                ));
                                continue;
                            }

                            // Broadcast to every satellite (requester included,
                            // which doubles as the echo/ack per RFC-006 §6.1)
                            // and surface the change to the iyou_home UI.
                            let sync_payload = serde_json::json!({
                                "type": "profile_sync",
                                "profile": crate::vault::PublicProfileProjection::from(&updated)
                            });
                            broadcast_profile_sync(&app_handle, &sync_payload);
                            let _ = app_handle.emit("profile://changed", &updated);
                            crate::pairing_transport::spawn_manifest_sync(app_handle.clone());
                        }
                        Err(e) => {
                            eprintln!("DEBUG: SET_PROFILE_METADATA failed to load vault: {}", e);
                            let _ = response_tx.send(Message::Text(
                                serde_json::json!({
                                    "type": "error",
                                    "message": format!("Failed to load vault: {}", e)
                                })
                                .to_string()
                                .into(),
                            ));
                        }
                    }
                    continue;
                } else if json["type"] == "SIGN_HANDLE_CLAIM"
                    || json["type"] == "sign_handle_claim"
                {
                    println!("DEBUG: SIGN_HANDLE_CLAIM received");

                    // Enclave lock gate: signing handle claims requires unlocked enclave.
                    if crate::enclave_is_locked(&app_handle) {
                        println!("DEBUG: Rejected SIGN_HANDLE_CLAIM — enclave locked");
                        crate::focus_main_window(&app_handle);
                        let _ = response_tx.send(Message::Text(
                            crate::enclave_locked_error().to_string().into(),
                        ));
                        continue;
                    }

                    let req_id = extract_req_id(&json);
                    match crate::vault::load_vault(&app_handle) {
                        Ok(vault) => {
                            let requested_did = json
                                .get("did")
                                .and_then(|v| if v.is_null() { None } else { v.as_str() })
                                .unwrap_or("")
                                .trim()
                                .to_string();
                            let requested_profile_id = json
                                .get("profile_id")
                                .and_then(|v| if v.is_null() { None } else { v.as_str() })
                                .unwrap_or("")
                                .trim()
                                .to_string();
                            let raw_handle = json
                                .get("handle")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();

                            let target_res = if !requested_did.is_empty() {
                                vault
                                    .profiles
                                    .iter()
                                    .find(|p| p.did == requested_did)
                                    .cloned()
                                    .ok_or_else(|| {
                                        serde_json::json!({
                                            "type": "error",
                                            "code": "ERR_PROFILE_NOT_FOUND",
                                            "message": format!("ERR_PROFILE_NOT_FOUND: No persona matching DID '{}'", requested_did)
                                        })
                                    })
                            } else {
                                crate::vault::resolve_metadata_target(&vault, &requested_profile_id)
                                    .map_err(|e| {
                                        serde_json::json!({
                                            "type": "error",
                                            "code": "ERR_PROFILE_NOT_FOUND",
                                            "message": e
                                        })
                                    })
                            };

                            let target = match target_res {
                                Ok(p) => p,
                                Err(err_json) => {
                                    let _ = response_tx.send(Message::Text(err_json.to_string().into()));
                                    continue;
                                }
                            };

                            match evaluate_connection_policy(
                                &app_handle,
                                conn_id,
                                &target,
                                &crate::grace::SigningRequestKind::SignHandleClaim,
                            ) {
                                crate::grace::PolicyDecision::AutoApprove => {
                                    match handle_sign_handle_claim(&vault, &json) {
                                        Ok(mut resp) => {
                                            if let Some(ref rid) = req_id {
                                                resp["req_id"] = serde_json::Value::String(rid.clone());
                                            }
                                            emit_auto_signed_event(
                                                &app_handle,
                                                &conn_origin,
                                                "SIGN_HANDLE_CLAIM",
                                                &target.profile_id,
                                                &target.did,
                                            );
                                            let _ = response_tx
                                                .send(Message::Text(resp.to_string().into()));
                                        }
                                        Err(err_json) => {
                                            let _ = response_tx
                                                .send(Message::Text(err_json.to_string().into()));
                                        }
                                    }
                                }
                                crate::grace::PolicyDecision::RequireExplicitConfirmation { reason } => {
                                    // Validate handle format before prompting user.
                                    if let Err(err_json) = handle_sign_handle_claim(&vault, &json) {
                                        let _ = response_tx
                                            .send(Message::Text(err_json.to_string().into()));
                                        continue;
                                    }
                                    let app = app_handle.clone();
                                    let origin_str = conn_origin.clone();
                                    let pid = target.profile_id.clone();
                                    let did_out = target.did.clone();
                                    tokio::spawn(async move {
                                        crate::focus_main_window(&app);
                                        pipe_or_queue(
                                            &app,
                                            serde_json::json!({
                                                "__type__": "SIGN_HANDLE_CLAIM",
                                                "did": did_out,
                                                "handle": raw_handle,
                                                "profile_id": pid,
                                                "conn_id": conn_id,
                                                "req_id": req_id,
                                                "origin": origin_str,
                                                "confirmation_reason": reason
                                            }),
                                        );
                                    });
                                }
                                crate::grace::PolicyDecision::Deny { code, reason } => {
                                    let _ = response_tx.send(Message::Text(
                                        serde_json::json!({
                                            "type": "error",
                                            "code": code,
                                            "message": reason
                                        })
                                        .to_string()
                                        .into(),
                                    ));
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("DEBUG: SIGN_HANDLE_CLAIM failed to load vault: {}", e);
                            let _ = response_tx.send(Message::Text(
                                serde_json::json!({
                                    "type": "error",
                                    "code": "ERR_VAULT_UNAVAILABLE",
                                    "message": format!("Failed to load vault: {}", e)
                                })
                                .to_string()
                                .into(),
                            ));
                        }
                    }
                    continue;
                } else if json["type"] == "RESOLVE_PEER_ALIASES" {
                    println!("DEBUG: RESOLVE_PEER_ALIASES request received");
                    // Privacy safeguards: exact-match resolution only. The
                    // bridge never enumerates the contact book, responses
                    // carry solely nickname/badge for exact key hits, and
                    // query caps blunt brute-force harvesting.
                    match json.get("pubkeys").and_then(|v| v.as_array()) {
                        Some(keys) if !keys.is_empty() && keys.len() <= MAX_RESOLVE_KEYS => {
                            let queries: Vec<String> = keys
                                .iter()
                                .filter_map(|v| v.as_str())
                                .map(String::from)
                                .collect();
                            match crate::contacts::load_contact_store(&app_handle) {
                                Ok(store) => {
                                    let response =
                                        crate::contacts::resolution_json(&store, &queries);
                                    let _ = response_tx
                                        .send(Message::Text(response.to_string().into()));
                                }
                                Err(e) => {
                                    eprintln!("DEBUG: contact store failed to load: {}", e);
                                    let _ = response_tx.send(Message::Text(
                                        serde_json::json!({
                                            "type": "error",
                                            "message": format!("Failed to load contacts: {}", e)
                                        })
                                        .to_string()
                                        .into(),
                                    ));
                                }
                            }
                        }
                        Some(_) => {
                            // Oversized frame: reject outright (harvesting guard).
                            let _ = response_tx.send(Message::Text(
                                "{\"type\":\"error\",\"message\":\"too_many_pubkeys\"}".into(),
                            ));
                        }
                        None => {
                            let _ = response_tx.send(Message::Text(
                                "{\"type\":\"error\",\"message\":\"missing_or_invalid_pubkeys\"}"
                                    .into(),
                            ));
                        }
                    }
                    continue;
                } else if json["type"] == "list_profiles" || json["type"] == "LIST_PERSONAS" {
                    println!("DEBUG: list_profiles / LIST_PERSONAS request received");
                    match crate::vault::load_vault(&app_handle) {
                        Ok(vault) => {
                            let summaries = public_persona_summaries(&vault);
                            // `personas_list` is the type name the iyou_wun
                            // bridge_client.js recognizes; both `personas` and
                            // `profiles` keys are provided for compatibility.
                            let payload = serde_json::json!({
                                "type": "personas_list",
                                "personas": summaries,
                                "profiles": summaries,
                            });
                            let _ = response_tx.send(Message::Text(payload.to_string().into()));
                        }
                        Err(e) => {
                            eprintln!("DEBUG: list_profiles failed to load vault: {}", e);
                            let _ = response_tx.send(Message::Text(
                                serde_json::json!({
                                    "type": "error",
                                    "message": format!("Failed to load vault: {}", e)
                                }).to_string().into(),
                            ));
                        }
                    }
                    continue;
                } else if json["type"] == "set_active_profile"
                    || json["type"] == "SET_ACTIVE_PROFILE"
                    || json["type"] == "SET_ACTIVE_PERSONA"
                    || json["type"] == "switch_persona"
                {
                    println!("DEBUG: set_active_profile / SET_ACTIVE_PROFILE / switch_persona received");

                    // Enclave lock gate: persona switching mutates vault state and
                    // active signer — fail closed while locked.
                    if crate::enclave_is_locked(&app_handle) {
                        println!("DEBUG: Rejected set_active_profile — enclave locked");
                        crate::focus_main_window(&app_handle);
                        let _ = response_tx.send(Message::Text(
                            crate::enclave_locked_error().to_string().into(),
                        ));
                        continue;
                    }

                    let profile_id = json
                        .get("profile_id")
                        .and_then(|v| if v.is_null() { None } else { v.as_str() })
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let did = json
                        .get("did")
                        .and_then(|v| if v.is_null() { None } else { v.as_str() })
                        .unwrap_or("")
                        .trim()
                        .to_string();

                    if profile_id.is_empty() && did.is_empty() {
                        let _ = response_tx.send(Message::Text(
                            "{\"type\":\"error\",\"message\":\"missing_profile_id_or_did\"}".into(),
                        ));
                        continue;
                    }

                    // Fail-open to clean errors (never panic) if the vault cannot load.
                    let mut vault = match crate::vault::load_vault(&app_handle) {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!("DEBUG: set_active_profile failed to load vault: {}", e);
                            let _ = response_tx.send(Message::Text(
                                serde_json::json!({
                                    "type": "error",
                                    "message": format!("Failed to load vault: {}", e)
                                }).to_string().into(),
                            ));
                            continue;
                        }
                    };

                    // Level 0 Air-Gap Invariant: never activate the anchor or any
                    // system-reserved identity over the bridge.
                    if let Some(target) = resolve_target_profile(&vault, &profile_id, &did) {
                        if is_bridge_protected(target) {
                            let _ = response_tx.send(Message::Text(
                                "{\"type\":\"error\",\"message\":\"Access denied: Level 0 identity is air-gapped from external activation\"}".into(),
                            ));
                            continue;
                        }
                    } else {
                        let _ = response_tx.send(Message::Text(
                            serde_json::json!({
                                "type": "error",
                                "message": format!(
                                    "Profile not found: profile_id='{}' did='{}'",
                                    profile_id, did
                                )
                            }).to_string().into(),
                        ));
                        continue;
                    }

                    let active_profile = match crate::vault::activate_persona(&mut vault, &profile_id) {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("DEBUG: set_active_profile activation failed: {}", e);
                            let _ = response_tx.send(Message::Text(
                                serde_json::json!({
                                    "type": "error",
                                    "message": e
                                }).to_string().into(),
                            ));
                            continue;
                        }
                    };

                    if let Err(e) = crate::vault::save_vault(&app_handle, &vault) {
                        eprintln!("DEBUG: set_active_profile failed to persist vault: {}", e);
                        let _ = response_tx.send(Message::Text(
                            serde_json::json!({
                                "type": "error",
                                "message": format!("Failed to persist vault: {}", e)
                            }).to_string().into(),
                        ));
                        continue;
                    }

                    // Update in-memory active DID and preferences.
                    if let Some(service_state) = app_handle.try_state::<crate::ServiceState>() {
                        let mut active = service_state.active_did.lock().unwrap();
                        *active = Some(active_profile.did.clone());
                    }
                    let mut prefs = crate::load_preferences(&app_handle);
                    prefs.active_profile_id = active_profile.profile_id.clone();
                    prefs.active_sovereign_did = None;
                    let _ = crate::save_preferences(&app_handle, &prefs);
                    let _ = app_handle.emit("profile://changed", &active_profile);

                    // Re-anchor open satellite sessions (RFC-006 §9): fan the
                    // newly active persona out to every Port 9001 client,
                    // including the requester (echo/ack). The projection
                    // carries RFC-006 metadata fields and never private keys.
                    let sync_payload = serde_json::json!({
                        "type": "profile_sync",
                        "profile": crate::vault::PublicProfileProjection::from(&active_profile)
                    });
                    broadcast_profile_sync(&app_handle, &sync_payload);
                    continue;
                }

                if json["type"] == "OFFLINE_CHALLENGE_VERIFY"
                    || json["action"] == "OFFLINE_CHALLENGE_VERIFY"
                {
                    if crate::enclave_is_locked(&app_handle) {
                        println!("DEBUG: Rejected OFFLINE_CHALLENGE_VERIFY — enclave locked");
                        crate::focus_main_window(&app_handle);
                        let _ = response_tx.send(Message::Text(
                            crate::enclave_locked_error().to_string().into(),
                        ));
                        continue;
                    }

                    let req_id = extract_req_id(&json);
                    let req_profile_id = json
                        .get("profile_id")
                        .and_then(|v| if v.is_null() { None } else { v.as_str() })
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    match crate::vault::load_vault(&app_handle) {
                        Ok(vault) => {
                            // Pre-validate challenge, audience, and target persona air-gap.
                            let target_profile = if req_profile_id.is_empty() {
                                vault
                                    .profiles
                                    .iter()
                                    .find(|p| p.level == 1 && p.profile_id == crate::vault::DEFAULT_PERSONA_PROFILE_ID)
                                    .or_else(|| vault.profiles.iter().find(|p| p.level == 1 && p.derivation_index >= 1))
                                    .or_else(|| vault.profiles.iter().find(|p| p.level == 1))
                                    .or_else(|| vault.public_persona())
                                    .cloned()
                            } else {
                                vault.get_profile_by_id(&req_profile_id).cloned()
                            };

                            let challenge_str = json
                                .get("challenge")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let audience_str = json
                                .get("audience")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();

                            // Let handle_offline_challenge_verify reject malformed/air-gapped requests immediately.
                            let Some(target) = target_profile else {
                                let err = handle_offline_challenge_verify(&vault, &json)
                                    .err()
                                    .unwrap_or_else(|| {
                                        serde_json::json!({
                                            "type": "error",
                                            "code": "ERR_PROFILE_NOT_FOUND",
                                            "message": "Target persona not found"
                                        })
                                    });
                                let _ = response_tx.send(Message::Text(err.to_string().into()));
                                continue;
                            };

                            if challenge_str.trim().is_empty()
                                || challenge_str.chars().count() < 16
                                || audience_str.trim().is_empty()
                            {
                                let err = handle_offline_challenge_verify(&vault, &json)
                                    .err()
                                    .unwrap_or_else(|| {
                                        serde_json::json!({
                                            "type": "error",
                                            "code": "ERR_INVALID_CHALLENGE",
                                            "message": "Invalid offline challenge or audience"
                                        })
                                    });
                                let _ = response_tx.send(Message::Text(err.to_string().into()));
                                continue;
                            }

                            match evaluate_connection_policy(
                                &app_handle,
                                conn_id,
                                &target,
                                &crate::grace::SigningRequestKind::OfflineChallengeVerify {
                                    ttl_secs: crate::grace::MAX_OFFLINE_CHALLENGE_TTL_SECS,
                                },
                            ) {
                                crate::grace::PolicyDecision::AutoApprove => {
                                    let mut resp = match handle_offline_challenge_verify(&vault, &json) {
                                        Ok(assertion) => {
                                            emit_auto_signed_event(
                                                &app_handle,
                                                &conn_origin,
                                                "OFFLINE_CHALLENGE_VERIFY",
                                                &target.profile_id,
                                                &target.did,
                                            );
                                            assertion
                                        }
                                        Err(err) => err,
                                    };
                                    if let Some(ref rid) = req_id {
                                        resp["req_id"] = serde_json::Value::String(rid.clone());
                                    }
                                    let _ = response_tx.send(Message::Text(resp.to_string().into()));
                                }
                                crate::grace::PolicyDecision::RequireExplicitConfirmation { reason } => {
                                    let app = app_handle.clone();
                                    let origin_str = conn_origin.clone();
                                    let pid = target.profile_id.clone();
                                    tokio::spawn(async move {
                                        crate::focus_main_window(&app);
                                        pipe_or_queue(
                                            &app,
                                            serde_json::json!({
                                                "__type__": "OFFLINE_CHALLENGE_VERIFY",
                                                "challenge": challenge_str,
                                                "audience": audience_str,
                                                "profile_id": pid,
                                                "conn_id": conn_id,
                                                "req_id": req_id,
                                                "origin": origin_str,
                                                "confirmation_reason": reason
                                            }),
                                        );
                                    });
                                }
                                crate::grace::PolicyDecision::Deny { code, reason } => {
                                    let _ = response_tx.send(Message::Text(
                                        serde_json::json!({
                                            "type": "error",
                                            "code": code,
                                            "message": reason
                                        })
                                        .to_string()
                                        .into(),
                                    ));
                                }
                            }
                        }
                        Err(e) => {
                            let _ = response_tx.send(Message::Text(
                                serde_json::json!({
                                    "type": "error",
                                    "code": "ERR_VAULT_UNAVAILABLE",
                                    "message": format!("Failed to load vault: {}", e)
                                })
                                .to_string()
                                .into(),
                            ));
                        }
                    }
                    continue;
                }

                let raw_profile_id = json
                    .get("profile_id")
                    .and_then(|v| if v.is_null() { None } else { v.as_str() })
                    .unwrap_or("")
                    .trim();

                // Dynamic persona resolution: if profile_id is empty/omitted/null, resolve
                // to the currently active Vault profile (e.g. L2 DAD_BOD) rather than falling
                // back to L1 or erroring.
                let profile_id = if raw_profile_id.is_empty() {
                    crate::vault::load_vault(&app_handle)
                        .ok()
                        .and_then(|v| crate::vault::get_active_profile(&v).ok())
                        .map(|active_p| active_p.profile_id)
                        .unwrap_or_default()
                } else {
                    raw_profile_id.to_string()
                };

                // Enclave air-gap, fail-closed: external frames may never
                // target the Level 0 anchor, and an unloadable vault blocks
                // all signing traffic.
                if let Some(reason) = bridge_access_denial_reason(&app_handle, &profile_id) {
                    println!("DEBUG: Rejected bridge request: {}", reason);
                    let _ = response_tx.send(Message::Text(
                        serde_json::json!({
                            "type": "error",
                            "message": reason
                        })
                        .to_string()
                        .into(),
                    ));
                    continue;
                }

                // Enclave lock gate: while the app-lock / auto-lock screen is
                // active, every gated signing frame is aborted before any key
                // seed is loaded or signing event emitted. Informational
                // frames (ping, get_profile, sync) are unaffected.
                let is_sign_raw = json["action"] == "sign_raw" || json["type"] == "sign_raw";
                let is_sign = json["action"] == "sign" || json["type"] == "sign" || is_sign_raw;
                let is_signing_frame = is_sign
                    || json["type"] == "sign_event"
                    || json["action"] == "sign_event"
                    || json["type"] == "sign_credential"
                    || json["type"] == "POLY_CREDENTIAL_REQUEST"
                    || json["type"] == "POLLY_CREDENTIAL_REQUEST"
                    || json["type"] == "OMNI_SIGN_REQUEST"
                    || json["type"] == "OFFLINE_CHALLENGE_VERIFY"
                    || json["action"] == "OFFLINE_CHALLENGE_VERIFY";
                if is_signing_frame && crate::enclave_is_locked(&app_handle) {
                    println!("DEBUG: Rejected bridge signing request — enclave locked");
                    crate::focus_main_window(&app_handle);
                    let _ = response_tx.send(Message::Text(
                        crate::enclave_locked_error().to_string().into(),
                    ));
                    continue;
                }

                if json["type"] == "DERIVE_EPHEMERAL_BURNER" {
                    if crate::enclave_is_locked(&app_handle) {
                        println!("DEBUG: Rejected DERIVE_EPHEMERAL_BURNER — enclave locked");
                        crate::focus_main_window(&app_handle);
                        let _ = response_tx.send(Message::Text(
                            crate::enclave_locked_error().to_string().into(),
                        ));
                        continue;
                    }
                    let challenge = json["challenge"].as_str().map(|s| s.to_string());
                    let app_handle_clone = app_handle.clone();
                    let response_tx_clone = response_tx.clone();
                    tokio::spawn(async move {
                        match crate::vault::load_vault(&app_handle_clone) {
                            Ok(mut vault) => {
                                let ctx = challenge.unwrap_or_default();
                                match crate::vault::create_ephemeral_burner(&mut vault, &ctx) {
                                    Ok(burner) => {
                                        if let Err(e) = crate::vault::save_vault(&app_handle_clone, &vault) {
                                            eprintln!("DERIVE_EPHEMERAL_BURNER failed to persist: {}", e);
                                            let _ = response_tx_clone.send(Message::Text(
                                                serde_json::json!({
                                                    "type": "error",
                                                    "message": format!("Failed to persist vault: {}", e)
                                                })
                                                .to_string()
                                                .into(),
                                            ));
                                            return;
                                        }
                                        let payload = serde_json::json!({
                                            "type": "ephemeral_burner_derived",
                                            "profile": {
                                                "profile_id": burner.profile_id,
                                                "did": burner.did,
                                                "derivation_index": burner.derivation_index,
                                                "nostr_pubkey_hex": burner.nostr_pubkey_hex,
                                                "level": 2
                                            }
                                        });
                                        let _ = response_tx_clone.send(Message::Text(payload.to_string().into()));
                                    }
                                    Err(e) => {
                                        eprintln!("DERIVE_EPHEMERAL_BURNER failed: {}", e);
                                        let _ = response_tx_clone.send(Message::Text(
                                            serde_json::json!({
                                                "type": "error",
                                                "message": e
                                            })
                                            .to_string()
                                            .into(),
                                        ));
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("DERIVE_EPHEMERAL_BURNER failed to load vault: {}", e);
                                let _ = response_tx_clone.send(Message::Text(
                                    serde_json::json!({
                                        "type": "error",
                                        "message": format!("Failed to load vault: {}", e)
                                    })
                                    .to_string()
                                    .into(),
                                ));
                            }
                        }
                    });
                    continue;
                }

                if is_sign && (json["challenge"].is_string() || json["data"].is_string() || json["message"].is_string()) {
                    let challenge = json["challenge"]
                        .as_str()
                        .or_else(|| json["data"].as_str())
                        .or_else(|| json["message"].as_str())
                        .unwrap()
                        .to_string();
                    let req_id = extract_req_id(&json);
                    println!("Triggering Signature for Challenge/Data: {}", challenge);
                    println!("DEBUG: Signing with Ed25519 (OIDC/VP compliant) for profile '{}'", profile_id);

                    let decision = crate::vault::load_vault(&app_handle)
                        .map_err(|e| e.to_string())
                        .and_then(|v| resolve_bridge_signing_profile(&v, &profile_id))
                        .map(|target| {
                            let d = evaluate_connection_policy(
                                &app_handle,
                                conn_id,
                                &target,
                                &crate::grace::SigningRequestKind::SignChallenge {
                                    challenge: &challenge,
                                },
                            );
                            (target, d)
                        });

                    match decision {
                        Ok((target, crate::grace::PolicyDecision::AutoApprove)) => {
                            let app = app_handle.clone();
                            let tx = response_tx.clone();
                            let origin_str = conn_origin.clone();
                            let pid = target.profile_id.clone();
                            tokio::spawn(async move {
                                match crate::resolve_profile_keypair(&app, Some(pid.clone()))
                                    .and_then(|(sk, did)| {
                                        let vp_str = crate::sign_challenge_with_keypair(&sk, &did, &challenge)?;
                                        let vp_val: serde_json::Value = serde_json::from_str(&vp_str)
                                            .map_err(|e| format!("Failed to parse signed VP: {}", e))?;
                                        Ok((did, vp_val))
                                    }) {
                                    Ok((did, vp_val)) => {
                                        let mut response = serde_json::json!({
                                            "type": "signature",
                                            "vp": vp_val
                                        });
                                        if let Some(ref rid) = req_id {
                                            response["req_id"] = serde_json::Value::String(rid.clone());
                                        }
                                        emit_auto_signed_event(&app, &origin_str, "sign", &pid, &did);
                                        let _ = tx.send(Message::Text(response.to_string().into()));
                                    }
                                    Err(e) => {
                                        let _ = tx.send(Message::Text(
                                            serde_json::json!({
                                                "type": "error",
                                                "message": e
                                            })
                                            .to_string()
                                            .into(),
                                        ));
                                    }
                                }
                            });
                        }
                        Ok((_target, crate::grace::PolicyDecision::RequireExplicitConfirmation { reason })) => {
                            let app_handle = app_handle.clone();
                            let origin_str = conn_origin.clone();
                            tokio::spawn(async move {
                                crate::focus_main_window(&app_handle);
                                pipe_or_queue(
                                    &app_handle,
                                    serde_json::json!({
                                        "__type__": "sign",
                                        "challenge": challenge,
                                        "profile_id": profile_id,
                                        "conn_id": conn_id,
                                        "req_id": req_id,
                                        "origin": origin_str,
                                        "confirmation_reason": reason
                                    }),
                                );
                            });
                        }
                        Ok((_target, crate::grace::PolicyDecision::Deny { code, reason })) => {
                            let _ = response_tx.send(Message::Text(
                                serde_json::json!({
                                    "type": "error",
                                    "code": code,
                                    "message": reason
                                })
                                .to_string()
                                .into(),
                            ));
                        }
                        Err(e) => {
                            let _ = response_tx.send(Message::Text(
                                serde_json::json!({
                                    "type": "error",
                                    "message": e
                                })
                                .to_string()
                                .into(),
                            ));
                        }
                    }
                } else if json["type"] == "sign_event" || json["action"] == "sign_event" {
                    if json["event"].is_object() {
                        let mut event = json["event"].clone();
                        let req_id = extract_req_id(&json);
                        let event_kind = event["kind"].as_i64().unwrap_or(-1);
                        println!("Triggering Nostr Event signing for profile '{}' (kind {})", profile_id, event_kind);
                        println!("DEBUG: Signing Nostr event via secp256k1 Schnorr (NIP-01 standard)");

                        let decision = crate::vault::load_vault(&app_handle)
                            .map_err(|e| e.to_string())
                            .and_then(|v| resolve_bridge_signing_profile(&v, &profile_id))
                            .map(|target| {
                                let d = evaluate_connection_policy(
                                    &app_handle,
                                    conn_id,
                                    &target,
                                    &crate::grace::SigningRequestKind::NostrEvent {
                                        kind: event_kind,
                                    },
                                );
                                (target, d)
                            });

                        match decision {
                            Ok((target, crate::grace::PolicyDecision::AutoApprove)) => {
                                let app = app_handle.clone();
                                let tx = response_tx.clone();
                                let origin_str = conn_origin.clone();
                                let pid = target.profile_id.clone();
                                let did = target.did.clone();
                                tokio::spawn(async move {
                                    match crate::sign_event_with_vault_for_profile(&app, &mut event, Some(&pid)) {
                                        Ok(_event_id) => {
                                            let mut response = serde_json::json!({
                                                "type": "signed_event",
                                                "event": event
                                            });
                                            if let Some(ref rid) = req_id {
                                                response["req_id"] = serde_json::Value::String(rid.clone());
                                            }
                                            emit_auto_signed_event(&app, &origin_str, "sign_event", &pid, &did);
                                            let _ = tx.send(Message::Text(response.to_string().into()));
                                        }
                                        Err(e) => {
                                            let code = if e.contains("ERR_AIR_GAP_VIOLATION") {
                                                "ERR_AIR_GAP_VIOLATION"
                                            } else if e.contains("ERR_PROFILE_PUBKEY_MISMATCH") {
                                                "ERR_PROFILE_PUBKEY_MISMATCH"
                                            } else {
                                                "ERR_SIGNING_FAILED"
                                            };
                                            let _ = tx.send(Message::Text(
                                                serde_json::json!({
                                                    "type": "error",
                                                    "code": code,
                                                    "message": e
                                                })
                                                .to_string()
                                                .into(),
                                            ));
                                        }
                                    }
                                });
                            }
                            Ok((_target, crate::grace::PolicyDecision::RequireExplicitConfirmation { reason })) => {
                                let app_handle = app_handle.clone();
                                let origin_str = conn_origin.clone();
                                tokio::spawn(async move {
                                    crate::focus_main_window(&app_handle);
                                    pipe_or_queue(
                                        &app_handle,
                                        serde_json::json!({
                                            "__type__": "sign_event",
                                            "event": event,
                                            "profile_id": profile_id,
                                            "conn_id": conn_id,
                                            "req_id": req_id,
                                            "origin": origin_str,
                                            "confirmation_reason": reason
                                        }),
                                    );
                                });
                            }
                            Ok((_target, crate::grace::PolicyDecision::Deny { code, reason })) => {
                                let _ = response_tx.send(Message::Text(
                                    serde_json::json!({
                                        "type": "error",
                                        "code": code,
                                        "message": reason
                                    })
                                    .to_string()
                                    .into(),
                                ));
                            }
                            Err(e) => {
                                let _ = response_tx.send(Message::Text(
                                    serde_json::json!({
                                        "type": "error",
                                        "message": e
                                    })
                                    .to_string()
                                    .into(),
                                ));
                            }
                        }
                    } else {
                        println!("DEBUG: Received sign_event without event object: {}", text);
                    }
                } else if json["type"] == "sign_credential" {
                    if json["credential"].is_object() {
                        let credential = json["credential"].clone();
                        let req_id = extract_req_id(&json);
                        let holder_did = if json["holder_did"].is_string() {
                            json["holder_did"].as_str().unwrap().to_string()
                        } else {
                            let default_did = crate::vault::load_vault(&app_handle)
                                .ok()
                                .and_then(|v| crate::vault::get_active_profile(&v).ok())
                                .map(|p| p.did)
                                .unwrap_or_else(|| "did:vault:unknown".to_string());
                            println!(
                                "DEBUG: No holder_did in message, defaulting to active persona DID: {}",
                                default_did
                            );
                            default_did
                        };
                        println!("Triggering Credential signing for holder: {}", holder_did);
                        println!("DEBUG: Signing VC with Ed25519 (issuer key)");

                        let app_handle = app_handle.clone();
                        let origin_str = conn_origin.clone();
                        tokio::spawn(async move {
                            crate::focus_main_window(&app_handle);
                            pipe_or_queue(
                                &app_handle,
                                serde_json::json!({
                                    "__type__": "sign_credential",
                                    "credential": credential,
                                    "holder_did": holder_did,
                                    "profile_id": profile_id,
                                    "conn_id": conn_id,
                                    "req_id": req_id,
                                    "origin": origin_str,
                                    "confirmation_reason": "credential_issuance"
                                }),
                            );
                        });
                    } else {
                        println!(
                            "DEBUG: Received sign_credential without credential object: {}",
                            text
                        );
                    }
                } else if json["type"] == "POLY_CREDENTIAL_REQUEST"
                    || json["type"] == "POLLY_CREDENTIAL_REQUEST"
                {
                    let required_type = json["required_credential_type"]
                        .as_str()
                        .unwrap_or("")
                        .to_string();
                    let challenge = json["challenge"]
                        .as_str()
                        .unwrap_or("")
                        .to_string();
                    let req_id = extract_req_id(&json);
                    if required_type.is_empty() || challenge.is_empty() {
                        println!("DEBUG: POLY_CREDENTIAL_REQUEST missing required_credential_type or challenge");
                        let _ = response_tx.send(Message::Text(
                            "{\"status\":\"error\",\"reason\":\"missing_required_fields\"}".into(),
                        ));
                        continue;
                    }
                    println!("Triggering Credential Presentation for type: {}", required_type);
                    let app_handle = app_handle.clone();
                    let origin_str = conn_origin.clone();
                    tokio::spawn(async move {
                        crate::focus_main_window(&app_handle);
                        pipe_or_queue(
                            &app_handle,
                            serde_json::json!({
                                "__type__": "POLY_CREDENTIAL_REQUEST",
                                "required_credential_type": required_type,
                                "challenge": challenge,
                                "profile_id": profile_id,
                                "conn_id": conn_id,
                                "req_id": req_id,
                                "origin": origin_str,
                                "confirmation_reason": "credential_presentation"
                            }),
                        );
                    });
                } else if json["type"] == "OMNI_SIGN_REQUEST" {
                    handle_omni_sign_request(json, &app_handle, &response_tx, conn_id, &conn_origin).await;
                } else if json["type"] == "SYNC_TO_HOME_REQUEST" {
                    // Sync-to-Home: batch-ingest Nostr events and mirror blobs
                    let events = json["events"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default();
                    let blob_hashes = json["blob_hashes"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default();
                    let source_blossom_url = json["source_blossom_url"]
                        .as_str()
                        .unwrap_or("https://cdn.iyou.me")
                        .to_string();

                    // Resolve paths from AppHandle
                    let app_data = match app_handle.path().app_local_data_dir() {
                        Ok(p) => p,
                        Err(e) => {
                            let _ = response_tx.send(Message::Text(
                                serde_json::json!({
                                    "type": "error",
                                    "message": format!("Sync failed: {}", e)
                                }).to_string().into(),
                            ));
                            continue;
                        }
                    };

                    // 1. Ingest Nostr events into local SQLite
                    let db_path = app_data.join("nostr_events.db");
                    let mut events_ingested = 0usize;
                    if !events.is_empty() {
                        match rusqlite::Connection::open(&db_path) {
                            Ok(conn) => {
                                let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
                                match crate::nostr_relay::ingest_batch_events(&events, &db) {
                                    Ok(n) => events_ingested = n,
                                    Err(e) => eprintln!("Sync: event ingestion failed: {}", e),
                                }
                            }
                            Err(e) => eprintln!("Sync: failed to open nostr db: {}", e),
                        }
                    }

                    // 2. Mirror blobs from upstream Blossom
                    let blobs_dir = app_data.join("blobs");
                    let _ = std::fs::create_dir_all(&blobs_dir);
                    let mut blobs_mirrored = 0usize;
                    for hash_val in &blob_hashes {
                        if let Some(hash) = hash_val.as_str() {
                            if let Ok(true) = crate::blossom::mirror_blob_from_remote(
                                hash,
                                &source_blossom_url,
                                &blobs_dir,
                            ).await {
                                blobs_mirrored += 1;
                            }
                        }
                    }

                    // 3. Update last_synced_at timestamp
                    let now = chrono::Utc::now().timestamp() as u64;
                    {
                        let mut prefs = crate::load_preferences(&app_handle);
                        prefs.last_synced_at = now;
                        let _ = crate::save_preferences(&app_handle, &prefs);
                    }

                    let _ = response_tx.send(Message::Text(
                        serde_json::json!({
                            "type": "sync_to_home_completed",
                            "events_ingested": events_ingested,
                            "blobs_mirrored": blobs_mirrored,
                            "last_synced_at": now
                        }).to_string().into(),
                    ));
                } else {
                    println!("DEBUG: Received unknown JSON structure: {}", text);
                }
            }
        } else if msg.is_pong() {
            println!("Heartbeat Pong received");
        } else if msg.is_close() {
            println!("DEBUG: WebSocket Close frame received from peer");
            break;
        }
    }
    println!("DEBUG: WebSocket Read Loop Exited");

    // Allow in-flight responses and popup unmounting frame cycles to flush cleanly over TLS
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let ws_state = app_handle.state::<WsState>();
    unregister_client(&ws_state, conn_id);
}

async fn handle_connection<S>(mut stream: S, app_handle: AppHandle)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    loop {
        let mut head = vec![0u8; 4096];
        let n = match stream.read(&mut head).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };

        let data = &head[..n];

        if data.starts_with(b"OPTIONS") {
            println!("OPTIONS pre-flight received (TLS)");
            let text = String::from_utf8_lossy(data);
            let custom_origin = crate::load_preferences(&app_handle).custom_origin;
            let (status, response) =
                build_http_preflight_response(&text, custom_origin.as_deref());

            if let Err(e) = stream.write_all(response.as_bytes()).await {
                eprintln!("Failed to write OPTIONS response: {}", e);
                return;
            }
            if let Err(e) = stream.flush().await {
                eprintln!("Failed to flush OPTIONS response: {}", e);
                return;
            }

            if status != 200 {
                return;
            }

            let connection_hdr = extract_header(&text, "connection");
            if connection_hdr
                .as_deref()
                .map(|c| c.eq_ignore_ascii_case("close"))
                .unwrap_or(false)
            {
                return;
            }
            // Keep connection alive for subsequent requests (e.g. WebSocket handshake)
        } else if is_websocket_upgrade_request(data) {
            let buffered = ReadBuffered::new(stream, head[..n].to_vec());
            handle_ws_connection(buffered, app_handle).await;
            return;
        } else {
            // General HTTP fallback (probe / diagnostics)
            let text = String::from_utf8_lossy(data);
            let custom_origin = crate::load_preferences(&app_handle).custom_origin;
            let (_status, response) = build_http_probe_response(&text, custom_origin.as_deref());
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.flush().await;
            return;
        }
    }
}

async fn listen_on_port(port: u16, app: AppHandle) {
    // SEC-002: TLS assets resolve strictly at runtime from the app data dir
    // (or fall back to an ephemeral local authority). No compile-time keys.
    let cert_dir = match app.path().app_local_data_dir() {
        Ok(dir) => dir.join("certs"),
        Err(e) => {
            eprintln!(
                "Signature Bridge cannot resolve cert directory (fail-closed, NOT started): {}",
                e
            );
            return;
        }
    };
    let (certs, key) = match resolve_tls_assets(&cert_dir) {
        Ok(assets) => assets,
        Err(e) => {
            eprintln!("Signature Bridge TLS failure (fail-closed, NOT started): {}", e);
            return;
        }
    };

    let config = match ServerConfig::builder_with_provider(Arc::new(tokio_rustls::rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())
        .and_then(|b| b.with_no_client_auth().with_single_cert(certs, key).map_err(|e| e.to_string()))
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Signature Bridge TLS config rejected (fail-closed): {}", e);
            return;
        }
    };

    let acceptor = TlsAcceptor::from(Arc::new(config));

    let (listener_v4, listener_v6) = match bind_dual_loopback(port) {
        Ok((v4, Some(v6))) => {
            println!(
                "Signature Bridge listening on wss://home.iyou.me:{} (dual-loopback 127.0.0.1:{} + [::1]:{})",
                port, port, port
            );
            (v4, Some(v6))
        }
        Ok((v4, None)) => {
            println!(
                "Signature Bridge listening on wss://home.iyou.me:{} (IPv4 loopback 127.0.0.1:{})",
                port, port
            );
            (v4, None)
        }
        Err(e) => {
            eprintln!(
                "[WARN] Signature Bridge failed to bind loopback on port {}: {}. Bridge will not be available.",
                port, e
            );
            return;
        }
    };

    loop {
        match accept_dual_loopback(&listener_v4, listener_v6.as_ref()).await {
            Ok((stream, peer)) => {
                println!("TCP Connection received from: {:?}", peer);
                let acceptor = acceptor.clone();
                let app_handle = app.clone();
                tokio::spawn(async move {
                    match acceptor.accept(stream).await {
                        Ok(tls_stream) => {
                            handle_connection(tls_stream, app_handle).await;
                        }
                        Err(e) => {
                            eprintln!("TLS handshake failed from {:?}: {}", peer, e);
                        }
                    }
                });
            }
            Err(e) => {
                eprintln!("Signature Bridge accept error: {}", e);
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_omni_sign_request(
    json: serde_json::Value,
    app_handle: &AppHandle,
    response_tx: &mpsc::UnboundedSender<Message>,
    conn_id: u64,
    conn_origin: &str,
) {
    if crate::enclave_is_locked(app_handle) {
        println!("DEBUG: Rejected OMNI_SIGN_REQUEST — enclave locked");
        crate::focus_main_window(app_handle);
        let _ = response_tx.send(Message::Text(
            crate::enclave_locked_error().to_string().into(),
        ));
        return;
    }

    let protocol = json["protocol"].as_str().unwrap_or("");
    // Accept both canonical POLY_V2 and legacy POLLY_V2 spellings; the
    // response always echoes the protocol the caller used.
    if protocol != "POLY_V2" && protocol != "POLLY_V2" {
        println!("OMNI_SIGN_REQUEST rejected: unknown protocol '{}'", protocol);
        let _ = response_tx.send(Message::Text(
            "{\"status\":\"error\",\"reason\":\"unsupported_protocol\"}".into(),
        ));
        return;
    }

    let payload = match json.get("payload").and_then(|p| p.as_object()) {
        Some(p) => p,
        None => {
            let _ = response_tx.send(Message::Text(
                "{\"status\":\"error\",\"reason\":\"missing_payload\"}".into(),
            ));
            return;
        }
    };

    if payload.get("poll_id").and_then(|v| v.as_str()).is_none()
        || payload.get("option_id").and_then(|v| v.as_str()).is_none()
        || payload.get("timestamp").and_then(|v| v.as_i64()).is_none()
    {
        let _ = response_tx.send(Message::Text(
            "{\"status\":\"error\",\"reason\":\"invalid_ballot_payload\"}".into(),
        ));
        return;
    }

    let payload_value = serde_json::Value::Object(payload.clone());
    let profile_id = json
        .get("profile_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let req_id = extract_req_id(&json);
    let protocol_out = protocol.to_string();

    // Governance votes (POLY_V2 Kind 1112 ballots) ALWAYS require explicit
    // confirmation via WsSignPopup regardless of active grace session.
    let vault = match crate::vault::load_vault(app_handle) {
        Ok(v) => v,
        Err(e) => {
            let _ = response_tx.send(Message::Text(
                serde_json::json!({ "status": "error", "reason": e })
                    .to_string()
                    .into(),
            ));
            return;
        }
    };
    let target = match resolve_bridge_signing_profile(&vault, &profile_id) {
        Ok(p) => p,
        Err(e) => {
            let _ = response_tx.send(Message::Text(
                serde_json::json!({ "status": "error", "reason": e })
                    .to_string()
                    .into(),
            ));
            return;
        }
    };

    match evaluate_connection_policy(
        app_handle,
        conn_id,
        &target,
        &crate::grace::SigningRequestKind::OmniGovernanceBallot,
    ) {
        crate::grace::PolicyDecision::Deny { code, reason } => {
            let _ = response_tx.send(Message::Text(
                serde_json::json!({
                    "type": "error",
                    "code": code,
                    "message": reason
                })
                .to_string()
                .into(),
            ));
        }
        crate::grace::PolicyDecision::RequireExplicitConfirmation { .. }
        | crate::grace::PolicyDecision::AutoApprove => {
            let app = app_handle.clone();
            let origin_str = conn_origin.to_string();
            let pid = target.profile_id.clone();
            tokio::spawn(async move {
                crate::focus_main_window(&app);
                pipe_or_queue(
                    &app,
                    serde_json::json!({
                        "__type__": "OMNI_SIGN_REQUEST",
                        "protocol": protocol_out,
                        "payload": payload_value,
                        "profile_id": pid,
                        "conn_id": conn_id,
                        "req_id": req_id,
                        "origin": origin_str,
                        "confirmation_reason": "governance_vote"
                    }),
                );
            });
        }
    }
}

/// Handler for SEC-004 Central SPOF mitigation offline challenge verification (`OFFLINE_CHALLENGE_VERIFY`).
///
/// Per SEC-004 (docs/AUTH_FLOW_SPECIFICATION.md §18), when iyou_idp (https://iyou.me) is unreachable,
/// satellite apps can request an ephemeral (<= 300s TTL), audience-bound W3C Verifiable Presentation
/// directly from the user's local iyou_home bridge (wss://home.iyou.me:9001).
pub fn handle_offline_challenge_verify(
    vault: &crate::vault::VaultStore,
    json: &serde_json::Value,
) -> Result<serde_json::Value, serde_json::Value> {
    handle_offline_challenge_verify_at(vault, json, None)
}

pub fn handle_offline_challenge_verify_at(
    vault: &crate::vault::VaultStore,
    json: &serde_json::Value,
    fixed_time: Option<u64>,
) -> Result<serde_json::Value, serde_json::Value> {
    // 1. Validate challenge: non-empty, >= 16 chars
    let challenge = match json.get("challenge").and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() && s.chars().count() >= 16 => s.to_string(),
        _ => {
            return Err(serde_json::json!({
                "type": "error",
                "code": "ERR_INVALID_CHALLENGE",
                "message": "Challenge must be a non-empty string with at least 16 characters"
            }));
        }
    };

    // 2. Validate audience: non-empty
    let audience = match json.get("audience").and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() => s.to_string(),
        _ => {
            return Err(serde_json::json!({
                "type": "error",
                "code": "ERR_INVALID_AUDIENCE",
                "message": "Audience must be a non-empty string"
            }));
        }
    };

    // 3. Resolve target persona (L1 or L2; defaulting to Primary Identity L1; failing closed with ERR_AIR_GAP_VIOLATION if Level 0 is requested)
    let req_profile_id = json
        .get("profile_id")
        .and_then(|v| if v.is_null() { None } else { v.as_str() })
        .unwrap_or("")
        .trim();

    let target_profile = if req_profile_id.is_empty() {
        // Default to Primary Identity L1
        vault
            .profiles
            .iter()
            .find(|p| p.level == 1 && p.profile_id == crate::vault::DEFAULT_PERSONA_PROFILE_ID)
            .or_else(|| vault.profiles.iter().find(|p| p.level == 1 && p.derivation_index >= 1))
            .or_else(|| vault.profiles.iter().find(|p| p.level == 1))
            .or_else(|| vault.public_persona())
            .ok_or_else(|| {
                serde_json::json!({
                    "type": "error",
                    "code": "ERR_NO_PRIMARY_PERSONA",
                    "message": "No primary Level 1 persona found in vault"
                })
            })?
    } else {
        // Explicit profile requested
        if req_profile_id == crate::vault::ANCHOR_PROFILE_ID {
            return Err(serde_json::json!({
                "type": "error",
                "code": "ERR_AIR_GAP_VIOLATION",
                "message": "ERR_AIR_GAP_VIOLATION: Level 0 Anchor identity is air-gapped from offline challenge verification"
            }));
        }

        if vault.dependents.iter().any(|d| d.dependent_id == req_profile_id) {
            return Err(serde_json::json!({
                "type": "error",
                "code": "ERR_AIR_GAP_VIOLATION",
                "message": "ERR_AIR_GAP_VIOLATION: Dependent identity is air-gapped from offline challenge verification"
            }));
        }

        if vault.roles.iter().any(|r| r.role_id == req_profile_id) {
            return Err(serde_json::json!({
                "type": "error",
                "code": "ERR_AIR_GAP_VIOLATION",
                "message": "ERR_AIR_GAP_VIOLATION: Level 3 Role identity is air-gapped from offline challenge verification"
            }));
        }

        if vault.businesses.iter().any(|b| b.business_id == req_profile_id) {
            return Err(serde_json::json!({
                "type": "error",
                "code": "ERR_AIR_GAP_VIOLATION",
                "message": "ERR_AIR_GAP_VIOLATION: Level 4 Business identity requires merchant authorization"
            }));
        }

        let p = match vault.profiles.iter().find(|p| p.profile_id == req_profile_id) {
            Some(p) => p,
            None => {
                return Err(serde_json::json!({
                    "type": "error",
                    "code": "ERR_PROFILE_NOT_FOUND",
                    "message": format!("Profile not found: '{}'", req_profile_id)
                }));
            }
        };

        if p.level == 0 || p.derivation_index == 0 || p.is_anchor() || p.is_system_reserved {
            return Err(serde_json::json!({
                "type": "error",
                "code": "ERR_AIR_GAP_VIOLATION",
                "message": "ERR_AIR_GAP_VIOLATION: Level 0 identity is air-gapped from offline challenge verification"
            }));
        }

        if p.level != 1 && p.level != 2 {
            return Err(serde_json::json!({
                "type": "error",
                "code": "ERR_AIR_GAP_VIOLATION",
                "message": format!(
                    "ERR_AIR_GAP_VIOLATION: Profile level {} is not authorized for offline challenge verification",
                    p.level
                )
            }));
        }

        p
    };

    // Extra air-gap check on resolved profile
    if target_profile.level == 0 || target_profile.derivation_index == 0 || target_profile.is_anchor() {
        return Err(serde_json::json!({
            "type": "error",
            "code": "ERR_AIR_GAP_VIOLATION",
            "message": "ERR_AIR_GAP_VIOLATION: Resolved profile is Level 0"
        }));
    }

    // 4. Resolve keypair
    let kp = match crate::vault::get_profile_keypair(vault, &target_profile.profile_id) {
        Ok(k) => k,
        Err(e) => {
            return Err(serde_json::json!({
                "type": "error",
                "code": "ERR_KEY_DERIVATION_FAILED",
                "message": format!("Failed to derive keypair: {}", e)
            }));
        }
    };

    // 5. Timestamps: issued_at = now, expires_at = issued_at + 300
    let issued_at = match fixed_time {
        Some(t) => t,
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| {
                serde_json::json!({
                    "type": "error",
                    "code": "ERR_INTERNAL_CLOCK",
                    "message": format!("System clock error: {}", e)
                })
            })?
            .as_secs(),
    };
    let expires_at = issued_at + 300;

    // 6. Construct canonical W3C Verifiable Presentation
    let presentation = serde_json::json!({
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type": ["VerifiablePresentation"],
        "holder": kp.did,
        "issuer": kp.did,
        "challenge": challenge,
        "audience": audience,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "verifiableCredential": []
    });

    let key_b58 = bs58::encode(kp.signing_key.to_bytes()).into_string();
    let signed_vp_str = match did_rust::issue_vc(&presentation.to_string(), &kp.did, &key_b58) {
        Ok(s) => s,
        Err(e) => {
            return Err(serde_json::json!({
                "type": "error",
                "code": "ERR_SIGNING_FAILED",
                "message": format!("Failed to sign presentation: {}", e)
            }));
        }
    };

    let vp_val: serde_json::Value = match serde_json::from_str(&signed_vp_str) {
        Ok(v) => v,
        Err(e) => {
            return Err(serde_json::json!({
                "type": "error",
                "code": "ERR_SERIALIZATION_FAILED",
                "message": format!("Failed to parse signed presentation JSON: {}", e)
            }));
        }
    };

    // 7. Return offline assertion response per AUTH_FLOW_SPECIFICATION.md §18.2
    //    with backward-compatible `vp` alias alongside `verifiablePresentation`.
    Ok(serde_json::json!({
        "type": "OFFLINE_CHALLENGE_RESPONSE",
        "verifiablePresentation": vp_val,
        "vp": vp_val,
        "expires_at": expires_at
    }))
}

/// Pure handler for `SIGN_HANDLE_CLAIM` (`RFC-006` v1.3.0 §6.6.1).
///
/// Resolves the target non-L0 persona matching `did` (or `profile_id` / active public
/// persona if `did` is omitted), rejects Level 0 anchors with `ERR_AIR_GAP_VIOLATION`
/// and unknown targets with `ERR_PROFILE_NOT_FOUND`, normalizes `handle`, derives
/// DNS-safe `nip05`, and signs `iyou-handle-claim/v1:<did>:<handle>:<nip05>` with
/// the persona's Ed25519 key.
pub(crate) fn handle_sign_handle_claim(
    vault: &crate::vault::VaultStore,
    json: &serde_json::Value,
) -> Result<serde_json::Value, serde_json::Value> {
    let requested_did = json
        .get("did")
        .and_then(|v| if v.is_null() { None } else { v.as_str() })
        .unwrap_or("")
        .trim();
    let requested_profile_id = json
        .get("profile_id")
        .and_then(|v| if v.is_null() { None } else { v.as_str() })
        .unwrap_or("")
        .trim();
    let raw_handle = json
        .get("handle")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let target = if !requested_did.is_empty() {
        match vault.profiles.iter().find(|p| p.did == requested_did) {
            Some(p) => p.clone(),
            None => {
                return Err(serde_json::json!({
                    "type": "error",
                    "code": "ERR_PROFILE_NOT_FOUND",
                    "message": format!("ERR_PROFILE_NOT_FOUND: No persona matching DID '{}'", requested_did)
                }));
            }
        }
    } else {
        match crate::vault::resolve_metadata_target(vault, requested_profile_id) {
            Ok(p) => p,
            Err(e) => {
                return Err(serde_json::json!({
                    "type": "error",
                    "code": "ERR_PROFILE_NOT_FOUND",
                    "message": e
                }));
            }
        }
    };

    if target.level == 0
        || target.derivation_index == 0
        || target.is_system_reserved
        || target.is_anchor()
    {
        return Err(serde_json::json!({
            "type": "error",
            "code": "ERR_AIR_GAP_VIOLATION",
            "message": "ERR_AIR_GAP_VIOLATION: Level 0 identity is air-gapped from signing handle claims"
        }));
    }

    match crate::sign_handle_claim_in_vault(vault, &target.profile_id, raw_handle) {
        Ok(signed) => Ok(serde_json::json!({
            "type": "handle_claim_signed",
            "did": signed.did,
            "handle": signed.handle,
            "nip05": signed.nip05,
            "claim_signature": signed.claim_signature
        })),
        Err(e) => {
            let code = if e.contains("ERR_AIR_GAP_VIOLATION") {
                "ERR_AIR_GAP_VIOLATION"
            } else if e.contains("ERR_INVALID_HANDLE") {
                "ERR_INVALID_HANDLE"
            } else if e.contains("ERR_PROFILE_NOT_FOUND") {
                "ERR_PROFILE_NOT_FOUND"
            } else {
                "ERR_SIGNING_FAILED"
            };
            Err(serde_json::json!({
                "type": "error",
                "code": code,
                "message": e
            }))
        }
    }
}

pub async fn start_ws_server(app: AppHandle) {
    listen_on_port(9001, app).await;
}

/// Build enclave diagnostics for loopback diagnostic probing without exposing private keys.
pub fn build_enclave_diagnostics(app: &AppHandle) -> serde_json::Value {
    let now = chrono::Utc::now().timestamp() as u64;

    // 1. Key Custody
    let (key_custody_init, anchor_init, persona_init, active_did, profile_count, sovereign_count) =
        match crate::vault::load_vault(app) {
            Ok(v) => {
                let has_anchor = v.profiles.iter().any(|p| p.is_anchor());
                let has_persona = v.public_persona().is_some();
                let did = v
                    .public_persona()
                    .map(|p| p.did.clone())
                    .unwrap_or_default();
                let count = v.profiles.len();
                let sov_count = v.sovereign_identities.len();
                (has_anchor && has_persona, has_anchor, has_persona, did, count, sov_count)
            }
            Err(_) => (false, false, false, String::new(), 0, 0),
        };

    // 2. Local Services & App data dir
    let app_data = app.path().app_local_data_dir().ok();

    let (nostr_running, blossom_running, chat_running) =
        if let Some(state) = app.try_state::<crate::ServiceState>() {
            let services = state.services.lock().unwrap();
            (
                services.get("Nostr") == Some(&crate::ServiceStatus::Running),
                services.get("Blossom") == Some(&crate::ServiceStatus::Running),
                services.get("Chat") == Some(&crate::ServiceStatus::Running),
            )
        } else {
            (false, false, false)
        };

    let nostr_diag = if let Some(ref dir) = app_data {
        crate::nostr_relay::probe_relay_status(dir)
    } else {
        serde_json::json!({ "status": "unavailable", "port": 9003, "events_count": 0, "db_exists": false })
    };

    let blossom_diag = if let Some(ref dir) = app_data {
        crate::blossom::probe_blossom_status(&dir.join("blobs"))
    } else {
        serde_json::json!({ "status": "unavailable", "port": 9002, "blobs_count": 0, "storage_bytes": 0 })
    };

    // 3. Preferences & Relays & Backups
    let prefs = crate::load_preferences(app);
    let relay_mesh = prefs.relay_mesh.clone();
    let mesh_count = relay_mesh.len();
    let mesh_ready = mesh_count >= 3;

    let last_backup_at = prefs.last_backup_at;
    let is_fresh = last_backup_at > 0 && (now.saturating_sub(last_backup_at)) < (30 * 86400);
    let days_since_backup = if last_backup_at > 0 {
        Some((now.saturating_sub(last_backup_at)) / 86400)
    } else {
        None
    };

    let all_capabilities_met = key_custody_init
        && nostr_running
        && blossom_running
        && mesh_ready
        && is_fresh;

    serde_json::json!({
        "type": "ENCLAVE_DIAGNOSTIC_RESPONSE",
        "status": "ok",
        "timestamp": now,
        "key_custody": {
            "initialized": key_custody_init,
            "anchor_initialized": anchor_init,
            "public_persona_initialized": persona_init,
            "active_did": active_did,
            "profile_count": profile_count,
            "sovereign_identities_count": sovereign_count,
            "status": if key_custody_init { "active" } else { "uninitialized" }
        },
        "local_ingress_relay": {
            "service_name": "Nostr",
            "port": 9003,
            "running": nostr_running,
            "db_exists": nostr_diag["db_exists"].as_bool().unwrap_or(false),
            "events_count": nostr_diag["events_count"].as_u64().unwrap_or(0),
            "status": if nostr_running { "running" } else { "stopped" }
        },
        "local_media_server": {
            "service_name": "Blossom",
            "port": 9002,
            "protocol": "BUD-01",
            "running": blossom_running,
            "blobs_count": blossom_diag["blobs_count"].as_u64().unwrap_or(0),
            "storage_bytes": blossom_diag["storage_bytes"].as_u64().unwrap_or(0),
            "status": if blossom_running { "running" } else { "stopped" }
        },
        "local_chat_daemon": {
            "service_name": "Chat",
            "port": 5222,
            "running": chat_running,
            "status": if chat_running { "running" } else { "stopped" }
        },
        "relay_gossip_mesh": {
            "relays": relay_mesh,
            "min_required": 3,
            "configured_count": mesh_count,
            "mesh_ready": mesh_ready,
            "status": if mesh_ready { "healthy" } else { "insufficient_relays" }
        },
        "encrypted_backups": {
            "last_backup_at": last_backup_at,
            "days_since_backup": days_since_backup,
            "is_fresh": is_fresh,
            "seed_backup_confirmed": prefs.seed_backup_confirmed,
            "status": if is_fresh { "fresh" } else if last_backup_at == 0 { "never_exported" } else { "stale" }
        },
        "all_capabilities_met": all_capabilities_met
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{activate_persona, DependentProfile, Profile, VaultStore};

    fn sample_profile(
        profile_id: &str,
        derivation_index: u32,
        level: u8,
        is_system_reserved: bool,
        active: bool,
    ) -> Profile {
        Profile {
            profile_id: profile_id.to_string(),
            profile_name: format!("{} Persona", profile_id),
            derivation_index,
            did: format!("did:key:z6Mk{}", profile_id),
            credentials: vec![],
            nostr_pubkey_hex: "abcd".repeat(16),
            level,
            is_system_reserved,
            active,
            imported_seed_b58: None,
            imported_nostr_sk_hex: None,
            handle: None,
            display_name: None,
            avatar_url: None,
            banner_url: None,
            bio: None,
            nip05: None,
            linked_credential_ids: vec![],
        }
    }

    fn test_vault() -> VaultStore {
        // Anchor (L0 / index 0 / system-reserved), Primary (L1 / index 1),
        // and a couple of L2 burners.
        VaultStore {
            root_seed_base58: "seed".to_string(),
            profiles: vec![
                sample_profile("anchor", 0, 0, true, false),
                sample_profile("primary", 1, 1, false, true),
                sample_profile("dad_bod", 2, 2, false, false),
                sample_profile("work_sock", 3, 2, false, false),
            ],
            sovereign_identities: vec![],
            dependents: vec![],
            roles: vec![],
            businesses: vec![],
            child_pods: vec![],
        }
    }

    #[test]
    fn test_list_profiles_excludes_level0_anchor() {
        let vault = test_vault();
        let summaries = public_persona_summaries(&vault);

        // Only L1 + L2 personas are exposed; the Level 0 anchor is filtered out.
        assert_eq!(summaries.len(), 3);
        let ids: Vec<&str> = summaries.iter().map(|s| s.profile_id.as_str()).collect();
        assert!(!ids.contains(&"anchor"));
        assert!(ids.contains(&"primary"));
        assert!(ids.contains(&"dad_bod"));
        assert!(ids.contains(&"work_sock"));

        // The summary omits private credential material but includes the
        // public identity metadata and the `name` alias.
        let primary = summaries.iter().find(|s| s.profile_id == "primary").unwrap();
        assert_eq!(primary.name, primary.profile_name);
        assert_eq!(primary.derivation_index, 1);
        assert_eq!(primary.level, 1);
        assert!(primary.active);
        assert!(primary.did.starts_with("did:key:"));
    }

    #[test]
    fn test_is_bridge_protected_predictates() {
        // Each independent Level 0 invariant must trip the guard.
        assert!(is_bridge_protected(&sample_profile("a", 0, 1, false, false)));
        assert!(is_bridge_protected(&sample_profile("b", 1, 0, false, false)));
        assert!(is_bridge_protected(&sample_profile("c", 1, 1, true, false)));
        // L1 / L2 personas are never protected.
        assert!(!is_bridge_protected(&sample_profile("d", 1, 1, false, false)));
        assert!(!is_bridge_protected(&sample_profile("e", 2, 2, false, false)));
        // Level 3 & Level 4 are always protected from bridge exposure.
        assert!(is_bridge_protected(&sample_profile("f", 3, 3, false, false)));
        assert!(is_bridge_protected(&sample_profile("g", 4, 4, false, false)));
    }

    #[test]
    fn test_activate_level0_fails_cleanly_without_panic() {
        let mut vault = test_vault();

        // Attempting to activate the Level 0 anchor fails cleanly with an
        // error rather than panicking or mutating state.
        let err = activate_persona(&mut vault, "anchor");
        assert!(err.is_err());
        let msg = err.unwrap_err();
        assert!(
            msg.to_lowercase().contains("anchor"),
            "Expected anchor rejection, got: {}",
            msg
        );

        // The anchor may never become active.
        assert!(!vault.profiles[0].active);
        // The previous active persona remains active.
        assert!(vault.profiles[1].active);
    }

    #[test]
    fn test_activate_invalid_profile_fails_cleanly() {
        let mut vault = test_vault();
        let err = activate_persona(&mut vault, "does_not_exist");
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("not found"));

        // State must be unchanged after a failed activation.
        assert_eq!(vault.profiles[0].active, false);
        assert!(vault.profiles[1].active);
    }

    #[test]
    fn test_activate_l2_burner_succeeds_and_broadcast_shape() {
        let mut vault = test_vault();
        let active = activate_persona(&mut vault, "dad_bod")
            .expect("L2 burner activation must succeed");

        assert_eq!(active.profile_id, "dad_bod");
        assert!(active.active);
        assert_eq!(active.level, 2);

        // Emit the profile_sync JSON the bridge broadcasts after activation.
        let sync = serde_json::json!({
            "type": "profile_sync",
            "profile": {
                "profile_id": active.profile_id,
                "profile_name": active.profile_name,
                "derivation_index": active.derivation_index,
                "did": active.did,
                "nostr_pubkey_hex": active.nostr_pubkey_hex,
                "level": active.level,
                "is_system_reserved": active.is_system_reserved,
                "active": true
            }
        });
        assert_eq!(sync["type"], "profile_sync");
        assert_eq!(sync["profile"]["profile_id"], "dad_bod");
        assert_eq!(sync["profile"]["derivation_index"], 2);
        assert_eq!(sync["profile"]["level"], 2);
        assert_eq!(sync["profile"]["active"], true);
    }

    #[test]
    fn test_resolve_target_profile_by_id_and_did() {
        let vault = test_vault();

        let by_id = resolve_target_profile(&vault, "work_sock", "").unwrap();
        assert_eq!(by_id.profile_id, "work_sock");

        let by_did = resolve_target_profile(&vault, "", "did:key:z6Mkwork_sock").unwrap();
        assert_eq!(by_did.profile_id, "work_sock");

        assert!(resolve_target_profile(&vault, "", "").is_none());
        assert!(resolve_target_profile(&vault, "nope", "").is_none());
    }

    #[test]
    fn test_resolve_target_profile_ignores_dependents() {
        let mut vault = test_vault();
        vault.dependents.push(DependentProfile {
            dependent_id: "dep_alice_12345678".to_string(),
            name: "Alice".to_string(),
            birth_year: 2012,
            custody_stage: 1,
            dependent_index: 0,
            did: "did:key:z6MkAliceDependent".to_string(),
            nostr_pubkey_hex: "abcd".repeat(16),
            guardian_did: "did:key:z6Mkprimary".to_string(),
            allowed_relays: vec![],
            attestation_vc: None,
            revoked: false,
            created_at: 1000,
            graduated_at: None,
        });

        assert!(resolve_target_profile(&vault, "dep_alice_12345678", "").is_none());
        assert!(resolve_target_profile(&vault, "", "did:key:z6MkAliceDependent").is_none());
    }

    #[test]
    fn test_is_allowed_origin() {
        assert!(is_allowed_origin("https://wun.iyou.me"));
        assert!(is_allowed_origin("https://relay.iyou.me"));
        assert!(is_allowed_origin("https://home.iyou.me:9001"));
        assert!(is_allowed_origin("https://iyou.me"));
        assert!(is_allowed_origin("http://localhost:5173"));
        assert!(is_allowed_origin("http://127.0.0.1:9001"));
        assert!(is_allowed_origin("http://[::1]:9001"));
        assert!(is_allowed_origin("tauri://localhost"));

        assert!(!is_allowed_origin("https://attacker.com"));
        assert!(!is_allowed_origin("https://evil-iyou.me"));
        assert!(!is_allowed_origin("http://insecure.iyou.me"));
        assert!(!is_allowed_origin(""));
    }

    #[test]
    fn test_extract_header() {
        let req = "OPTIONS / HTTP/1.1\r\nHost: home.iyou.me:9001\r\nOrigin: https://wun.iyou.me\r\nAccess-Control-Request-Method: GET\r\n\r\n";
        assert_eq!(extract_header(req, "origin"), Some("https://wun.iyou.me".to_string()));
        assert_eq!(extract_header(req, "host"), Some("home.iyou.me:9001".to_string()));
        assert_eq!(extract_header(req, "non-existent"), None);
    }

    #[test]
    fn test_multi_client_disconnect_preserves_active_sender() {
        let ws_state = WsState::default();
        let (tx1, _rx1) = mpsc::unbounded_channel::<Message>();
        let (tx2, _rx2) = mpsc::unbounded_channel::<Message>();

        ws_state.next_conn_id.store(1, std::sync::atomic::Ordering::Relaxed);
        let conn1 = ws_state
            .next_conn_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *ws_state.response_sender.lock().unwrap() = Some(tx1.clone());
        ws_state
            .client_senders
            .lock()
            .unwrap()
            .insert(conn1, tx1.clone());

        let conn2 = ws_state
            .next_conn_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *ws_state.response_sender.lock().unwrap() = Some(tx2.clone());
        ws_state
            .client_senders
            .lock()
            .unwrap()
            .insert(conn2, tx2.clone());

        assert_eq!(conn1, 1);
        assert_eq!(conn2, 2);
        assert_eq!(ws_state.client_senders.lock().unwrap().len(), 2);

        // Client 2 disconnects
        unregister_client(&ws_state, conn2);

        // Client 1 remains intact in both client_senders and response_sender
        assert_eq!(ws_state.client_senders.lock().unwrap().len(), 1);
        assert!(ws_state.client_senders.lock().unwrap().contains_key(&conn1));
        assert!(ws_state.response_sender.lock().unwrap().is_some());

        // Client 1 disconnects
        unregister_client(&ws_state, conn1);
        assert_eq!(ws_state.client_senders.lock().unwrap().len(), 0);
        assert!(ws_state.response_sender.lock().unwrap().is_none());
    }

    fn crypto_test_vault() -> VaultStore {
        let seed = vec![0x42u8; 32];
        let root_seed_b58 = bs58::encode(&seed).into_string();
        let make_p = |id: &str, idx: u32, lvl: u8, sys: bool, act: bool| {
            let kp = crate::vault::derive_deterministic_keypair(&seed, idx);
            Profile {
                profile_id: id.to_string(),
                profile_name: format!("{} Persona", id),
                derivation_index: idx,
                did: kp.did,
                credentials: vec![],
                nostr_pubkey_hex: "abcd".repeat(16),
                level: lvl,
                is_system_reserved: sys,
                active: act,
                imported_seed_b58: None,
                imported_nostr_sk_hex: None,
                handle: None,
                display_name: None,
                avatar_url: None,
                banner_url: None,
                bio: None,
                nip05: None,
                linked_credential_ids: vec![],
            }
        };
        VaultStore {
            root_seed_base58: root_seed_b58,
            profiles: vec![
                make_p("anchor", 0, 0, true, false),
                make_p("primary", 1, 1, false, true),
                make_p("dad_bod", 2, 2, false, false),
                make_p("work_sock", 3, 2, false, false),
            ],
            sovereign_identities: vec![],
            dependents: vec![],
            roles: vec![],
            businesses: vec![],
            child_pods: vec![],
        }
    }

    #[test]
    fn test_offline_challenge_verify_l1_default() {
        let vault = crypto_test_vault();
        let req = serde_json::json!({
            "type": "OFFLINE_CHALLENGE_VERIFY",
            "challenge": "a_valid_challenge_nonce_12345",
            "audience": "https://satellite.iyou.me"
        });

        let res = handle_offline_challenge_verify(&vault, &req)
            .expect("L1 default assertion must succeed");
        assert_eq!(res["type"], "OFFLINE_CHALLENGE_RESPONSE");
        assert!(res["expires_at"].is_u64());
        assert_eq!(res["verifiablePresentation"], res["vp"]);

        let vp = &res["verifiablePresentation"];
        let l1_p = vault.profiles.iter().find(|p| p.level == 1).unwrap();
        assert_eq!(vp["holder"], l1_p.did);
        assert_eq!(vp["issuer"], l1_p.did);
        assert_eq!(vp["challenge"], "a_valid_challenge_nonce_12345");
        assert_eq!(vp["audience"], "https://satellite.iyou.me");
        assert_eq!(vp["verifiableCredential"], serde_json::json!([]));
        assert!(vp["proof"].is_object());
        assert_eq!(vp["proof"]["type"], "Ed25519Signature2018");
        assert_eq!(vp["proof"]["verificationMethod"], format!("{}#keys-1", l1_p.did));

        // Verify with did_rust verify_vp
        let verification = did_rust::verify_vp(&vp.to_string());
        let ver_json: serde_json::Value = serde_json::from_str(&verification).unwrap();
        assert_eq!(ver_json["valid"], true, "VP verification failed: {:?}", ver_json);
    }

    #[test]
    fn test_offline_challenge_verify_l1_explicit() {
        let vault = crypto_test_vault();
        let req = serde_json::json!({
            "type": "OFFLINE_CHALLENGE_VERIFY",
            "challenge": "explicit_l1_challenge_nonce_16",
            "audience": "https://satellite.iyou.me",
            "profile_id": "primary"
        });

        let res = handle_offline_challenge_verify(&vault, &req)
            .expect("L1 explicit assertion must succeed");
        assert_eq!(res["type"], "OFFLINE_CHALLENGE_RESPONSE");
        assert_eq!(res["verifiablePresentation"], res["vp"]);

        let vp = &res["verifiablePresentation"];
        let l1_p = vault.profiles.iter().find(|p| p.profile_id == "primary").unwrap();
        assert_eq!(vp["holder"], l1_p.did);
        assert_eq!(vp["issuer"], l1_p.did);
        assert_eq!(vp["challenge"], "explicit_l1_challenge_nonce_16");
        assert_eq!(vp["audience"], "https://satellite.iyou.me");

        let verification = did_rust::verify_vp(&vp.to_string());
        let ver_json: serde_json::Value = serde_json::from_str(&verification).unwrap();
        assert_eq!(ver_json["valid"], true, "VP verification failed: {:?}", ver_json);
    }

    #[test]
    fn test_offline_challenge_verify_l2_burner() {
        let vault = crypto_test_vault();
        let req = serde_json::json!({
            "type": "OFFLINE_CHALLENGE_VERIFY",
            "challenge": "b_valid_challenge_nonce_67890",
            "audience": "https://satellite.iyou.me",
            "profile_id": "dad_bod"
        });

        let res = handle_offline_challenge_verify(&vault, &req)
            .expect("L2 burner assertion must succeed");
        assert_eq!(res["type"], "OFFLINE_CHALLENGE_RESPONSE");
        assert_eq!(res["verifiablePresentation"], res["vp"]);

        let vp = &res["verifiablePresentation"];
        let l2_p = vault.profiles.iter().find(|p| p.profile_id == "dad_bod").unwrap();
        assert_eq!(vp["holder"], l2_p.did);
        assert_eq!(vp["issuer"], l2_p.did);
        assert_eq!(vp["challenge"], "b_valid_challenge_nonce_67890");
        assert_eq!(vp["audience"], "https://satellite.iyou.me");

        // Verify with did_rust verify_vp
        let verification = did_rust::verify_vp(&vp.to_string());
        let ver_json: serde_json::Value = serde_json::from_str(&verification).unwrap();
        assert_eq!(ver_json["valid"], true, "VP verification failed: {:?}", ver_json);
    }

    #[test]
    fn test_offline_challenge_verify_300s_expiry_calculation() {
        let vault = crypto_test_vault();
        let fixed_now = 1700000000u64;
        let req = serde_json::json!({
            "type": "OFFLINE_CHALLENGE_VERIFY",
            "challenge": "challenge_nonce_exactly_16_ch",
            "audience": "satellite_client_42"
        });

        let res = handle_offline_challenge_verify_at(&vault, &req, Some(fixed_now))
            .expect("Should succeed with fixed timestamp");
        assert_eq!(res["type"], "OFFLINE_CHALLENGE_RESPONSE");
        assert_eq!(res["verifiablePresentation"], res["vp"]);
        let expires_at = res["expires_at"].as_u64().unwrap();
        assert_eq!(expires_at, fixed_now + 300);

        let vp = &res["vp"];
        assert_eq!(vp["issued_at"], fixed_now);
        assert_eq!(vp["expires_at"], fixed_now + 300);
        assert_eq!(
            vp["expires_at"].as_u64().unwrap() - vp["issued_at"].as_u64().unwrap(),
            300
        );
    }

    #[test]
    fn test_offline_challenge_verify_missing_or_short_challenge_rejected() {
        let vault = crypto_test_vault();

        // Missing challenge
        let req1 = serde_json::json!({
            "type": "OFFLINE_CHALLENGE_VERIFY",
            "audience": "sat_app"
        });
        let err1 = handle_offline_challenge_verify(&vault, &req1).unwrap_err();
        assert_eq!(err1["type"], "error");
        assert_eq!(err1["code"], "ERR_INVALID_CHALLENGE");

        // Empty challenge
        let req2 = serde_json::json!({
            "type": "OFFLINE_CHALLENGE_VERIFY",
            "challenge": "",
            "audience": "sat_app"
        });
        let err2 = handle_offline_challenge_verify(&vault, &req2).unwrap_err();
        assert_eq!(err2["type"], "error");
        assert_eq!(err2["code"], "ERR_INVALID_CHALLENGE");

        // Whitespace-only challenge
        let req2b = serde_json::json!({
            "type": "OFFLINE_CHALLENGE_VERIFY",
            "challenge": "                ",
            "audience": "sat_app"
        });
        let err2b = handle_offline_challenge_verify(&vault, &req2b).unwrap_err();
        assert_eq!(err2b["type"], "error");
        assert_eq!(err2b["code"], "ERR_INVALID_CHALLENGE");

        // Short challenge (< 16 chars, 15 chars)
        let req3 = serde_json::json!({
            "type": "OFFLINE_CHALLENGE_VERIFY",
            "challenge": "short_nonce_123",
            "audience": "sat_app"
        });
        let err3 = handle_offline_challenge_verify(&vault, &req3).unwrap_err();
        assert_eq!(err3["type"], "error");
        assert_eq!(err3["code"], "ERR_INVALID_CHALLENGE");

        // Exactly 16 chars should be accepted
        let req4 = serde_json::json!({
            "type": "OFFLINE_CHALLENGE_VERIFY",
            "challenge": "1234567890123456",
            "audience": "sat_app"
        });
        assert!(handle_offline_challenge_verify(&vault, &req4).is_ok());
    }

    #[test]
    fn test_offline_challenge_verify_missing_or_empty_audience_rejected() {
        let vault = crypto_test_vault();

        // Missing audience
        let req1 = serde_json::json!({
            "type": "OFFLINE_CHALLENGE_VERIFY",
            "challenge": "valid_nonce_16_characters_long"
        });
        let err1 = handle_offline_challenge_verify(&vault, &req1).unwrap_err();
        assert_eq!(err1["type"], "error");
        assert_eq!(err1["code"], "ERR_INVALID_AUDIENCE");

        // Empty audience
        let req2 = serde_json::json!({
            "type": "OFFLINE_CHALLENGE_VERIFY",
            "challenge": "valid_nonce_16_characters_long",
            "audience": ""
        });
        let err2 = handle_offline_challenge_verify(&vault, &req2).unwrap_err();
        assert_eq!(err2["type"], "error");
        assert_eq!(err2["code"], "ERR_INVALID_AUDIENCE");

        // Whitespace-only audience
        let req3 = serde_json::json!({
            "type": "OFFLINE_CHALLENGE_VERIFY",
            "challenge": "valid_nonce_16_characters_long",
            "audience": "   "
        });
        let err3 = handle_offline_challenge_verify(&vault, &req3).unwrap_err();
        assert_eq!(err3["type"], "error");
        assert_eq!(err3["code"], "ERR_INVALID_AUDIENCE");
    }

    #[test]
    fn test_offline_challenge_verify_level0_airgap_rejected() {
        let vault = crypto_test_vault();

        // Explicit anchor profile_id
        let req1 = serde_json::json!({
            "type": "OFFLINE_CHALLENGE_VERIFY",
            "challenge": "valid_nonce_16_characters_long",
            "audience": "sat_app",
            "profile_id": "anchor"
        });
        let err1 = handle_offline_challenge_verify(&vault, &req1).unwrap_err();
        assert_eq!(err1["type"], "error");
        assert_eq!(err1["code"], "ERR_AIR_GAP_VIOLATION");
        assert!(err1["message"].as_str().unwrap().contains("ERR_AIR_GAP_VIOLATION"));
    }

    #[test]
    fn test_sign_handle_claim_by_did_and_active_l1() {
        let vault = crypto_test_vault();
        let l1 = vault.profiles.iter().find(|p| p.profile_id == "primary").unwrap();
        let l2 = vault.profiles.iter().find(|p| p.profile_id == "dad_bod").unwrap();

        // Explicit L1 DID with leading @ and uppercase
        let req_l1 = serde_json::json!({
            "type": "SIGN_HANDLE_CLAIM",
            "did": l1.did,
            "handle": "@DCByers13"
        });
        let res_l1 = handle_sign_handle_claim(&vault, &req_l1)
            .expect("SIGN_HANDLE_CLAIM for L1 DID must succeed");
        assert_eq!(res_l1["type"], "handle_claim_signed");
        assert_eq!(res_l1["did"], l1.did);
        assert_eq!(res_l1["handle"], "dcbyers13");
        assert_eq!(res_l1["nip05"], "dcbyers13@iyou.me");
        let sig_l1 = res_l1["claim_signature"].as_str().unwrap();
        assert_eq!(sig_l1.len(), 128);
        assert!(crate::verify_handle_claim_signature(
            &l1.did,
            "dcbyers13",
            "dcbyers13@iyou.me",
            sig_l1
        ));

        // Explicit L2 DID with [N] collision suffix
        let req_l2 = serde_json::json!({
            "type": "SIGN_HANDLE_CLAIM",
            "did": l2.did,
            "handle": "dcbyers13[1]"
        });
        let res_l2 = handle_sign_handle_claim(&vault, &req_l2)
            .expect("SIGN_HANDLE_CLAIM for L2 DID must succeed");
        assert_eq!(res_l2["type"], "handle_claim_signed");
        assert_eq!(res_l2["did"], l2.did);
        assert_eq!(res_l2["handle"], "dcbyers13[1]");
        assert_eq!(res_l2["nip05"], "dcbyers13_1@iyou.me");
        let sig_l2 = res_l2["claim_signature"].as_str().unwrap();
        assert!(crate::verify_handle_claim_signature(
            &l2.did,
            "dcbyers13[1]",
            "dcbyers13_1@iyou.me",
            sig_l2
        ));
    }

    #[test]
    fn test_sign_handle_claim_rejects_level0_unknown_and_invalid_handle() {
        let vault = crypto_test_vault();
        let l0 = vault.profiles.iter().find(|p| p.profile_id == "anchor").unwrap();
        let l1 = vault.profiles.iter().find(|p| p.profile_id == "primary").unwrap();

        // L0 Anchor DID must fail closed with ERR_AIR_GAP_VIOLATION
        let req_l0 = serde_json::json!({
            "type": "SIGN_HANDLE_CLAIM",
            "did": l0.did,
            "handle": "dcbyers13"
        });
        let err_l0 = handle_sign_handle_claim(&vault, &req_l0).unwrap_err();
        assert_eq!(err_l0["type"], "error");
        assert_eq!(err_l0["code"], "ERR_AIR_GAP_VIOLATION");

        // Unknown DID must fail closed with ERR_PROFILE_NOT_FOUND
        let req_unknown = serde_json::json!({
            "type": "SIGN_HANDLE_CLAIM",
            "did": "did:key:z6MkUnknownDoesNotExistInVault1234567890",
            "handle": "dcbyers13"
        });
        let err_unknown = handle_sign_handle_claim(&vault, &req_unknown).unwrap_err();
        assert_eq!(err_unknown["type"], "error");
        assert_eq!(err_unknown["code"], "ERR_PROFILE_NOT_FOUND");

        // Invalid handle must fail closed with ERR_INVALID_HANDLE
        let req_bad_handle = serde_json::json!({
            "type": "SIGN_HANDLE_CLAIM",
            "did": l1.did,
            "handle": "alice[0]"
        });
        let err_bad = handle_sign_handle_claim(&vault, &req_bad_handle).unwrap_err();
        assert_eq!(err_bad["type"], "error");
        assert_eq!(err_bad["code"], "ERR_INVALID_HANDLE");
    }

    #[tokio::test]
    async fn test_bind_dual_loopback_binds_explicit_loopbacks_only() {
        let (v4, v6_opt) = bind_dual_loopback(0).expect("dual-loopback bind must succeed");
        let v4_addr = v4.local_addr().expect("v4 local_addr");
        assert_eq!(
            v4_addr.ip(),
            std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
            "IPv4 listener must bind explicit 127.0.0.1, never 0.0.0.0"
        );
        assert!(!v4_addr.ip().is_unspecified());

        // Verify IPv4 loopback actually accepts traffic via accept_dual_loopback
        let client_v4 = tokio::spawn(async move {
            tokio::net::TcpStream::connect(v4_addr)
                .await
                .expect("connect to 127.0.0.1")
        });
        let (_server_v4, peer_v4) = accept_dual_loopback(&v4, v6_opt.as_ref())
            .await
            .expect("accept on 127.0.0.1");
        assert!(peer_v4.ip().is_loopback());
        let _ = client_v4.await.expect("v4 client join");

        if let Some(ref v6) = v6_opt {
            let v6_addr = v6.local_addr().expect("v6 local_addr");
            assert_eq!(
                v6_addr.ip(),
                std::net::IpAddr::V6(Ipv6Addr::LOCALHOST),
                "IPv6 listener must bind explicit [::1], never wildcard [::]"
            );
            assert!(!v6_addr.ip().is_unspecified());

            let client_v6 = tokio::spawn(async move {
                tokio::net::TcpStream::connect(v6_addr)
                    .await
                    .expect("connect to [::1]")
            });
            let (_server_v6, peer_v6) = accept_dual_loopback(&v4, Some(v6))
                .await
                .expect("accept on [::1]");
            assert!(peer_v6.ip().is_loopback());
            let _ = client_v6.await.expect("v6 client join");
        }
    }

    #[test]
    fn test_strict_origin_allowlist_and_custom_origin() {
        assert!(is_allowed_origin("https://wun.iyou.me"));
        assert!(is_allowed_origin("https://iyou.me"));
        assert!(is_allowed_origin("https://sub.domain.iyou.me:8443"));
        assert!(is_allowed_origin("http://127.0.0.1:5173"));
        assert!(is_allowed_origin("http://localhost:3000"));
        assert!(is_allowed_origin("http://[::1]:5173"));
        assert!(is_allowed_origin("tauri://localhost"));
        assert!(is_allowed_origin("https://tauri.localhost"));

        // Spoofed prefixes, userinfo, paths, wildcards, and external origins must fail closed
        assert!(!is_allowed_origin("https://evil.example.com"));
        assert!(!is_allowed_origin("http://localhost.evil.com"));
        assert!(!is_allowed_origin("http://127.0.0.1.evil.com"));
        assert!(!is_allowed_origin("https://iyou.me@evil.com"));
        assert!(!is_allowed_origin("https://iyou.me/path"));
        assert!(!is_allowed_origin("https://.iyou.me"));
        assert!(!is_allowed_origin("https://-bad.iyou.me"));
        assert!(!is_allowed_origin("*"));
        assert!(!is_allowed_origin("null"));
        assert!(!is_allowed_origin(""));

        // Optional custom_origin from preferences.json
        assert!(is_allowed_origin_with_custom(
            "https://satellite.example.org",
            Some("https://satellite.example.org/")
        ));
        assert!(!is_allowed_origin_with_custom(
            "https://evil.example.com",
            Some("https://satellite.example.org")
        ));
        // Wildcard custom_origin must never bypass allowlisting
        assert!(!is_allowed_origin_with_custom(
            "https://evil.example.com",
            Some("*")
        ));
    }

    #[test]
    fn test_pna_options_and_ws_upgrade_strict_origin_allowlist() {
        // 1. Allowed OPTIONS preflight: https://wun.iyou.me
        let opts_wun = "OPTIONS / HTTP/1.1\r\nHost: home.iyou.me:9001\r\nOrigin: https://wun.iyou.me\r\nAccess-Control-Request-Private-Network: true\r\n\r\n";
        let (status, resp) = build_http_preflight_response(opts_wun, None);
        assert_eq!(status, 200);
        assert!(resp.contains("Access-Control-Allow-Origin: https://wun.iyou.me\r\n"));
        assert!(resp.contains("Access-Control-Allow-Private-Network: true\r\n"));
        assert!(resp.contains("Vary: Origin\r\n"));
        assert!(!resp.contains("Access-Control-Allow-Origin: *"));

        // 2. Allowed OPTIONS preflight: https://iyou.me
        let opts_root = "OPTIONS / HTTP/1.1\r\nHost: home.iyou.me:9001\r\nOrigin: https://iyou.me\r\n\r\n";
        let (status, resp) = build_http_preflight_response(opts_root, None);
        assert_eq!(status, 200);
        assert!(resp.contains("Access-Control-Allow-Origin: https://iyou.me\r\n"));

        // 3. Allowed OPTIONS preflight with configured custom_origin
        let opts_custom = "OPTIONS / HTTP/1.1\r\nHost: home.iyou.me:9001\r\nOrigin: https://custom.partner.org\r\n\r\n";
        let (status, resp) =
            build_http_preflight_response(opts_custom, Some("https://custom.partner.org"));
        assert_eq!(status, 200);
        assert!(resp.contains("Access-Control-Allow-Origin: https://custom.partner.org\r\n"));

        // 4. Disallowed OPTIONS preflight: https://evil.example.com -> 403, no CORS/PNA headers
        let opts_evil = "OPTIONS / HTTP/1.1\r\nHost: home.iyou.me:9001\r\nOrigin: https://evil.example.com\r\nAccess-Control-Request-Private-Network: true\r\n\r\n";
        let (status, resp) = build_http_preflight_response(opts_evil, None);
        assert_eq!(status, 403);
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"));
        assert!(!resp.contains("Access-Control-Allow-Origin"));
        assert!(!resp.contains("Access-Control-Allow-Private-Network"));

        // 5. Missing Origin on OPTIONS -> 403, no CORS/PNA headers
        let opts_missing = "OPTIONS / HTTP/1.1\r\nHost: home.iyou.me:9001\r\n\r\n";
        let (status, resp) = build_http_preflight_response(opts_missing, None);
        assert_eq!(status, 403);
        assert!(!resp.contains("Access-Control-Allow-Origin"));
        assert!(!resp.contains("Access-Control-Allow-Private-Network"));

        // 6. Disallowed HTTP probe -> 403
        let probe_evil = "GET / HTTP/1.1\r\nHost: home.iyou.me:9001\r\nOrigin: https://evil.example.com\r\n\r\n";
        let (status, resp) = build_http_probe_response(probe_evil, None);
        assert_eq!(status, 403);
        assert!(!resp.contains("Access-Control-Allow-Origin"));

        // 7. WebSocket upgrade: allowed origin https://wun.iyou.me
        let req_ok = WsRequest::builder()
            .uri("wss://home.iyou.me:9001/")
            .header("Origin", "https://wun.iyou.me")
            .body(())
            .unwrap();
        let res_ok = validate_ws_upgrade_origin(&req_ok, WsResponse::new(()), None)
            .expect("https://wun.iyou.me must pass WS upgrade");
        assert_eq!(
            res_ok
                .headers()
                .get("Access-Control-Allow-Origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://wun.iyou.me")
        );
        assert_eq!(
            res_ok
                .headers()
                .get("Access-Control-Allow-Private-Network")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );

        // 8. WebSocket upgrade: allowed origin https://iyou.me
        let req_root = WsRequest::builder()
            .uri("wss://home.iyou.me:9001/")
            .header("Origin", "https://iyou.me")
            .body(())
            .unwrap();
        let res_root = validate_ws_upgrade_origin(&req_root, WsResponse::new(()), None)
            .expect("https://iyou.me must pass WS upgrade");
        assert_eq!(
            res_root
                .headers()
                .get("Access-Control-Allow-Origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://iyou.me")
        );

        // 9. WebSocket upgrade: disallowed origin https://evil.example.com -> 403
        let req_evil = WsRequest::builder()
            .uri("wss://home.iyou.me:9001/")
            .header("Origin", "https://evil.example.com")
            .body(())
            .unwrap();
        let err_evil = validate_ws_upgrade_origin(&req_evil, WsResponse::new(()), None)
            .expect_err("https://evil.example.com must be rejected");
        assert_eq!(err_evil.status(), WsStatusCode::FORBIDDEN);
        assert!(err_evil.headers().get("Access-Control-Allow-Origin").is_none());

        // 10. WebSocket upgrade: missing Origin -> 403
        let req_missing = WsRequest::builder()
            .uri("wss://home.iyou.me:9001/")
            .body(())
            .unwrap();
        let err_missing = validate_ws_upgrade_origin(&req_missing, WsResponse::new(()), None)
            .expect_err("missing Origin must be rejected");
        assert_eq!(err_missing.status(), WsStatusCode::FORBIDDEN);
        assert!(err_missing.headers().get("Access-Control-Allow-Origin").is_none());
    }
}

