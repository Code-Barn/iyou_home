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

//! Outbound federation dispatcher: optional SOCKS5 / Tor routing for
//! relay WebSockets and federation HTTP, with a non-negotiable loopback
//! exemption. Local daemons (`127.0.0.1`, `localhost`, `[::1]`, `::1`,
//! `home.iyou.me` — ports 9001/9002/9003/5222 and browser PNA handshakes)
//! must never route through a proxy.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::handshake::client::Response;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::WebSocketStream;

use crate::UserPreferences;

/// System Tor default SOCKS5 endpoint.
pub const DEFAULT_SOCKS5_ENDPOINT: &str = "127.0.0.1:9050";
/// Tor Browser default SOCKS5 endpoint (auto-detect fallback).
pub const TOR_BROWSER_SOCKS5_ENDPOINT: &str = "127.0.0.1:9150";

fn normalized_tor_mode(prefs: &UserPreferences) -> String {
    prefs.tor_mode.trim().to_ascii_lowercase()
}

/// Extract the lowercase host from a URL (`ws://`, `wss://`, `http://`,
/// `https://`, or any other scheme) or a bare `host[:port]` string.
/// Userinfo is stripped; bracketed IPv6 literals are unbracketed.
pub fn extract_target_host(target: &str) -> String {
    let trimmed = target.trim();
    let rest = match trimmed.split_once("://") {
        Some((_, after_scheme)) => after_scheme,
        None => trimmed,
    };
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(rest);
    // Strip any `user[:password]@` userinfo prefix.
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or(stripped)
    } else if authority.matches(':').count() == 1 {
        authority.split(':').next().unwrap_or(authority)
    } else {
        // Bare host, or bare IPv6 literal (multiple colons, no port).
        authority
    };
    host.trim()
        .trim_end_matches('.')
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase()
}

/// Extract an explicit port from a URL or `host:port` string, if present.
fn extract_target_port(target: &str) -> Option<u16> {
    let trimmed = target.trim();
    let rest = match trimmed.split_once("://") {
        Some((_, after_scheme)) => after_scheme,
        None => trimmed,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(stripped) = authority.strip_prefix('[') {
        let (_, after_bracket) = stripped.split_once(']')?;
        return after_bracket.strip_prefix(':')?.parse().ok();
    }
    if authority.matches(':').count() == 1 {
        authority.split(':').nth(1)?.parse().ok()
    } else {
        None
    }
}

/// Non-negotiable loopback exemption: `127.0.0.1`, `localhost`, `::1`
/// (bare or bracketed), and `home.iyou.me` always bypass SOCKS5.
pub fn is_loopback_exempt(target: &str) -> bool {
    matches!(
        extract_target_host(target).as_str(),
        "127.0.0.1" | "localhost" | "::1" | "home.iyou.me"
    )
}

/// Whether traffic to `target` should route through SOCKS5 under `prefs`.
/// Loopback-exempt hosts and `"disabled"` mode never use the proxy;
/// `.onion` destinations always do (in auto/custom mode), and clearnet
/// destinations do only when `route_all_outbound` is enabled.
pub fn should_use_socks5(target: &str, prefs: &UserPreferences) -> bool {
    if is_loopback_exempt(target) {
        return false;
    }
    match normalized_tor_mode(prefs).as_str() {
        "auto" | "custom" => {}
        _ => return false,
    }
    if extract_target_host(target).ends_with(".onion") {
        return true;
    }
    prefs.route_all_outbound
}

/// Validate and normalize a SOCKS5 endpoint of the form `host:port`
/// (IPv6 literals must be bracketed, e.g. `[::1]:9050`). Embedded
/// credentials (`user:pass@host:port`) and URLs are rejected.
pub fn validate_socks_endpoint(endpoint: &str) -> Result<String, String> {
    let endpoint = endpoint.trim();
    if endpoint.is_empty() {
        return Err("SOCKS5 endpoint must not be empty (expected host:port)".to_string());
    }
    if endpoint.contains('@') {
        return Err(
            "SOCKS5 endpoint must not embed credentials (expected host:port without userinfo)"
                .to_string(),
        );
    }
    if endpoint.contains("://")
        || endpoint.contains('/')
        || endpoint.contains(['?', '#'])
        || endpoint.chars().any(char::is_whitespace)
    {
        return Err(format!(
            "Malformed SOCKS5 endpoint '{}' (expected host:port)",
            endpoint
        ));
    }

    let (host, port_str, bracketed) = if let Some(stripped) = endpoint.strip_prefix('[') {
        let (host, after) = stripped
            .split_once(']')
            .ok_or_else(|| format!("Malformed SOCKS5 endpoint '{}' (expected host:port)", endpoint))?;
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| format!("Malformed SOCKS5 endpoint '{}' (expected host:port)", endpoint))?;
        (host, port, true)
    } else if endpoint.matches(':').count() == 1 {
        let (host, port) = endpoint.split_once(':').unwrap();
        (host, port, false)
    } else {
        return Err(format!(
            "Malformed SOCKS5 endpoint '{}' (expected host:port; bracket IPv6 literals)",
            endpoint
        ));
    };

    let host = host.trim();
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return Err(format!(
            "Malformed SOCKS5 endpoint '{}' (invalid host)",
            endpoint
        ));
    }
    let port: u16 = port_str
        .trim()
        .parse()
        .map_err(|_| format!("Malformed SOCKS5 endpoint '{}' (invalid port)", endpoint))?;
    if port == 0 {
        return Err(format!(
            "Malformed SOCKS5 endpoint '{}' (port must be nonzero)",
            endpoint
        ));
    }
    if bracketed {
        Ok(format!("[{}]:{}", host, port))
    } else {
        Ok(format!("{}:{}", host, port))
    }
}

/// TCP-connect probe for a `host:port` endpoint. Returns reachability
/// and, when reachable, the measured latency in milliseconds.
pub async fn probe_socks5_endpoint(endpoint: &str, timeout: Duration) -> (bool, Option<u64>) {
    let started = std::time::Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(endpoint)).await {
        Ok(Ok(_stream)) => (true, Some(started.elapsed().as_millis() as u64)),
        _ => (false, None),
    }
}

fn probe_socks5_endpoint_blocking(endpoint: &str, timeout: Duration) -> bool {
    use std::net::ToSocketAddrs;
    let mut addrs = match endpoint.to_socket_addrs() {
        Ok(addrs) => addrs,
        Err(_) => return false,
    };
    let Some(addr) = addrs.next() else {
        return false;
    };
    std::net::TcpStream::connect_timeout(&addr, timeout).is_ok()
}

/// Resolve the active SOCKS5 endpoint for `prefs`:
/// - `"custom"`: the validated configured endpoint (fallback to
///   `127.0.0.1:9050` when unset/empty).
/// - `"auto"`: probes `127.0.0.1:9050` then `127.0.0.1:9150` with a
///   400ms TCP connect timeout each; first reachable wins.
/// - `"disabled"` (or unknown modes): error.
pub async fn resolve_active_socks5_endpoint(prefs: &UserPreferences) -> Result<String, String> {
    match normalized_tor_mode(prefs).as_str() {
        "custom" => {
            let configured = prefs
                .custom_socks_endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match configured {
                Some(endpoint) => validate_socks_endpoint(endpoint),
                None => Ok(DEFAULT_SOCKS5_ENDPOINT.to_string()),
            }
        }
        "auto" => {
            for endpoint in [DEFAULT_SOCKS5_ENDPOINT, TOR_BROWSER_SOCKS5_ENDPOINT] {
                let (reachable, _) =
                    probe_socks5_endpoint(endpoint, Duration::from_millis(400)).await;
                if reachable {
                    return Ok(endpoint.to_string());
                }
            }
            Err(format!(
                "No SOCKS5 proxy reachable (probed {} and {})",
                DEFAULT_SOCKS5_ENDPOINT, TOR_BROWSER_SOCKS5_ENDPOINT
            ))
        }
        _ => Err("SOCKS5 proxy routing is disabled (tor_mode=disabled)".to_string()),
    }
}

fn resolve_active_socks5_endpoint_sync(prefs: &UserPreferences) -> Result<String, String> {
    match normalized_tor_mode(prefs).as_str() {
        "custom" => {
            let configured = prefs
                .custom_socks_endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match configured {
                Some(endpoint) => validate_socks_endpoint(endpoint),
                None => Ok(DEFAULT_SOCKS5_ENDPOINT.to_string()),
            }
        }
        "auto" => {
            for endpoint in [DEFAULT_SOCKS5_ENDPOINT, TOR_BROWSER_SOCKS5_ENDPOINT] {
                if probe_socks5_endpoint_blocking(endpoint, Duration::from_millis(400)) {
                    return Ok(endpoint.to_string());
                }
            }
            Err(format!(
                "No SOCKS5 proxy reachable (probed {} and {})",
                DEFAULT_SOCKS5_ENDPOINT, TOR_BROWSER_SOCKS5_ENDPOINT
            ))
        }
        _ => Err("SOCKS5 proxy routing is disabled (tor_mode=disabled)".to_string()),
    }
}

/// Unified outbound tunnel stream: a direct TCP connection or a
/// SOCKS5-tunneled connection (the proxy resolves the target hostname
/// remotely, `socks5h` semantics).
pub enum OutboundStream {
    Direct(TcpStream),
    Socks(tokio_socks::tcp::Socks5Stream<TcpStream>),
}

impl AsyncRead for OutboundStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            OutboundStream::Direct(stream) => Pin::new(stream).poll_read(cx, buf),
            OutboundStream::Socks(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for OutboundStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            OutboundStream::Direct(stream) => Pin::new(stream).poll_write(cx, buf),
            OutboundStream::Socks(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            OutboundStream::Direct(stream) => Pin::new(stream).poll_flush(cx),
            OutboundStream::Socks(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            OutboundStream::Direct(stream) => Pin::new(stream).poll_shutdown(cx),
            OutboundStream::Socks(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

fn ws_io_error(message: String) -> WsError {
    WsError::Io(std::io::Error::new(std::io::ErrorKind::Other, message))
}

/// Connect an outbound WebSocket to `url`, routing through SOCKS5 when
/// `should_use_socks5` decides so (direct TCP otherwise). Loopback-exempt
/// targets always connect directly. TLS (`wss://`) terminates via
/// `client_async_tls` with webpki roots, exactly as `connect_async`.
pub async fn connect_outbound_ws(
    url: &str,
    prefs: &UserPreferences,
) -> Result<
    (
        WebSocketStream<tokio_tungstenite::MaybeTlsStream<OutboundStream>>,
        Response,
    ),
    WsError,
> {
    let host = extract_target_host(url);
    if host.is_empty() {
        return Err(ws_io_error(format!(
            "Outbound WebSocket URL has no host: '{}'",
            url
        )));
    }
    let lowered_url = url.trim_start().to_ascii_lowercase();
    let default_port = if lowered_url.starts_with("wss://") || lowered_url.starts_with("https://") {
        443
    } else {
        80
    };
    let port = extract_target_port(url).unwrap_or(default_port);

    let tunnel = if should_use_socks5(url, prefs) {
        let endpoint = resolve_active_socks5_endpoint(prefs)
            .await
            .map_err(ws_io_error)?;
        let socks = tokio_socks::tcp::Socks5Stream::connect(endpoint.as_str(), (host.as_str(), port))
            .await
            .map_err(|e| ws_io_error(format!("SOCKS5 connect via {} failed: {}", endpoint, e)))?;
        OutboundStream::Socks(socks)
    } else {
        let stream = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(WsError::Io)?;
        OutboundStream::Direct(stream)
    };

    tokio_tungstenite::client_async_tls(url, tunnel).await
}

/// Build an HTTP client for outbound federation requests to
/// `target_url`: attaches a `socks5h://` proxy when
/// `should_use_socks5` decides so, forces `.no_proxy()` for
/// loopback-exempt targets (and for direct mode), and applies the
/// given request timeout.
pub fn build_outbound_http_client(
    target_url: &str,
    prefs: &UserPreferences,
    timeout: Duration,
) -> Result<reqwest::Client, String> {
    let builder = reqwest::Client::builder().timeout(timeout);
    if is_loopback_exempt(target_url) || !should_use_socks5(target_url, prefs) {
        return builder
            .no_proxy()
            .build()
            .map_err(|e| format!("Failed to build HTTP client: {}", e));
    }
    let endpoint = resolve_active_socks5_endpoint_sync(prefs)?;
    let proxy = reqwest::Proxy::all(format!("socks5h://{}", endpoint))
        .map_err(|e| format!("Invalid SOCKS5 proxy {}: {}", endpoint, e))?;
    builder
        .proxy(proxy)
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {}", e))
}

/// Probe SOCKS5 proxy reachability for the Network & Tor settings card.
/// With no endpoint, probes system Tor (`127.0.0.1:9050`) then Tor
/// Browser (`127.0.0.1:9150`); each attempt times out after 500ms.
/// Returns `{ "reachable": bool, "endpoint": String, "latency_ms": Option<u64> }`.
#[tauri::command]
pub async fn probe_socks5_proxy(endpoint: Option<String>) -> Result<serde_json::Value, String> {
    let explicit = endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_socks_endpoint)
        .transpose()?;
    let candidates: Vec<String> = match explicit {
        Some(validated) => vec![validated],
        None => vec![
            DEFAULT_SOCKS5_ENDPOINT.to_string(),
            TOR_BROWSER_SOCKS5_ENDPOINT.to_string(),
        ],
    };
    for candidate in &candidates {
        let (reachable, latency_ms) =
            probe_socks5_endpoint(candidate, Duration::from_millis(500)).await;
        if reachable {
            return Ok(serde_json::json!({
                "reachable": true,
                "endpoint": candidate,
                "latency_ms": latency_ms,
            }));
        }
    }
    Ok(serde_json::json!({
        "reachable": false,
        "endpoint": candidates.join(", "),
        "latency_ms": null,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_prefs(tor_mode: &str, route_all_outbound: bool) -> UserPreferences {
        let mut prefs = UserPreferences::default();
        prefs.tor_mode = tor_mode.to_string();
        prefs.route_all_outbound = route_all_outbound;
        prefs
    }

    #[test]
    fn test_is_loopback_exempt_always_bypasses_proxy() {
        // Non-negotiable exemption, even in custom mode routing everything.
        let prefs = test_prefs("custom", true);
        for target in [
            "127.0.0.1",
            "127.0.0.1:9001",
            "http://127.0.0.1:9002/blobs",
            "localhost",
            "localhost:5222",
            "ws://LOCALHOST:9003",
            "[::1]",
            "[::1]:9001",
            "::1",
            "wss://home.iyou.me:9001",
            "https://HOME.IYOU.ME/path",
            "home.iyou.me",
        ] {
            assert!(is_loopback_exempt(target), "expected exempt: {}", target);
            assert!(
                !should_use_socks5(target, &prefs),
                "loopback must never use SOCKS5: {}",
                target
            );
        }
        for target in ["wss://relay.iyou.me", "relay.iyou.me:443", "127.0.0.2:9001"] {
            assert!(!is_loopback_exempt(target), "expected non-exempt: {}", target);
        }
    }

    #[test]
    fn test_should_use_socks5_modes_onion_and_route_all() {
        let onion = "wss://abcdef0123456789abcdef0123456789abcdef0123456789abcdef01.onion:443";
        assert!(!should_use_socks5(onion, &test_prefs("disabled", true)));
        assert!(should_use_socks5(onion, &test_prefs("auto", false)));
        assert!(should_use_socks5(onion, &test_prefs("custom", false)));

        let clearnet = "wss://relay.iyou.me";
        assert!(!should_use_socks5(clearnet, &test_prefs("auto", false)));
        assert!(!should_use_socks5(clearnet, &test_prefs("custom", false)));
        assert!(should_use_socks5(clearnet, &test_prefs("auto", true)));
        assert!(should_use_socks5(clearnet, &test_prefs("custom", true)));
        assert!(!should_use_socks5(clearnet, &test_prefs("disabled", true)));
        assert!(!should_use_socks5(clearnet, &test_prefs("disabled", false)));
    }

    #[test]
    fn test_validate_socks_endpoint() {
        assert_eq!(
            validate_socks_endpoint("127.0.0.1:9050").unwrap(),
            "127.0.0.1:9050"
        );
        assert_eq!(
            validate_socks_endpoint("[::1]:9150").unwrap(),
            "[::1]:9150"
        );
        assert_eq!(
            validate_socks_endpoint("  socks.local:1080 ").unwrap(),
            "socks.local:1080"
        );
        for bad in [
            "",
            "127.0.0.1",
            "127.0.0.1:0",
            "127.0.0.1:notaport",
            "user:pass@127.0.0.1:9050",
            "http://127.0.0.1:9050",
            "127.0.0.1:9050/path",
        ] {
            assert!(
                validate_socks_endpoint(bad).is_err(),
                "expected rejection: {:?}",
                bad
            );
        }
    }

    #[test]
    fn test_user_preferences_backward_compatible_without_proxy_fields() {
        let mut value = serde_json::to_value(UserPreferences::default()).unwrap();
        let obj = value.as_object_mut().unwrap();
        obj.remove("tor_mode");
        obj.remove("custom_socks_endpoint");
        obj.remove("route_all_outbound");

        let prefs: UserPreferences = serde_json::from_value(value).unwrap();
        assert_eq!(prefs.tor_mode, "disabled");
        assert_eq!(
            prefs.custom_socks_endpoint,
            Some("127.0.0.1:9050".to_string())
        );
        assert!(!prefs.route_all_outbound);
    }

    #[test]
    fn test_resolve_active_socks5_endpoint_custom_and_disabled() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let mut custom = test_prefs("custom", false);
        custom.custom_socks_endpoint = Some("192.168.1.20:1080".to_string());
        assert_eq!(
            runtime.block_on(resolve_active_socks5_endpoint(&custom)).unwrap(),
            "192.168.1.20:1080"
        );

        custom.custom_socks_endpoint = None;
        assert_eq!(
            runtime.block_on(resolve_active_socks5_endpoint(&custom)).unwrap(),
            "127.0.0.1:9050"
        );

        custom.custom_socks_endpoint = Some("user:pass@127.0.0.1:9050".to_string());
        assert!(runtime.block_on(resolve_active_socks5_endpoint(&custom)).is_err());

        assert!(
            runtime
                .block_on(resolve_active_socks5_endpoint(&test_prefs("disabled", false)))
                .is_err()
        );
    }
}
