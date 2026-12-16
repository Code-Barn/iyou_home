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

// ---------------------------------------------------------------------------
// Blossom / BUD-01 Local Blob Server (Primary Data Plane)
//
// This module implements a minimal, database-free Blossom-compatible server
// bound to 127.0.0.1:9002. It is the exclusive local personal blob storage
// tier for iyou_home — a lean Personal Data Store (PDS).
//
// Architectural invariants enforced here:
//   • No embedded Postgres or SQLite — all blobs are written directly to
//     the local filesystem under {app_local_data_dir}/blobs/{sha256_hex}.
//   • Content-addressed via SHA-256 — the upload path IS the hex digest
//     of the body; the server re-computes and validates this on PUT.
//   • No IPFS node, DHT discovery, or P2P transport layer is embedded.
//     IPFS belongs strictly at cloud boundaries (iyou_idp downloads,
//     server-side governance anchors).
//   • Private Network Access (PNA) headers are mandatory for browser
//     pre-flight compliance (Safari/Chrome require
//     Access-Control-Allow-Private-Network: true when a public HTTPS
//     portal fetches from a loopback origin).
//
// References:
//   BUD-01: https://github.com/hzrd149/blossom/blob/master/bud-01.md
// ---------------------------------------------------------------------------

use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Path, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use base64::Engine as _;
use k256::schnorr::{Signature as SchnorrSignature, VerifyingKey as SecpVerifyingKey};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::fs;
use tokio::sync::watch;

/// Maximum permitted clock skew (seconds) on NIP-98 / BUD-01 auth events (±300s).
pub const BLOSSOM_AUTH_MAX_SKEW_SECS: i64 = 300;

#[derive(Clone)]
pub struct BlossomState {
    blobs_dir: PathBuf,
    custom_origin: Option<String>,
    allow_localhost_dev: bool,
    /// Dynamic resolver returning eligible (non-L0) enclave secp256k1 pubkeys
    /// authorized to `PUT` / `DELETE` media blobs.
    allowed_pubkeys_loader: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
}

/// Verify a BUD-01 (`kind: 24242`) or NIP-98 (`kind: 27235`) signed
/// `Authorization: Nostr <base64>` header on mutating Blossom endpoints
/// (`PUT` / `DELETE`).
pub fn verify_blossom_nip98_auth(
    auth_header: Option<&str>,
    expected_method: &str,
    expected_hash: &str,
    expected_host: &str,
    allowed_pubkeys_hex: &[String],
    now_unix: i64,
) -> Result<(), (StatusCode, String)> {
    let raw = auth_header
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                "Missing Authorization: Nostr <base64> header".to_string(),
            )
        })?;

    let b64_payload = raw
        .strip_prefix("Nostr ")
        .or_else(|| raw.strip_prefix("nostr "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                "Authorization header must use 'Nostr <base64>' scheme".to_string(),
            )
        })?;

    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64_payload)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64_payload))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(b64_payload))
        .map_err(|_| {
            (
                StatusCode::UNAUTHORIZED,
                "Invalid base64 payload in Authorization header".to_string(),
            )
        })?;

    let event: serde_json::Value = serde_json::from_slice(&decoded).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            "Invalid JSON event in Authorization header".to_string(),
        )
    })?;

    let kind = event.get("kind").and_then(|v| v.as_i64()).unwrap_or(-1);
    if kind != 27235 && kind != 24242 {
        return Err((
            StatusCode::UNAUTHORIZED,
            format!(
                "Unsupported auth event kind {} (expected NIP-98 kind 27235 or BUD-01 kind 24242)",
                kind
            ),
        ));
    }

    let pubkey = event
        .get("pubkey")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "Auth event missing pubkey".to_string()))?;

    if !allowed_pubkeys_hex
        .iter()
        .any(|k| k.eq_ignore_ascii_case(&pubkey))
    {
        return Err((
            StatusCode::FORBIDDEN,
            "Auth event pubkey is not an authorized enclave persona".to_string(),
        ));
    }

    let created_at = event
        .get("created_at")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "Auth event missing created_at".to_string()))?;

    if (now_unix - created_at).abs() > BLOSSOM_AUTH_MAX_SKEW_SECS {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Auth event timestamp expired or outside allowed clock skew".to_string(),
        ));
    }

    let tags_val = event
        .get("tags")
        .and_then(|v| v.as_array())
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "Auth event missing tags array".to_string()))?;

    let find_tag = |name: &str| -> Option<String> {
        tags_val.iter().find_map(|tag| {
            let arr = tag.as_array()?;
            if arr.first()?.as_str()? == name {
                arr.get(1)?.as_str().map(String::from)
            } else {
                None
            }
        })
    };

    if kind == 27235 {
        // NIP-98 HTTP Auth: require matching `method` and `u` tags (and optional `x` hash tag).
        let tag_method = find_tag("method").ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                "NIP-98 auth event missing 'method' tag".to_string(),
            )
        })?;
        if !tag_method.eq_ignore_ascii_case(expected_method) {
            return Err((
                StatusCode::FORBIDDEN,
                format!(
                    "NIP-98 method mismatch: expected {}, got {}",
                    expected_method, tag_method
                ),
            ));
        }

        let tag_u = find_tag("u").ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                "NIP-98 auth event missing 'u' URL tag".to_string(),
            )
        })?;
        let u_lower = tag_u.trim().to_ascii_lowercase();
        let expected_path = format!("/{}", expected_hash.to_ascii_lowercase());
        let expected_host_lower = expected_host.trim().to_ascii_lowercase();
        if !u_lower.contains(&expected_host_lower) || !u_lower.ends_with(&expected_path) {
            return Err((
                StatusCode::FORBIDDEN,
                "NIP-98 'u' tag does not match target host and blob hash".to_string(),
            ));
        }
        if let Some(tag_x) = find_tag("x") {
            if !tag_x.eq_ignore_ascii_case(expected_hash) {
                return Err((
                    StatusCode::FORBIDDEN,
                    "NIP-98 'x' hash tag does not match target blob hash".to_string(),
                ));
            }
        }
    } else {
        // BUD-01 Blossom Auth (kind 24242): require matching `t` action (`upload`/`delete`),
        // `x` SHA-256 hash tag, and optional `expiration` check.
        let expected_t = if expected_method.eq_ignore_ascii_case("PUT") {
            "upload"
        } else {
            "delete"
        };
        let tag_t = find_tag("t").ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                "BUD-01 auth event missing 't' action tag".to_string(),
            )
        })?;
        if !tag_t.eq_ignore_ascii_case(expected_t) {
            return Err((
                StatusCode::FORBIDDEN,
                format!(
                    "BUD-01 action mismatch: expected '{}', got '{}'",
                    expected_t, tag_t
                ),
            ));
        }
        let tag_x = find_tag("x").ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                "BUD-01 auth event missing 'x' hash tag".to_string(),
            )
        })?;
        if !tag_x.eq_ignore_ascii_case(expected_hash) {
            return Err((
                StatusCode::FORBIDDEN,
                "BUD-01 'x' hash tag does not match target blob hash".to_string(),
            ));
        }
        if let Some(exp_str) = find_tag("expiration") {
            if let Ok(exp_ts) = exp_str.parse::<i64>() {
                if now_unix >= exp_ts {
                    return Err((
                        StatusCode::UNAUTHORIZED,
                        "BUD-01 auth event has expired".to_string(),
                    ));
                }
            }
        }
    }

    let content = event.get("content").and_then(|v| v.as_str()).unwrap_or("");
    let canonical = serde_json::json!([0, pubkey, created_at, kind, tags_val, content]);
    let canonical_json = serde_json::to_string(&canonical).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            "Failed to serialize canonical auth event".to_string(),
        )
    })?;
    let event_hash = Sha256::digest(canonical_json.as_bytes());
    let computed_id = hex::encode(event_hash);

    let claimed_id = event
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !claimed_id.eq_ignore_ascii_case(&computed_id) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Auth event id does not match canonical SHA-256 hash".to_string(),
        ));
    }

    let sig_hex = event
        .get("sig")
        .and_then(|v| v.as_str())
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "Auth event missing sig".to_string()))?;
    let sig_bytes = hex::decode(sig_hex).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            "Auth event signature is not valid hex".to_string(),
        )
    })?;
    let sig = SchnorrSignature::try_from(sig_bytes.as_slice()).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            "Auth event signature has invalid length".to_string(),
        )
    })?;

    let pk_bytes = hex::decode(&pubkey).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            "Auth event pubkey is not valid hex".to_string(),
        )
    })?;
    let vk = SecpVerifyingKey::from_bytes(&pk_bytes).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            "Auth event pubkey is not a valid secp256k1 x-only key".to_string(),
        )
    })?;

    vk.verify_raw(&event_hash, &sig).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            "Auth event BIP-340 Schnorr signature verification failed".to_string(),
        )
    })?;

    Ok(())
}

/// Axum middleware enforcing SEC-006 `Host` (`:9002`) validation and strict
/// `Origin` allowlisting (never reflecting `*` or granting PNA to untrusted origins).
async fn blossom_security_middleware(
    State(state): State<BlossomState>,
    req: axum::extract::Request<Body>,
    next: Next,
) -> Response {
    let host_hdr = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    match host_hdr {
        Some(h) if crate::bridge::is_allowed_host_for_port(h, 9002) => {}
        _ => {
            return (StatusCode::FORBIDDEN, "Host forbidden").into_response();
        }
    }

    let origin_hdr = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string());

    let validated_origin = match origin_hdr {
        Some(ref o) => {
            if crate::bridge::is_allowed_origin_with_policy(
                o,
                state.custom_origin.as_deref(),
                state.allow_localhost_dev,
            ) {
                Some(o.clone())
            } else {
                return (StatusCode::FORBIDDEN, "Origin forbidden").into_response();
            }
        }
        None => {
            // Browser OPTIONS preflights always carry Origin; reject Origin-less OPTIONS.
            if req.method() == Method::OPTIONS {
                return (StatusCode::FORBIDDEN, "Origin forbidden").into_response();
            }
            None
        }
    };

    let mut res = next.run(req).await;
    if let Some(ref origin) = validated_origin {
        if let Ok(val) = HeaderValue::from_str(origin) {
            res.headers_mut()
                .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
        }
        res.headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Origin"));
        res.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, PUT, HEAD, DELETE, OPTIONS"),
        );
        res.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("content-type, authorization"),
        );
        res.headers_mut().insert(
            HeaderName::from_static("access-control-allow-private-network"),
            HeaderValue::from_static("true"),
        );
    }
    res
}

pub fn build_blossom_router(state: BlossomState) -> Router {
    Router::new()
        .route(
            "/:hash",
            get(handle_get)
                .head(handle_head)
                .put(handle_put)
                .delete(handle_delete)
                .options(handle_options),
        )
        .route(
            "/:hash/",
            get(handle_get)
                .head(handle_head)
                .put(handle_put)
                .delete(handle_delete)
                .options(handle_options),
        )
        .route("/", get(handle_health).options(handle_options))
        .route("/health", get(handle_health).options(handle_options))
        .layer(DefaultBodyLimit::max(100 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            blossom_security_middleware,
        ))
        .with_state(state)
}

pub async fn start_blossom_server(
    blobs_dir: PathBuf,
    shutdown_rx: watch::Receiver<bool>,
    custom_origin: Option<String>,
    allow_localhost_dev: bool,
    allowed_pubkeys_loader: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
) {
    if let Err(e) = fs::create_dir_all(&blobs_dir).await {
        eprintln!("[WARN] Failed to create blobs directory {:?}: {}", blobs_dir, e);
        return;
    }

    let state = BlossomState {
        blobs_dir,
        custom_origin,
        allow_localhost_dev,
        allowed_pubkeys_loader,
    };

    let app = build_blossom_router(state);

    let (listener_v4, listener_v6) = match crate::bridge::bind_dual_loopback(9002) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("[WARN] Failed to bind Blossom server on 127.0.0.1:9002: {}. Blossom server will not be available.", e);
            return;
        }
    };

    if listener_v6.is_some() {
        println!("Blossom server listening on http://127.0.0.1:9002 and http://[::1]:9002");
    } else {
        println!("Blossom server listening on http://127.0.0.1:9002");
    }

    let mut rx_v4 = shutdown_rx.clone();
    let app_v4 = app.clone();
    let serve_v4 = async move {
        if let Err(e) = axum::serve(listener_v4, app_v4.into_make_service())
            .with_graceful_shutdown(async move {
                let _ = rx_v4.changed().await;
            })
            .await
        {
            eprintln!("[WARN] Blossom IPv4 server exited with error: {}", e);
        }
    };

    if let Some(listener_v6) = listener_v6 {
        let mut rx_v6 = shutdown_rx;
        let serve_v6 = async move {
            if let Err(e) = axum::serve(listener_v6, app.into_make_service())
                .with_graceful_shutdown(async move {
                    let _ = rx_v6.changed().await;
                })
                .await
            {
                eprintln!("[WARN] Blossom IPv6 server exited with error: {}", e);
            }
        };
        tokio::join!(serve_v4, serve_v6);
    } else {
        serve_v4.await;
    }
    println!("Blossom server shutting down");
}

async fn handle_health(State(state): State<BlossomState>) -> impl IntoResponse {
    let diag = probe_blossom_status(&state.blobs_dir);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(diag.to_string()))
        .unwrap()
        .into_response()
}

async fn handle_options() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .body(Body::default())
        .unwrap()
}

async fn handle_get(
    Path(hash): Path<String>,
    State(state): State<BlossomState>,
) -> impl IntoResponse {
    if !is_valid_hash(&hash) {
        return (StatusCode::BAD_REQUEST, "Invalid hash format").into_response();
    }

    let file_path = state.blobs_dir.join(&hash);

    match fs::read(&file_path).await {
        Ok(data) => {
            let mime = detect_mime_type(&data);
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, mime)
                .body(Body::from(data))
                .unwrap()
                .into_response()
        }
        Err(_) => (StatusCode::NOT_FOUND, "Not found").into_response(),
    }
}

async fn handle_head(
    Path(hash): Path<String>,
    State(state): State<BlossomState>,
) -> impl IntoResponse {
    if !is_valid_hash(&hash) {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let file_path = state.blobs_dir.join(&hash);

    match fs::metadata(&file_path).await {
        Ok(meta) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_LENGTH, meta.len().to_string())
            .body(Body::default())
            .unwrap()
            .into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn handle_put(
    Path(hash): Path<String>,
    State(state): State<BlossomState>,
    headers: HeaderMap,
    req: axum::extract::Request<Body>,
) -> impl IntoResponse {
    if !is_valid_hash(&hash) {
        return (StatusCode::BAD_REQUEST, "Invalid hash format").into_response();
    }

    let auth_hdr = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let host_hdr = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1:9002");
    let allowed_pubkeys = (state.allowed_pubkeys_loader)();
    let now_unix = chrono::Utc::now().timestamp();
    if let Err((status, msg)) =
        verify_blossom_nip98_auth(auth_hdr, "PUT", &hash, host_hdr, &allowed_pubkeys, now_unix)
    {
        return (status, msg).into_response();
    }

    let max_size: usize = 100 * 1024 * 1024;

    let body_bytes = match axum::body::to_bytes(req.into_body(), max_size).await {
        Ok(b) => b.to_vec(),
        Err(e) => {
            eprintln!("Blossom body read error: {}", e);
            return (StatusCode::PAYLOAD_TOO_LARGE, "Body too large").into_response();
        }
    };

    if body_bytes.is_empty() {
        return (StatusCode::BAD_REQUEST, "Empty body").into_response();
    }

    let mut hasher = Sha256::new();
    hasher.update(&body_bytes);
    let computed = format!("{:x}", hasher.finalize());

    if computed != hash {
        return (StatusCode::UNPROCESSABLE_ENTITY, format!("Hash mismatch")).into_response();
    }

    let file_path = state.blobs_dir.join(&hash);

    match fs::write(&file_path, &body_bytes).await {
        Ok(_) => (StatusCode::CREATED, "OK").into_response(),
        Err(e) => {
            eprintln!("Blossom write error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Write failed").into_response()
        }
    }
}

async fn handle_delete(
    Path(hash): Path<String>,
    State(state): State<BlossomState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_valid_hash(&hash) || hash != hash.to_ascii_lowercase() {
        return (StatusCode::BAD_REQUEST, "Invalid hash format").into_response();
    }

    let auth_hdr = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let host_hdr = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1:9002");
    let allowed_pubkeys = (state.allowed_pubkeys_loader)();
    let now_unix = chrono::Utc::now().timestamp();
    if let Err((status, msg)) =
        verify_blossom_nip98_auth(auth_hdr, "DELETE", &hash, host_hdr, &allowed_pubkeys, now_unix)
    {
        return (status, msg).into_response();
    }

    let file_path = state.blobs_dir.join(&hash);

    match fs::metadata(&file_path).await {
        Ok(meta) if meta.is_file() => match fs::remove_file(&file_path).await {
            Ok(_) => (StatusCode::OK, "Deleted").into_response(),
            Err(e) => {
                eprintln!("Blossom delete error: {}", e);
                (StatusCode::INTERNAL_SERVER_ERROR, "Delete failed").into_response()
            }
        },
        Ok(_) => (StatusCode::CONFLICT, "Path is not a blob file").into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Not found").into_response(),
    }
}

pub fn is_valid_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit())
}

pub fn detect_mime_type(data: &[u8]) -> &'static str {
    if data.len() >= 4 {
        let magic: [u8; 4] = [data[0], data[1], data[2], data[3]];
        match &magic {
            b"\x89PNG" => return "image/png",
            b"GIF8" => return "image/gif",
            b"RIFF" if data.len() > 12 && &data[8..12] == b"WEBP" => return "image/webp",
            b"%PDF" => return "application/pdf",
            b"PK\x03\x04" => return "application/zip",
            _ => {}
        }
    }
    if data.len() >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff {
        return "image/jpeg";
    }
    if data.len() >= 2 && data[0] == b'B' && data[1] == b'M' {
        return "image/bmp";
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let trimmed = s.trim_start();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            if serde_json::from_slice::<serde_json::Value>(data).is_ok() {
                return "application/json";
            }
        }
        if trimmed.starts_with('<') {
            if trimmed.starts_with("<?xml") || trimmed.starts_with("<svg") {
                return "image/svg+xml";
            }
            return "application/xml";
        }
        if s.is_ascii()
            || s.chars()
                .all(|c| c.is_ascii() || c == '\n' || c == '\r' || c == '\t')
        {
            return "text/plain; charset=utf-8";
        }
    }
    "application/octet-stream"
}

/// Mirror a single blob from a remote Blossom server into the local store.
/// Returns `true` if the blob was fetched and written (or already existed),
/// `false` if the remote was unreachable, and an error on validation failure.
pub async fn mirror_blob_from_remote(
    hash: &str,
    remote_url: &str,
    blobs_dir: &PathBuf,
    prefs: &crate::UserPreferences,
) -> Result<bool, String> {
    if !is_valid_hash(hash) {
        return Err(format!("Invalid hash format: {}", hash));
    }

    let local_path = blobs_dir.join(hash);
    if local_path.exists() {
        return Ok(true);
    }

    let url = format!("{}/{}", remote_url.trim_end_matches('/'), hash);
    let client = crate::network::build_outbound_http_client(
        &url,
        prefs,
        std::time::Duration::from_secs(30),
    )
    .map_err(|e| format!("Failed to build HTTP client: {}", e))?;

    let response = match client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Blossom mirror fetch failed for {}: {}", hash, e);
            return Ok(false);
        }
    };

    if !response.status().is_success() {
        eprintln!(
            "Blossom mirror returned {} for {}",
            response.status(),
            hash
        );
        return Ok(false);
    }

    let bytes = response
        .bytes()
        .await
        .map_err(|e| format!("Failed to read response body: {}", e))?;

    let computed = format!("{:x}", Sha256::digest(&bytes));
    if computed != hash {
        return Err(format!(
            "SHA-256 mismatch: expected {}, got {}",
            hash, computed
        ));
    }

    if let Some(parent) = local_path.parent() {
        fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("Failed to create blobs directory: {}", e))?;
    }

    fs::write(&local_path, &bytes)
        .await
        .map_err(|e| format!("Failed to write blob: {}", e))?;

    Ok(true)
}

/// Check local Blossom media storage directory metrics (blobs count, total bytes).
pub fn probe_blossom_status(blobs_dir: &std::path::Path) -> serde_json::Value {
    let mut count = 0usize;
    let mut total_bytes = 0u64;
    if let Ok(entries) = std::fs::read_dir(blobs_dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    count += 1;
                    total_bytes += meta.len();
                }
            }
        }
    }
    serde_json::json!({
        "status": "ready",
        "service": "Blossom BUD-01 Personal Data Store",
        "port": 9002,
        "protocol": "BUD-01",
        "blobs_count": count,
        "storage_bytes": total_bytes
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_probe_blossom_status() {
        let temp_dir = std::env::temp_dir().join("test_blossom_probe");
        let _ = std::fs::create_dir_all(&temp_dir);
        let dummy_hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        std::fs::write(temp_dir.join(dummy_hash), b"hello world").unwrap();

        let diag = probe_blossom_status(&temp_dir);
        assert_eq!(diag["status"], "ready");
        assert_eq!(diag["port"], 9002);
        assert_eq!(diag["protocol"], "BUD-01");
        assert_eq!(diag["blobs_count"], 1);
        assert_eq!(diag["storage_bytes"], 11);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_is_valid_hash() {
        assert!(is_valid_hash("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        assert!(!is_valid_hash("short"));
        assert!(!is_valid_hash("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015az")); // non-hex 'z'
    }

    #[test]
    fn test_detect_mime_type() {
        assert_eq!(detect_mime_type(b"\x89PNG\r\n\x1a\n"), "image/png");
        assert_eq!(detect_mime_type(b"GIF89a"), "image/gif");
        assert_eq!(detect_mime_type(b"%PDF-1.4"), "application/pdf");
        assert_eq!(detect_mime_type(b"{\"key\":\"value\"}"), "application/json");
        assert_eq!(detect_mime_type(b"Hello world text"), "text/plain; charset=utf-8");
    }

    fn sign_test_nostr_auth(
        sk: &k256::schnorr::SigningKey,
        kind: i64,
        created_at: i64,
        tags: serde_json::Value,
    ) -> String {
        let pubkey = hex::encode(sk.verifying_key().to_bytes());
        let canonical = serde_json::json!([0, pubkey, created_at, kind, tags, ""]);
        let hash = Sha256::digest(canonical.to_string().as_bytes());
        let id = hex::encode(hash);
        let sig = sk.sign_raw(&hash, &Default::default()).expect("schnorr sign");
        let ev = serde_json::json!({
            "id": id,
            "pubkey": pubkey,
            "created_at": created_at,
            "kind": kind,
            "tags": tags,
            "content": "",
            "sig": hex::encode(sig.to_bytes()),
        });
        format!(
            "Nostr {}",
            base64::engine::general_purpose::STANDARD.encode(ev.to_string().as_bytes())
        )
    }

    #[test]
    fn test_sec006_blossom_nip98_and_bud01_auth_enforcement() {
        let sk = k256::schnorr::SigningKey::from_bytes(&[0x11u8; 32]).unwrap();
        let other_sk = k256::schnorr::SigningKey::from_bytes(&[0x22u8; 32]).unwrap();
        let pubkey_hex = hex::encode(sk.verifying_key().to_bytes());
        let allowed = vec![pubkey_hex];
        let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let now = 1_760_000_000i64;

        // 1. Missing Authorization header -> 401 Unauthorized
        let err = verify_blossom_nip98_auth(None, "PUT", hash, "127.0.0.1:9002", &allowed, now)
            .unwrap_err();
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);

        // 2. Valid NIP-98 (kind 27235) PUT auth passes
        let nip98_put = sign_test_nostr_auth(
            &sk,
            27235,
            now,
            serde_json::json!([
                ["u", format!("http://127.0.0.1:9002/{}", hash)],
                ["method", "PUT"],
                ["x", hash]
            ]),
        );
        assert!(verify_blossom_nip98_auth(
            Some(&nip98_put),
            "PUT",
            hash,
            "127.0.0.1:9002",
            &allowed,
            now
        )
        .is_ok());

        // 3. Replaying PUT token against DELETE fails with 403 Forbidden
        let err_method = verify_blossom_nip98_auth(
            Some(&nip98_put),
            "DELETE",
            hash,
            "127.0.0.1:9002",
            &allowed,
            now,
        )
        .unwrap_err();
        assert_eq!(err_method.0, StatusCode::FORBIDDEN);

        // 4. Unauthorized signer pubkey fails with 403 Forbidden
        let rogue_put = sign_test_nostr_auth(
            &other_sk,
            27235,
            now,
            serde_json::json!([
                ["u", format!("http://127.0.0.1:9002/{}", hash)],
                ["method", "PUT"]
            ]),
        );
        let err_rogue = verify_blossom_nip98_auth(
            Some(&rogue_put),
            "PUT",
            hash,
            "127.0.0.1:9002",
            &allowed,
            now,
        )
        .unwrap_err();
        assert_eq!(err_rogue.0, StatusCode::FORBIDDEN);

        // 5. Within ±300s skew passes; > 300s skew fails with 401 Unauthorized
        let boundary_put = sign_test_nostr_auth(
            &sk,
            27235,
            now - 300,
            serde_json::json!([
                ["u", format!("http://127.0.0.1:9002/{}", hash)],
                ["method", "PUT"]
            ]),
        );
        assert!(verify_blossom_nip98_auth(
            Some(&boundary_put),
            "PUT",
            hash,
            "127.0.0.1:9002",
            &allowed,
            now
        )
        .is_ok());

        let stale_put = sign_test_nostr_auth(
            &sk,
            27235,
            now - 301,
            serde_json::json!([
                ["u", format!("http://127.0.0.1:9002/{}", hash)],
                ["method", "PUT"]
            ]),
        );
        let err_stale = verify_blossom_nip98_auth(
            Some(&stale_put),
            "PUT",
            hash,
            "127.0.0.1:9002",
            &allowed,
            now
        )
        .unwrap_err();
        assert_eq!(err_stale.0, StatusCode::UNAUTHORIZED);

        // 6. Valid BUD-01 (kind 24242) DELETE auth passes
        let bud01_del = sign_test_nostr_auth(
            &sk,
            24242,
            now,
            serde_json::json!([
                ["t", "delete"],
                ["x", hash],
                ["expiration", (now + 60).to_string()]
            ]),
        );
        assert!(verify_blossom_nip98_auth(
            Some(&bud01_del),
            "DELETE",
            hash,
            "127.0.0.1:9002",
            &allowed,
            now
        )
        .is_ok());
    }

    #[tokio::test]
    async fn test_sec006_blossom_router_enforces_host_origin_and_put_auth_while_get_stays_open() {
        let dir = std::env::temp_dir().join(format!("iyou_blossom_sec006_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let body = b"abc";
        let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        std::fs::write(dir.join(hash), body).unwrap();

        let sk = k256::schnorr::SigningKey::from_bytes(&[0x33u8; 32]).unwrap();
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let state = BlossomState {
            blobs_dir: dir.clone(),
            custom_origin: None,
            allow_localhost_dev: false,
            allowed_pubkeys_loader: Arc::new(move || vec![pk_hex.clone()]),
        };
        let app = build_blossom_router(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let base_url = format!("http://127.0.0.1:{}/{}", addr.port(), hash);

        // 1. Disallowed Host -> 403 Forbidden
        let res = client
            .get(&base_url)
            .header(header::HOST, "evil.rebind.test:9002")
            .header(header::ORIGIN, "https://wun.iyou.me")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert!(res.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());

        // 2. Disallowed Origin -> 403 Forbidden
        let res = client
            .get(&base_url)
            .header(header::HOST, "127.0.0.1:9002")
            .header(header::ORIGIN, "https://evil.example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // 3. GET with valid Host (:9002) + trusted Origin succeeds without auth & reflects exact Origin (never `*`)
        let res = client
            .get(&base_url)
            .header(header::HOST, "127.0.0.1:9002")
            .header(header::ORIGIN, "https://wun.iyou.me")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("https://wun.iyou.me")
        );

        // 4. Unauthenticated PUT -> 401 Unauthorized
        let res = client
            .put(&base_url)
            .header(header::HOST, "127.0.0.1:9002")
            .header(header::ORIGIN, "https://wun.iyou.me")
            .body(body.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 5. Signed NIP-98 PUT -> 201 Created
        let now = chrono::Utc::now().timestamp();
        let auth = sign_test_nostr_auth(
            &sk,
            27235,
            now,
            serde_json::json!([
                ["u", format!("http://127.0.0.1:9002/{}", hash)],
                ["method", "PUT"],
                ["x", hash]
            ]),
        );
        let res = client
            .put(&base_url)
            .header(header::HOST, "127.0.0.1:9002")
            .header(header::ORIGIN, "https://wun.iyou.me")
            .header(header::AUTHORIZATION, auth)
            .body(body.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);

        // 6. Unauthenticated DELETE -> 401 Unauthorized
        let res = client
            .delete(&base_url)
            .header(header::HOST, "127.0.0.1:9002")
            .header(header::ORIGIN, "https://wun.iyou.me")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 7. Signed BUD-01 DELETE -> 200 OK
        let del_auth = sign_test_nostr_auth(
            &sk,
            24242,
            now,
            serde_json::json!([
                ["t", "delete"],
                ["x", hash],
                ["expiration", (now + 60).to_string()]
            ]),
        );
        let res = client
            .delete(&base_url)
            .header(header::HOST, "127.0.0.1:9002")
            .header(header::ORIGIN, "https://wun.iyou.me")
            .header(header::AUTHORIZATION, del_auth)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
