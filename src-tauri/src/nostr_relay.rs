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

use base64::{engine::general_purpose::STANDARD as base64, Engine as _};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server::{
    ErrorResponse as WsErrorResponse, Request as WsRequest, Response as WsResponse,
};
use tokio_tungstenite::tungstenite::Message;

/// Validate a Nostr Relay (`:9003`) WebSocket upgrade handshake against the
/// SEC-006 `Host` (`:9003`) and `Origin` allowlists.
pub fn validate_nostr_ws_upgrade(
    request: &WsRequest,
    response: WsResponse,
    custom_origin: Option<&str>,
    allow_localhost_dev: bool,
) -> Result<WsResponse, WsErrorResponse> {
    crate::bridge::validate_ws_upgrade_origin_for_port(
        request,
        response,
        9003,
        custom_origin,
        allow_localhost_dev,
    )
    .map(|(res, _origin)| res)
}

pub async fn start_relay(
    db_path: PathBuf,
    listener: TcpListener,
    listener_v6: Option<TcpListener>,
    mut shutdown_rx: watch::Receiver<bool>,
    vault_pubkey_b64: String,
    moderation_db_path: Option<PathBuf>,
    custom_origin: Option<String>,
    allow_localhost_dev: bool,
) {
    let db = match init_db(&db_path) {
        Ok(db) => Arc::new(Mutex::new(db)),
        Err(e) => {
            eprintln!("Nostr relay DB init failed: {}", e);
            return;
        }
    };

    if listener_v6.is_some() {
        println!("Nostr relay listening on 127.0.0.1:9003 and [::1]:9003");
    } else {
        println!("Nostr relay listening on 127.0.0.1:9003");
    }

    loop {
        tokio::select! {
            result = crate::bridge::accept_dual_loopback(&listener, listener_v6.as_ref()) => {
                match result {
                    Ok((stream, peer)) => {
                        println!("Nostr relay connection from {:?}", peer);
                        let db = db.clone();
                        let pubkey = vault_pubkey_b64.clone();
                        let moderation = moderation_db_path.clone();
                        let custom_origin = custom_origin.clone();
                        tokio::spawn(async move {
                            handle_connection(
                                stream,
                                db,
                                pubkey,
                                moderation,
                                custom_origin,
                                allow_localhost_dev,
                            )
                            .await;
                        });
                    }
                    Err(e) => {
                        eprintln!("Nostr relay accept error: {}", e);
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    println!("Nostr relay shutting down");
                    break;
                }
            }
        }
    }
}

fn init_db(path: &PathBuf) -> Result<rusqlite::Connection, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let conn = rusqlite::Connection::open(path).map_err(|e| e.to_string())?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS events (
            id TEXT PRIMARY KEY,
            pubkey TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            kind INTEGER NOT NULL,
            tags TEXT NOT NULL,
            content TEXT NOT NULL,
            sig TEXT NOT NULL,
            deleted INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_events_pubkey ON events(pubkey);
        CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);
        CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at);",
    )
    .map_err(|e| e.to_string())?;
    // Existing databases predating the RFC-003 moderation column get it
    // added in place so tombstones and queries stay consistent.
    ensure_deleted_column(&conn)?;
    Ok(conn)
}

/// Idempotently add the RFC-003 `deleted` (moderation tombstone) column to the
/// relay events table. Used by both the relay and the purge cascade
/// (`moderation::tombstone_and_purge`).
pub fn ensure_deleted_column(conn: &rusqlite::Connection) -> Result<(), String> {
    let has_deleted: bool = conn
        .prepare("PRAGMA table_info(events)")
        .map_err(|e| e.to_string())?
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .any(|name| name == "deleted");
    if !has_deleted {
        conn.execute(
            "ALTER TABLE events ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn handle_connection(
    stream: TcpStream,
    db: Arc<Mutex<rusqlite::Connection>>,
    vault_pubkey_b64: String,
    moderation_db_path: Option<PathBuf>,
    custom_origin: Option<String>,
    allow_localhost_dev: bool,
) {
    let ws_stream = match accept_hdr_async(stream, move |req: &WsRequest, res: WsResponse| {
        validate_nostr_ws_upgrade(req, res, custom_origin.as_deref(), allow_localhost_dev)
    })
    .await
    {
        Ok(ws) => ws,
        Err(e) => {
            eprintln!("Nostr WS handshake rejected/failed: {}", e);
            return;
        }
    };

    let (mut ws_sender, mut ws_receiver) = ws_stream.split();
    let mut subscriptions: Vec<String> = Vec::new();

    while let Some(Ok(msg)) = ws_receiver.next().await {
        if !msg.is_text() {
            continue;
        }

        let text = msg.to_text().unwrap().to_string();
        let parsed: Result<Value, _> = serde_json::from_str(&text);

        let arr = match parsed {
            Ok(Value::Array(a)) => a,
            _ => {
                let _ = ws_sender
                    .send(Message::Text("[\"NOTICE\",\"Expected JSON array\"]".into()))
                    .await;
                continue;
            }
        };

        if arr.is_empty() {
            continue;
        }

        let msg_type = arr[0].as_str().unwrap_or("");

        match msg_type {
            "EVENT" => {
                if arr.len() < 2 {
                    continue;
                }
                let event = &arr[1];
                let result =
                    verify_and_store_event(event, &db, &vault_pubkey_b64, moderation_db_path.as_deref());
                match result {
                    Ok(event_id) => {
                        let ok = format!("[\"OK\",\"{}\",true,\"\"]", event_id);
                        let _ = ws_sender.send(Message::Text(ok.into())).await;
                    }
                    Err(e) => {
                        let ok = format!("[\"OK\",\"\",false,\"{}\"]", e);
                        let _ = ws_sender.send(Message::Text(ok.into())).await;
                    }
                }
            }
            "REQ" => {
                if arr.len() < 3 {
                    continue;
                }
                let sub_id = arr[1].as_str().unwrap_or("").to_string();
                let filters: Vec<Value> = arr.iter().skip(2).cloned().collect();

                let events = query_events(&db, &filters);
                for event_str in &events {
                    let msg = format!("[\"EVENT\",\"{}\",{}]", sub_id, event_str);
                    let _ = ws_sender.send(Message::Text(msg.into())).await;
                }
                let eose = format!("[\"EOSE\",\"{}\"]", sub_id);
                let _ = ws_sender.send(Message::Text(eose.into())).await;
                subscriptions.push(sub_id);
            }
            "CLOSE" => {
                // Minimal: just ignore — subscriptions cleaned up on disconnect
            }
            _ => {
                let _ = ws_sender
                    .send(Message::Text(
                        "[\"NOTICE\",\"Unknown message type\"]".into(),
                    ))
                    .await;
            }
        }
    }
}

fn verify_and_store_event(
    event: &Value,
    db: &Arc<Mutex<rusqlite::Connection>>,
    vault_pubkey_b64: &str,
    moderation_db_path: Option<&std::path::Path>,
) -> Result<String, String> {
    let pubkey = event["pubkey"]
        .as_str()
        .ok_or("Missing pubkey")?
        .to_string();
    let kind = event["kind"].as_i64().ok_or("Missing kind")?;
    let created_at = event["created_at"].as_i64().ok_or("Missing created_at")?;
    let tags = event["tags"].as_array().ok_or("Missing tags")?;
    let content = event["content"].as_str().ok_or("Missing content")?;
    let event_id = event["id"].as_str().ok_or("Missing id")?;
    let sig = event["sig"].as_str().ok_or("Missing sig")?;

    if pubkey != vault_pubkey_b64 {
        return Err("Event pubkey does not match vault identity".to_string());
    }

    // RFC-003 §5.2 reject gate: banned identities are refused pre-store with
    // an `OK false BANNED: <reason>` frame before any signature work.
    if let Some(mod_path) = moderation_db_path {
        if mod_path.exists() {
            if let Ok(mod_conn) = rusqlite::Connection::open(mod_path) {
                if let Err(reason) = crate::moderation::reject_if_banned(&mod_conn, &pubkey) {
                    return Err(reason);
                }
            }
        }
    }

    // Recompute id
    let serialized = serde_json::to_string(&serde_json::json!([
        0, pubkey, created_at, kind, tags, content
    ]))
    .map_err(|_| "Serialization failed".to_string())?;

    let computed_id = Sha256::digest(serialized.as_bytes());
    let computed_id_b64 = base64.encode(computed_id);

    if computed_id_b64 != event_id {
        return Err("Event id mismatch".to_string());
    }

    // Verify signature
    let sig_bytes = base64
        .decode(sig.as_bytes())
        .map_err(|_| "Invalid sig encoding".to_string())?;
    let signature =
        Signature::from_slice(&sig_bytes).map_err(|_| "Invalid sig format".to_string())?;

    let id_bytes = base64
        .decode(event_id.as_bytes())
        .map_err(|_| "Invalid id encoding".to_string())?;

    let pubkey_bytes = base64
        .decode(&pubkey.as_bytes())
        .map_err(|_| "Invalid pubkey encoding".to_string())?;
    let pubkey_arr: [u8; 32] = pubkey_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "Invalid pubkey length".to_string())?;
    let verifying_key =
        VerifyingKey::from_bytes(&pubkey_arr).map_err(|_| "Invalid pubkey".to_string())?;

    verifying_key
        .verify(&id_bytes, &signature)
        .map_err(|_| "Signature verification failed".to_string())?;

    // Store
    let db = db.lock().map_err(|e| e.to_string())?;
    db.execute(
        "INSERT OR IGNORE INTO events (id, pubkey, created_at, kind, tags, content, sig) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        rusqlite::params![
            event_id,
            pubkey,
            created_at,
            kind,
            serde_json::to_string(tags).unwrap_or_default(),
            content,
            sig
        ],
    )
    .map_err(|e| e.to_string())?;

    Ok(event_id.to_string())
}

fn query_events(db: &Arc<Mutex<rusqlite::Connection>>, filters: &[Value]) -> Vec<String> {
    let db = match db.lock() {
        Ok(d) => d,
        Err(_) => return vec![],
    };

    // Extract limit from filters
    let mut limit: i64 = 100;
    for f in filters {
        if let Some(l) = f["limit"].as_i64() {
            limit = l.min(500);
        }
    }

    // Extract kind filter
    let kinds: Vec<i64> = filters
        .iter()
        .filter_map(|f| f["kinds"].as_array())
        .flatten()
        .filter_map(|k| k.as_i64())
        .collect();

    let mut query =
        String::from("SELECT id, pubkey, created_at, kind, tags, content, sig FROM events");
    let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();

    // RFC-003 tombstoned events are soft-deleted (`deleted = 1`) so they are
    // filtered out of every REQ response.
    let mut conditions: Vec<String> = vec!["deleted = 0".to_string()];

    if !kinds.is_empty() {
        let placeholders: Vec<String> = kinds.iter().map(|_| "?".to_string()).collect();
        conditions.push(format!("kind IN ({})", placeholders.join(",")));
        for k in &kinds {
            params.push(Box::new(*k));
        }
    }

    if !conditions.is_empty() {
        query.push_str(&format!(" WHERE {}", conditions.join(" AND ")));
    }

    query.push_str(" ORDER BY created_at DESC LIMIT ?");
    params.push(Box::new(limit));

    let param_refs: Vec<&dyn rusqlite::types::ToSql> = params.iter().map(|p| p.as_ref()).collect();

    let mut stmt = match db.prepare(&query) {
        Ok(s) => s,
        Err(_) => return vec![],
    };

    let rows = match stmt.query_map(param_refs.as_slice(), |row| {
        let id: String = row.get(0)?;
        let pubkey: String = row.get(1)?;
        let created_at: i64 = row.get(2)?;
        let kind: i64 = row.get(3)?;
        let tags: String = row.get(4)?;
        let content: String = row.get(5)?;
        let sig: String = row.get(6)?;
        Ok((id, pubkey, created_at, kind, tags, content, sig))
    }) {
        Ok(r) => r,
        Err(_) => return vec![],
    };

    rows.filter_map(|r| {
        r.ok()
            .map(|(id, pubkey, created_at, kind, tags, content, sig)| {
                let event = serde_json::json!({
                    "id": id,
                    "pubkey": pubkey,
                    "created_at": created_at,
                    "kind": kind,
                    "tags": serde_json::from_str::<Value>(&tags).unwrap_or(Value::Array(vec![])),
                    "content": content,
                    "sig": sig,
                });
                event.to_string()
            })
    })
    .collect()
}

/// Derive the vault's base64-encoded public key from a VerifyingKey.
/// Exposed for use by the Tauri command layer.
pub fn derive_vault_pubkey_from_verifying(vk: &VerifyingKey) -> Result<String, String> {
    Ok(base64.encode(vk.to_bytes()))
}

/// Batch-ingest Nostr events into the local SQLite store without signature
/// verification. Used by the Sync-to-Home pipeline for events already
/// validated by the upstream source. Returns the count of events written.
pub fn ingest_batch_events(
    events: &[Value],
    db: &Arc<Mutex<rusqlite::Connection>>,
) -> Result<usize, String> {
    let conn = db.lock().map_err(|e| e.to_string())?;
    let mut ingested = 0u32;

    for event in events {
        let id = match event["id"].as_str() {
            Some(v) => v,
            None => continue,
        };
        let pubkey = match event["pubkey"].as_str() {
            Some(v) => v,
            None => continue,
        };
        let kind = match event["kind"].as_i64() {
            Some(v) => v,
            None => continue,
        };
        let created_at = match event["created_at"].as_i64() {
            Some(v) => v,
            None => continue,
        };
        let tags = match event["tags"].as_array() {
            Some(v) => v,
            None => continue,
        };
        let content = match event["content"].as_str() {
            Some(v) => v,
            None => continue,
        };
        let sig = match event["sig"].as_str() {
            Some(v) => v,
            None => continue,
        };

        // INSERT OR IGNORE ensures idempotent writes on repeated syncs
        let result = conn.execute(
            "INSERT OR IGNORE INTO events (id, pubkey, created_at, kind, tags, content, sig) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                id,
                pubkey,
                created_at,
                kind,
                serde_json::to_string(tags).unwrap_or_default(),
                content,
                sig
            ],
        );

        if let Ok(changed) = result {
            if changed > 0 {
                ingested += 1;
            }
        }
    }

    Ok(ingested as usize)
}

/// Return the total number of events stored in the local relay.
pub fn count_events(db: &Arc<Mutex<rusqlite::Connection>>) -> Result<usize, String> {
    let conn = db.lock().map_err(|e| e.to_string())?;
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
        .map_err(|e| e.to_string())?;
    Ok(count as usize)
}

/// Check local Nostr relay metrics (database accessibility, events count, NIP support).
pub fn probe_relay_status(app_data_dir: &std::path::Path) -> serde_json::Value {
    let db_path = app_data_dir.join("nostr_events.db");
    let (db_exists, count) = if db_path.exists() {
        match rusqlite::Connection::open(&db_path) {
            Ok(conn) => {
                let c: i64 = conn
                    .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
                    .unwrap_or(0);
                (true, c as usize)
            }
            Err(_) => (true, 0),
        }
    } else {
        (false, 0)
    };

    serde_json::json!({
        "status": "ready",
        "service": "Local Nostr SQLite Relay",
        "port": 9003,
        "db_exists": db_exists,
        "events_count": count,
        "supported_nips": [1, 11]
    })
}

// ---------------------------------------------------------------------------
// Background Own-Author Relay Self-Healing & Blossom Media Mirroring
// ---------------------------------------------------------------------------

pub const OWN_AUTHOR_MIRROR_SUB_ID: &str = "iyou_own_author_mirror";
pub const OWN_AUTHOR_MIRROR_KINDS: &[i64] = &[0, 1, 3, 7, 1063, 1111, 1112, 30023, 30078];
pub const OWN_AUTHOR_MIRROR_SKEW_SECS: u64 = 300;
pub const DEFAULT_UPSTREAM_RELAY_URL: &str = "wss://relay.iyou.me";
pub const DEFAULT_UPSTREAM_BLOSSOM_URLS: &[&str] = &["https://cdn.iyou.me", "https://speed.iyou.me"];

fn is_loopback_relay_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    let without_scheme = lower
        .strip_prefix("wss://")
        .or_else(|| lower.strip_prefix("ws://"))
        .unwrap_or(&lower);
    let host_port = without_scheme.split('/').next().unwrap_or("");
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "0.0.0.0") || host.ends_with(".localhost")
}

/// Resolve the upstream Nostr relay URL from preferences (`custom_relay_url`,
/// then first non-loopback `wss://` entry in `relay_mesh`, else `wss://relay.iyou.me`).
/// Loopback URLs (`127.0.0.1`, `localhost`, `[::1]`) are strictly skipped to
/// prevent self-looping against the local `:9003` relay.
pub fn resolve_upstream_relay_url(
    custom_relay_url: Option<&str>,
    relay_mesh: &[String],
) -> String {
    if let Some(custom) = custom_relay_url.map(str::trim).filter(|s| !s.is_empty()) {
        if (custom.starts_with("wss://") || custom.starts_with("ws://"))
            && !is_loopback_relay_url(custom)
        {
            return custom.to_string();
        }
    }
    for entry in relay_mesh {
        let trimmed = entry.trim();
        if trimmed.starts_with("wss://") && !is_loopback_relay_url(trimmed) {
            return trimmed.to_string();
        }
    }
    DEFAULT_UPSTREAM_RELAY_URL.to_string()
}

/// Build the own-author Nostr `REQ` frame scoped strictly to the user's own
/// non-anchor `L1` and `L2+` pubkeys.
pub fn build_own_author_mirror_req(authors: &[String], last_author_mirror_at: Option<u64>) -> Value {
    let since = last_author_mirror_at
        .map(|ts| ts.saturating_sub(OWN_AUTHOR_MIRROR_SKEW_SECS))
        .unwrap_or(0);
    serde_json::json!([
        "REQ",
        OWN_AUTHOR_MIRROR_SUB_ID,
        {
            "authors": authors,
            "kinds": OWN_AUTHOR_MIRROR_KINDS,
            "since": since
        }
    ])
}

/// Extract Blossom SHA-256 hash from an `https://cdn.iyou.me/<64_hex>` or
/// `https://speed.iyou.me/<64_hex>` URL (ignoring optional file extension or query).
fn extract_blossom_url_hash(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim().trim_matches(|c: char| matches!(c, '"' | '\'' | ')' | ']' | ',' | ';'));
    for base in DEFAULT_UPSTREAM_BLOSSOM_URLS {
        let prefix = format!("{}/", base);
        if let Some(rest) = trimmed.strip_prefix(&prefix) {
            let segment = rest.split(['/', '?', '#', '.']).next().unwrap_or("");
            let candidate = segment.to_ascii_lowercase();
            if crate::blossom::is_valid_hash(&candidate) {
                return Some((candidate, (*base).to_string()));
            }
        }
    }
    None
}

/// Extract deduplicated Blossom SHA-256 blob references (`(hash_hex, optional_origin)`)
/// from Nostr event tags (`["x", "<64_hex>"]`, `["url", "..."]`, `["imeta", ...]`)
/// and content URLs pointing to `cdn.iyou.me` / `speed.iyou.me`.
pub fn extract_blossom_hashes_from_event(event: &Value) -> Vec<(String, Option<String>)> {
    let mut found: Vec<(String, Option<String>)> = Vec::new();
    let mut push_ref = |hash: String, origin: Option<String>| {
        if let Some(existing) = found.iter_mut().find(|(h, _)| *h == hash) {
            if existing.1.is_none() && origin.is_some() {
                existing.1 = origin;
            }
        } else {
            found.push((hash, origin));
        }
    };

    if let Some(tags) = event.get("tags").and_then(|t| t.as_array()) {
        for tag in tags {
            let Some(parts) = tag.as_array() else { continue };
            let Some(name) = parts.first().and_then(|v| v.as_str()) else { continue };
            match name {
                "x" => {
                    if let Some(h) = parts.get(1).and_then(|v| v.as_str()) {
                        let lower = h.trim().to_ascii_lowercase();
                        if crate::blossom::is_valid_hash(&lower) {
                            push_ref(lower, None);
                        }
                    }
                }
                "url" | "r" => {
                    if let Some(u) = parts.get(1).and_then(|v| v.as_str()) {
                        if let Some((h, origin)) = extract_blossom_url_hash(u) {
                            push_ref(h, Some(origin));
                        }
                    }
                }
                "imeta" => {
                    for entry in parts.iter().skip(1).filter_map(|v| v.as_str()) {
                        let mut tokens = entry.split_whitespace();
                        if let (Some(k), Some(v)) = (tokens.next(), tokens.next()) {
                            if k == "x" {
                                let lower = v.trim().to_ascii_lowercase();
                                if crate::blossom::is_valid_hash(&lower) {
                                    push_ref(lower, None);
                                }
                            } else if k == "url" {
                                if let Some((h, origin)) = extract_blossom_url_hash(v) {
                                    push_ref(h, Some(origin));
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(content) = event.get("content").and_then(|c| c.as_str()) {
        for token in content.split_whitespace() {
            if let Some((h, origin)) = extract_blossom_url_hash(token) {
                push_ref(h, Some(origin));
            }
        }
    }

    found
}

/// Fail-closed own-author event ingestion:
/// 1. Verifies NIP-01 SHA-256 event ID and BIP-340 Schnorr signature.
/// 2. Asserts `event.pubkey` is in `allowed_authors` (strictly rejecting any
///    third-party or Level 0 Anchor event).
/// 3. Ingests idempotently into the local SQLite relay via `INSERT OR IGNORE`.
/// 4. Extracts any referenced Blossom blob hashes for subsequent mirroring.
pub fn ingest_mirrored_author_event(
    event: &Value,
    allowed_authors: &[String],
    db: &Arc<Mutex<rusqlite::Connection>>,
) -> Result<(bool, Vec<(String, Option<String>)>), String> {
    crate::pairing_transport::verify_nostr_event_signature(event)?;

    let pubkey = event
        .get("pubkey")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .ok_or_else(|| "Mirrored event missing pubkey".to_string())?;

    if !allowed_authors
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&pubkey))
    {
        return Err(format!(
            "Rejected mirrored event: author {} is not in own mirrorable persona allowlist",
            pubkey
        ));
    }

    let written = ingest_batch_events(std::slice::from_ref(event), db)?;
    let blob_refs = extract_blossom_hashes_from_event(event);
    Ok((written > 0, blob_refs))
}

async fn mirror_missing_blobs(
    blob_refs: &[(String, Option<String>)],
    blobs_dir: &PathBuf,
    prefs: &crate::UserPreferences,
) -> u64 {
    let mut newly_mirrored = 0u64;
    for (hash, preferred_origin) in blob_refs {
        if blobs_dir.join(hash).exists() {
            continue;
        }
        let mut candidates: Vec<&str> = Vec::new();
        if let Some(ref origin) = preferred_origin {
            candidates.push(origin.as_str());
        }
        for base in DEFAULT_UPSTREAM_BLOSSOM_URLS {
            if !candidates.contains(base) {
                candidates.push(base);
            }
        }
        for base in candidates {
            match crate::blossom::mirror_blob_from_remote(hash, base, blobs_dir, prefs).await {
                Ok(true) => {
                    newly_mirrored += 1;
                    break;
                }
                Ok(false) => continue,
                Err(e) => {
                    eprintln!("[WARN] AuthorMirror blob {} verification failed from {}: {}", hash, base, e);
                    continue;
                }
            }
        }
    }
    newly_mirrored
}

fn current_unix_u64() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn persist_author_mirror_hwm(app: &tauri::AppHandle, new_hwm: u64) {
    let mut prefs = crate::load_preferences(app);
    let updated = prefs.last_author_mirror_at.unwrap_or(0).max(new_hwm);
    if prefs.last_author_mirror_at != Some(updated) {
        prefs.last_author_mirror_at = Some(updated);
        let _ = crate::save_preferences(app, &prefs);
    }
}

/// One-shot bounded `REQ` -> `EOSE` catch-up pass for own-author Nostr events
/// and referenced Blossom media blobs. Returns `{ events_mirrored,
/// blobs_mirrored, last_author_mirror_at }`.
pub async fn sync_own_author_events_once(
    app: &tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    use tauri::{Emitter, Manager};

    let vault = crate::vault::load_vault(app).map_err(|e| e.to_string())?;
    let authors = crate::vault::collect_mirrorable_nostr_pubkeys(&vault);
    let prefs = crate::load_preferences(app);
    if authors.is_empty() {
        let hwm = prefs.last_author_mirror_at.unwrap_or(0);
        return Ok(serde_json::json!({
            "events_mirrored": 0u64,
            "blobs_mirrored": 0u64,
            "last_author_mirror_at": hwm,
        }));
    }

    let app_data = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("Failed to resolve app data dir: {}", e))?;
    let db = Arc::new(Mutex::new(init_db(&app_data.join("nostr_events.db"))?));
    let blobs_dir = app_data.join("blobs");

    let relay_url =
        resolve_upstream_relay_url(prefs.custom_relay_url.as_deref(), &prefs.relay_mesh);
    let (ws_stream, _) = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        crate::network::connect_outbound_ws(&relay_url, &prefs),
    )
    .await
    .map_err(|_| format!("Timed out connecting to upstream relay {}", relay_url))?
    .map_err(|e| format!("Failed to connect to upstream relay {}: {}", relay_url, e))?;

    let (mut ws_sender, mut ws_receiver) = ws_stream.split();
    let req_frame = build_own_author_mirror_req(&authors, prefs.last_author_mirror_at);
    ws_sender
        .send(Message::Text(req_frame.to_string()))
        .await
        .map_err(|e| format!("Failed to send own-author REQ: {}", e))?;

    let mut events_mirrored = 0u64;
    let mut blobs_mirrored = 0u64;
    let mut max_ts = prefs.last_author_mirror_at.unwrap_or(0);

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let now_inst = tokio::time::Instant::now();
        if now_inst >= deadline {
            break;
        }
        let remaining = deadline - now_inst;
        let next_msg = match tokio::time::timeout(remaining, ws_receiver.next()).await {
            Ok(Some(Ok(msg))) => msg,
            Ok(Some(Err(e))) => {
                eprintln!("[WARN] AuthorMirror one-shot read error: {}", e);
                break;
            }
            Ok(None) | Err(_) => break,
        };

        let Message::Text(text) = next_msg else {
            continue;
        };
        let Ok(arr) = serde_json::from_str::<Vec<Value>>(&text) else {
            continue;
        };
        let frame_type = arr.first().and_then(|v| v.as_str()).unwrap_or("");
        let sub_id = arr.get(1).and_then(|v| v.as_str()).unwrap_or("");
        if sub_id != OWN_AUTHOR_MIRROR_SUB_ID {
            continue;
        }

        if frame_type == "EOSE" {
            break;
        }
        if frame_type == "EVENT" {
            if let Some(event) = arr.get(2) {
                match ingest_mirrored_author_event(event, &authors, &db) {
                    Ok((inserted, blob_refs)) => {
                        if inserted {
                            events_mirrored += 1;
                        }
                        if let Some(ts) = event.get("created_at").and_then(|v| v.as_u64()) {
                            max_ts = max_ts.max(ts);
                        }
                        if !blob_refs.is_empty() {
                            blobs_mirrored += mirror_missing_blobs(&blob_refs, &blobs_dir, &prefs).await;
                        }
                    }
                    Err(e) => {
                        eprintln!("[WARN] AuthorMirror rejected upstream event: {}", e);
                    }
                }
            }
        }
    }

    let close_frame = serde_json::json!(["CLOSE", OWN_AUTHOR_MIRROR_SUB_ID]);
    let _ = ws_sender.send(Message::Text(close_frame.to_string())).await;

    let final_hwm = max_ts.max(current_unix_u64());
    persist_author_mirror_hwm(app, final_hwm);

    let payload = serde_json::json!({
        "events_mirrored": events_mirrored,
        "blobs_mirrored": blobs_mirrored,
        "last_author_mirror_at": final_hwm,
    });
    let _ = app.emit("mirror://author-synced", &payload);
    Ok(payload)
}

/// Long-running background own-author Nostr relay & Blossom mirror worker.
/// Subscribes strictly to the user's non-anchor L1/L2+ pubkeys, verifies every
/// event fail-closed (NIP-01 + BIP-340 + author allowlist), ingests into local
/// SQLite (`:9003`), mirrors missing Blossom blobs (`:9002`), advances
/// `last_author_mirror_at`, and reconnects with bounded exponential backoff
/// (`5s` -> `60s`), exiting cleanly on `shutdown_rx` or vault wipe.
pub async fn start_own_author_mirror_loop(
    app: tauri::AppHandle,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    use tauri::{Emitter, Manager};

    let mut backoff_secs: u64 = 5;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        if crate::vault::vault_status(&app) != crate::vault::VaultStatus::Ready {
            break;
        }

        let vault = match crate::vault::load_vault(&app) {
            Ok(v) => v,
            Err(_) => break,
        };
        let authors = crate::vault::collect_mirrorable_nostr_pubkeys(&vault);
        if authors.is_empty() {
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => continue,
                _ = shutdown_rx.changed() => break,
            }
        }

        let app_data = match app.path().app_local_data_dir() {
            Ok(p) => p,
            Err(_) => break,
        };
        let db = match init_db(&app_data.join("nostr_events.db")) {
            Ok(conn) => Arc::new(Mutex::new(conn)),
            Err(e) => {
                eprintln!("[WARN] AuthorMirror failed to open local relay DB: {}", e);
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)) => {
                        backoff_secs = (backoff_secs * 2).min(60);
                        continue;
                    }
                    _ = shutdown_rx.changed() => break,
                }
            }
        };
        let blobs_dir = app_data.join("blobs");
        let prefs = crate::load_preferences(&app);
        let relay_url =
            resolve_upstream_relay_url(prefs.custom_relay_url.as_deref(), &prefs.relay_mesh);

        let ws_stream = match tokio::time::timeout(
            std::time::Duration::from_secs(15),
            crate::network::connect_outbound_ws(&relay_url, &prefs),
        )
        .await
        {
            Ok(Ok((ws, _))) => ws,
            Ok(Err(e)) => {
                eprintln!(
                    "[WARN] AuthorMirror connect to {} failed: {} — retrying in {}s",
                    relay_url, e, backoff_secs
                );
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)) => {
                        backoff_secs = (backoff_secs * 2).min(60);
                        continue;
                    }
                    _ = shutdown_rx.changed() => break,
                }
            }
            Err(_) => {
                eprintln!(
                    "[WARN] AuthorMirror connect to {} timed out — retrying in {}s",
                    relay_url, backoff_secs
                );
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)) => {
                        backoff_secs = (backoff_secs * 2).min(60);
                        continue;
                    }
                    _ = shutdown_rx.changed() => break,
                }
            }
        };

        let (mut ws_sender, mut ws_receiver) = ws_stream.split();
        let req_frame = build_own_author_mirror_req(&authors, prefs.last_author_mirror_at);
        if let Err(e) = ws_sender.send(Message::Text(req_frame.to_string())).await {
            eprintln!("[WARN] AuthorMirror REQ send failed: {}", e);
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)) => {
                    backoff_secs = (backoff_secs * 2).min(60);
                    continue;
                }
                _ = shutdown_rx.changed() => break,
            }
        }

        let mut session_events = 0u64;
        let mut session_blobs = 0u64;
        let mut current_hwm = prefs.last_author_mirror_at.unwrap_or(0);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        let close = serde_json::json!(["CLOSE", OWN_AUTHOR_MIRROR_SUB_ID]);
                        let _ = ws_sender.send(Message::Text(close.to_string())).await;
                        return;
                    }
                }
                msg_opt = ws_receiver.next() => {
                    match msg_opt {
                        Some(Ok(Message::Text(text))) => {
                            if crate::vault::vault_status(&app) != crate::vault::VaultStatus::Ready {
                                return;
                            }
                            let Ok(arr) = serde_json::from_str::<Vec<Value>>(&text) else {
                                continue;
                            };
                            let frame_type = arr.first().and_then(|v| v.as_str()).unwrap_or("");
                            let sub_id = arr.get(1).and_then(|v| v.as_str()).unwrap_or("");
                            if sub_id != OWN_AUTHOR_MIRROR_SUB_ID {
                                continue;
                            }
                            if frame_type == "EOSE" {
                                backoff_secs = 5;
                                let hwm = current_hwm.max(current_unix_u64());
                                current_hwm = hwm;
                                persist_author_mirror_hwm(&app, hwm);
                                let _ = app.emit(
                                    "mirror://author-synced",
                                    serde_json::json!({
                                        "events_mirrored": session_events,
                                        "blobs_mirrored": session_blobs,
                                        "last_author_mirror_at": hwm,
                                    }),
                                );
                            } else if frame_type == "EVENT" {
                                if let Some(event) = arr.get(2) {
                                    match ingest_mirrored_author_event(event, &authors, &db) {
                                        Ok((inserted, blob_refs)) => {
                                            let mut changed = inserted;
                                            if inserted {
                                                session_events += 1;
                                            }
                                            if let Some(ts) = event.get("created_at").and_then(|v| v.as_u64()) {
                                                current_hwm = current_hwm.max(ts);
                                            }
                                            if !blob_refs.is_empty() {
                                                let mirrored = mirror_missing_blobs(&blob_refs, &blobs_dir, &prefs).await;
                                                if mirrored > 0 {
                                                    session_blobs += mirrored;
                                                    changed = true;
                                                }
                                            }
                                            if changed {
                                                let hwm = current_hwm.max(current_unix_u64());
                                                current_hwm = hwm;
                                                persist_author_mirror_hwm(&app, hwm);
                                                let _ = app.emit(
                                                    "mirror://author-synced",
                                                    serde_json::json!({
                                                        "events_mirrored": session_events,
                                                        "blobs_mirrored": session_blobs,
                                                        "last_author_mirror_at": hwm,
                                                    }),
                                                );
                                            }
                                        }
                                        Err(e) => {
                                            eprintln!("[WARN] AuthorMirror rejected event: {}", e);
                                        }
                                    }
                                }
                            }
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            let _ = ws_sender.send(Message::Pong(payload)).await;
                        }
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }

        // Socket disconnected — reconnect with bounded exponential backoff (5s -> 60s).
        if *shutdown_rx.borrow() || crate::vault::vault_status(&app) != crate::vault::VaultStatus::Ready {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)) => {
                backoff_secs = (backoff_secs * 2).min(60);
            }
            _ = shutdown_rx.changed() => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_probe_relay_status() {
        let temp_dir = std::env::temp_dir().join("test_nostr_probe");
        let _ = std::fs::create_dir_all(&temp_dir);

        let diag_initial = probe_relay_status(&temp_dir);
        assert_eq!(diag_initial["status"], "ready");
        assert_eq!(diag_initial["port"], 9003);
        assert_eq!(diag_initial["events_count"], 0);

        let db_path = temp_dir.join("nostr_events.db");
        let conn = init_db(&db_path).unwrap();
        let db = Arc::new(Mutex::new(conn));

        let events = vec![serde_json::json!({
            "id": "e111111111111111111111111111111111111111111111111111111111111111",
            "pubkey": "p111111111111111111111111111111111111111111111111111111111111111",
            "created_at": 1700000000,
            "kind": 1,
            "tags": [],
            "content": "Hello Sovereign World",
            "sig": "s111111111111111111111111111111111111111111111111111111111111111"
        })];
        let _ = ingest_batch_events(&events, &db).unwrap();

        let diag_after = probe_relay_status(&temp_dir);
        assert_eq!(diag_after["events_count"], 1);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_ingest_batch_events_idempotent() {
        let db_conn = rusqlite::Connection::open_in_memory().unwrap();
        db_conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                pubkey TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                kind INTEGER NOT NULL,
                tags TEXT NOT NULL,
                content TEXT NOT NULL,
                sig TEXT NOT NULL
            );",
        ).unwrap();
        let db = Arc::new(Mutex::new(db_conn));

        let events = vec![
            serde_json::json!({
                "id": "e111111111111111111111111111111111111111111111111111111111111111",
                "pubkey": "p111111111111111111111111111111111111111111111111111111111111111",
                "created_at": 1700000000,
                "kind": 1,
                "tags": [],
                "content": "Hello Sovereign World",
                "sig": "s111111111111111111111111111111111111111111111111111111111111111"
            }),
            serde_json::json!({
                "id": "e222222222222222222222222222222222222222222222222222222222222222",
                "pubkey": "p111111111111111111111111111111111111111111111111111111111111111",
                "created_at": 1700000001,
                "kind": 30023,
                "tags": [["d", "article-slug"]],
                "content": "# Longform post",
                "sig": "s222222222222222222222222222222222222222222222222222222222222222"
            }),
        ];

        let ingested = ingest_batch_events(&events, &db).unwrap();
        assert_eq!(ingested, 2);
        assert_eq!(count_events(&db).unwrap(), 2);

        // Re-ingest the exact same events — should be a no-op (0 newly written)
        let reingested = ingest_batch_events(&events, &db).unwrap();
        assert_eq!(reingested, 0);
        assert_eq!(count_events(&db).unwrap(), 2);
    }

    #[test]
    fn test_sec006_nostr_relay_ws_origin_and_host_enforcement() {
        // 1. Valid Host (:9003) + trusted Origin passes
        let req_ok = WsRequest::builder()
            .uri("/")
            .header("Host", "127.0.0.1:9003")
            .header("Origin", "https://wun.iyou.me")
            .body(())
            .unwrap();
        let res_ok = validate_nostr_ws_upgrade(&req_ok, WsResponse::new(()), None, false)
            .expect("Trusted origin on :9003 must pass");
        assert_eq!(
            res_ok
                .headers()
                .get("Access-Control-Allow-Origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://wun.iyou.me")
        );

        // 2. Disallowed Origin rejected
        let req_evil = WsRequest::builder()
            .uri("/")
            .header("Host", "127.0.0.1:9003")
            .header("Origin", "https://evil.example.com")
            .body(())
            .unwrap();
        assert!(validate_nostr_ws_upgrade(&req_evil, WsResponse::new(()), None, false).is_err());

        // 3. Spoofed Host rejected
        let req_bad_host = WsRequest::builder()
            .uri("/")
            .header("Host", "attacker.example:9003")
            .header("Origin", "https://wun.iyou.me")
            .body(())
            .unwrap();
        assert!(validate_nostr_ws_upgrade(&req_bad_host, WsResponse::new(()), None, false).is_err());

        // 4. Plaintext http://localhost rejected when allow_localhost_dev = false
        let req_http = WsRequest::builder()
            .uri("/")
            .header("Host", "localhost:9003")
            .header("Origin", "http://localhost:5173")
            .body(())
            .unwrap();
        assert!(validate_nostr_ws_upgrade(&req_http, WsResponse::new(()), None, false).is_err());
        assert!(validate_nostr_ws_upgrade(&req_http, WsResponse::new(()), None, true).is_ok());
    }

    #[test]
    fn test_collect_mirrorable_nostr_pubkeys_excludes_anchor_roles_businesses_and_dependents() {
        let tmp_path = std::env::temp_dir().join(format!(
            "iyou_mirror_pubkeys_{}.json",
            uuid::Uuid::new_v4()
        ));
        let mut vault =
            crate::vault::load_or_bootstrap_vault_at_path(&tmp_path).expect("bootstrap vault");
        let anchor_pk = vault
            .profiles
            .iter()
            .find(|p| p.is_anchor())
            .unwrap()
            .nostr_pubkey_hex
            .clone();
        let l1_pk = vault.public_persona().unwrap().nostr_pubkey_hex.clone();

        // Add an L2 burner persona (must be included)
        let burner = crate::vault::create_ephemeral_burner(&mut vault, "mirror-test")
            .expect("create burner");
        // Add a Dependent, Level 3 Role, and Level 4 Business (all must be excluded)
        let dep = crate::vault::add_dependent_profile(&mut vault, "Kid".to_string(), 2015, 1)
            .expect("add dependent");
        let role = crate::vault::create_role_profile(
            &mut vault,
            "Board".to_string(),
            "board_dao".to_string(),
            "did:key:z6MkOrg".to_string(),
            vec!["vote".to_string()],
        )
        .expect("add role");
        let biz = crate::vault::create_business_profile(
            &mut vault,
            "shop_co".to_string(),
            "Shop LLC".to_string(),
            "US".to_string(),
            "USD".to_string(),
            None,
            vec!["https://shop.iyou.me".to_string()],
        )
        .expect("add business");

        let mirrorable = crate::vault::collect_mirrorable_nostr_pubkeys(&vault);
        assert!(mirrorable.contains(&l1_pk.to_ascii_lowercase()));
        assert!(mirrorable.contains(&burner.nostr_pubkey_hex.to_ascii_lowercase()));
        assert_eq!(mirrorable.len(), 2);
        assert!(!mirrorable.contains(&anchor_pk.to_ascii_lowercase()));
        assert!(!mirrorable.contains(&dep.nostr_pubkey_hex.to_ascii_lowercase()));
        assert!(!mirrorable.contains(&role.nostr_pubkey_hex.to_ascii_lowercase()));
        assert!(!mirrorable.contains(&biz.nostr_pubkey_hex.to_ascii_lowercase()));

        // Upstream relay resolver skips loopback entries
        assert_eq!(
            resolve_upstream_relay_url(Some("ws://127.0.0.1:9003"), &["ws://localhost:9003".to_string()]),
            DEFAULT_UPSTREAM_RELAY_URL
        );
        assert_eq!(
            resolve_upstream_relay_url(Some("wss://custom.relay.iyou.me"), &[]),
            "wss://custom.relay.iyou.me"
        );

        let _ = std::fs::remove_file(&tmp_path);
    }

    fn sign_test_nostr_event(
        signing_key: &k256::schnorr::SigningKey,
        kind: u64,
        tags: Vec<Vec<String>>,
        content: &str,
    ) -> Value {
        let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let created_at = 1_760_000_000u64;
        let prehash = serde_json::to_string(&serde_json::json!([
            0,
            pubkey_hex,
            created_at,
            kind,
            tags,
            content
        ]))
        .unwrap();
        let digest: [u8; 32] = Sha256::digest(prehash.as_bytes()).into();
        let sig = signing_key
            .sign_raw(&digest, &[0u8; 32])
            .expect("Schnorr sign");
        serde_json::json!({
            "id": hex::encode(digest),
            "pubkey": pubkey_hex,
            "created_at": created_at,
            "kind": kind,
            "tags": tags,
            "content": content,
            "sig": hex::encode(sig.to_bytes()),
        })
    }

    #[test]
    fn test_ingest_mirrored_author_event_verifies_sig_allowlist_and_extracts_blossom_hashes() {
        use k256::schnorr::SigningKey as SecpSigningKey;

        let db_conn = rusqlite::Connection::open_in_memory().unwrap();
        db_conn
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    pubkey TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    kind INTEGER NOT NULL,
                    tags TEXT NOT NULL,
                    content TEXT NOT NULL,
                    sig TEXT NOT NULL,
                    deleted INTEGER NOT NULL DEFAULT 0
                );",
            )
            .unwrap();
        let db = Arc::new(Mutex::new(db_conn));

        let l1_sk = SecpSigningKey::from_bytes(&[0x44u8; 32]).unwrap();
        let l1_pk = hex::encode(l1_sk.verifying_key().to_bytes());
        let stranger_sk = SecpSigningKey::from_bytes(&[0x55u8; 32]).unwrap();
        let allowed = vec![l1_pk.clone()];

        let hash_x = "a".repeat(64);
        let hash_cdn = "b".repeat(64);
        let hash_speed = "c".repeat(64);

        let tags = vec![
            vec!["x".to_string(), hash_x.clone()],
            vec![
                "imeta".to_string(),
                format!("url https://cdn.iyou.me/{}.png", hash_cdn),
                format!("x {}", hash_cdn),
            ],
            vec![
                "url".to_string(),
                format!("https://speed.iyou.me/{}", hash_speed),
            ],
        ];
        let valid_event = sign_test_nostr_event(
            &l1_sk,
            1,
            tags,
            "My mirrored note with Blossom attachments",
        );

        // 1. Valid owned event ingests cleanly and extracts all 3 Blossom hashes
        let (inserted, blob_refs) =
            ingest_mirrored_author_event(&valid_event, &allowed, &db).expect("valid own event must ingest");
        assert!(inserted);
        assert_eq!(count_events(&db).unwrap(), 1);
        let hashes: Vec<&str> = blob_refs.iter().map(|(h, _)| h.as_str()).collect();
        assert!(hashes.contains(&hash_x.as_str()));
        assert!(hashes.contains(&hash_cdn.as_str()));
        assert!(hashes.contains(&hash_speed.as_str()));

        // 2. Re-ingesting the same event is idempotent (inserted == false)
        let (re_inserted, _) =
            ingest_mirrored_author_event(&valid_event, &allowed, &db).expect("idempotent re-ingest");
        assert!(!re_inserted);
        assert_eq!(count_events(&db).unwrap(), 1);

        // 3. Tampered signature fails closed without writing to SQLite
        let mut tampered = valid_event.clone();
        tampered["content"] = serde_json::json!("tampered content");
        assert!(ingest_mirrored_author_event(&tampered, &allowed, &db).is_err());
        assert_eq!(count_events(&db).unwrap(), 1);

        // 4. Validly signed event by a non-owned author pubkey fails closed
        let stranger_event = sign_test_nostr_event(
            &stranger_sk,
            1,
            vec![],
            "unsolicited third-party note",
        );
        let err = ingest_mirrored_author_event(&stranger_event, &allowed, &db).unwrap_err();
        assert!(err.contains("allowlist"), "unexpected error: {}", err);
        assert_eq!(count_events(&db).unwrap(), 1);
    }
}
