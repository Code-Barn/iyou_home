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
}
