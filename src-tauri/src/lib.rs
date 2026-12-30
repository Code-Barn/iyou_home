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


use chrono::{DateTime, Utc};
use ed25519_dalek::Signer;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};
use tokio::sync::mpsc;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message;
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;
use crate::vault::Profile;
mod biometrics;
mod blossom;
pub mod bridge;
pub mod certs;
mod compliance;
mod contacts;
pub mod file_share;
pub mod grace;
mod invites;
pub mod local_gate_crypto;
mod moderation;
pub mod network;
mod nostr_relay;
mod omemo;
mod pairing;
pub mod pairing_transport;
mod pods;
mod prosody;
mod tray;
mod updater;
mod vault;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ServiceStatus {
    Running,
    Stopped,
    Starting,
}

pub struct ServiceState {
    pub services: Mutex<HashMap<String, ServiceStatus>>,
    pub active_did: Mutex<Option<String>>,
    pub shutdown_signals: Mutex<HashMap<String, watch::Sender<bool>>>,
    pub auto_start_settings: Mutex<HashMap<String, bool>>,
    /// Enclave lock flag mirrored from the frontend app-lock / auto-lock
    /// screen. When `true`, the external signature bridge fails closed on
    /// every gated signing frame so key material is never touched.
    pub enclave_locked: Arc<AtomicBool>,
    /// Liveness flag for the persistent pairing mesh listener task, so a
    /// stale `shutdown_signals` entry after task exit/panic cannot block
    /// respawn via `ensure_pairing_mesh_listener`.
    pub pairing_mesh_alive: Arc<AtomicBool>,
    /// Secure in-memory buffer holding the root master seed while unlocked.
    /// Zeroized immediately upon enclave_lock().
    pub secure_seed_buffer: Arc<Mutex<Option<Zeroizing<[u8; 32]>>>>,
    /// Timestamp of the last unlock event for signing grace window evaluation.
    pub last_unlocked_at: Arc<Mutex<Option<u64>>>,
    /// Authoritative in-memory signing grace session (never persisted to disk).
    pub grace_session: Arc<Mutex<Option<grace::GraceSession>>>,
    /// Short-lived, single-use Rust-internal proof stamped only when native
    /// `biometrics::verify_biometric_auth` succeeds. Prevents frontend spoofing
    /// while avoiding double Touch ID prompts in 2FA flows.
    pub biometric_verified_at: Arc<Mutex<Option<std::time::Instant>>>,
    /// RFC-003 live-connection registry: DID → count of active sockets to a
    /// (future) satellite node. The client relay only serves the local vault
    /// identity, so this is typically empty; severance counts derive from
    /// here and are committed to `banned_identities.severed_conns`.
    pub moderation_connections: Arc<Mutex<HashMap<String, usize>>>,
}

impl ServiceState {
    pub fn record_biometric_proof(&self) {
        if let Ok(mut slot) = self.biometric_verified_at.lock() {
            *slot = Some(std::time::Instant::now());
        }
    }

    pub fn consume_biometric_proof(&self, max_age: std::time::Duration) -> bool {
        if let Ok(mut slot) = self.biometric_verified_at.lock() {
            if let Some(ts) = slot.take() {
                return ts.elapsed() <= max_age;
            }
        }
        false
    }

    pub fn clear_biometric_proof(&self) {
        if let Ok(mut slot) = self.biometric_verified_at.lock() {
            *slot = None;
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct UserPreferences {
    pub active_profile_id: String,
    pub default_signing_profile: String,
    pub auto_sign: bool,
    pub last_active_tab: String,
    /// Set when a graduated sovereign identity is the active signer. Takes
    /// precedence over `active_profile_id` during DID resolution.
    #[serde(default)]
    pub active_sovereign_did: Option<String>,
    /// Unix timestamp of the last successful Sync-to-Home operation.
    #[serde(default)]
    pub last_synced_at: u64,
    /// True once the user has completed the first-run master seed backup
    /// ceremony. Defaults to false on a fresh vault so the dashboard stays
    /// gated until the seed is verified.
    #[serde(default)]
    pub seed_backup_confirmed: bool,
    /// Whether the OS biometric / PIN app-lock screen guard is enabled.
    #[serde(default)]
    pub app_lock_enabled: bool,
    /// Inactivity auto-lock timeout in minutes (5, 15, 60, or 0 = disabled).
    #[serde(default)]
    pub inactivity_timeout_minutes: u32,
    /// Signing session grace period in minutes (0 = Always Prompt, 15, 30, 60).
    #[serde(default)]
    pub signing_grace_period_minutes: u32,
    /// SHA-256 of the local 6-digit PIN, never the PIN itself.
    #[serde(default)]
    pub app_lock_pin_hash: Option<String>,
    /// SHA-256 of the WebAuthn PRF seed hex, never the PRF seed itself.
    #[serde(default)]
    pub app_lock_prf_hash: Option<String>,
    /// Unix timestamp of the last exported encrypted vault backup.
    #[serde(default)]
    pub last_backup_at: u64,
    /// List of configured public Nostr relays for the gossip mesh.
    #[serde(default = "default_relay_mesh")]
    pub relay_mesh: Vec<String>,
    /// Sovereign update preferences, policies, and channel configuration.
    #[serde(default)]
    pub update_preferences: updater::UpdatePreferences,
    /// RFC-004 neutral age gate sealed bracket record (never raw DoB over
    /// external wires; satellites/OIDC see only the tier).
    #[serde(default)]
    pub age_gate: Option<compliance::AgeGateRecord>,
    /// RFC-004 §5.2 teen default-protective policies (default-on for Teens).
    #[serde(default)]
    pub mutual_contacts_only_dm: bool,
    /// Feed/public indexing restricted to mutual contacts only (Teen default).
    #[serde(default)]
    pub restricted_feed_indexing: bool,
    /// Public persona publish (`kind:0`) disabled (Teen default).
    #[serde(default)]
    pub public_persona_broadcast: bool,
    /// RFC-002 §5.2 operator-tunable mutual-contact requirement for ordinary
    /// member issuers. Clamped to
    /// `[invites::MIN_CONTACTS_THRESHOLD_FLOOR,
    /// invites::MAX_CONTACTS_THRESHOLD_CEILING]` on read so legacy or
    /// hand-edited preferences can never disable the anti-Sybil gate.
    /// Genesis / Admin issuers bypass this threshold entirely.
    #[serde(default = "default_invite_min_contacts")]
    pub invite_min_contacts: u32,
    /// Anti-coercion enclave lock mode: "biometric_only" | "passphrase_only" | "biometric_plus_passphrase"
    #[serde(default = "default_enclave_lock_mode")]
    pub enclave_lock_mode: String,
    /// Accessible Simple Mode toggle
    #[serde(default)]
    pub simple_mode: bool,
    /// Appearance theme: "daylight" | "obsidian"
    #[serde(default = "default_appearance")]
    pub appearance: String,
    /// Optional user-configured bridge web origin allowlist entry (e.g.,
    /// `"https://satellite.example.org"`). Enforced alongside the built-in
    /// `iyou.me` and loopback origin allowlist on Port 9001.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_origin: Option<String>,
    /// Explicit opt-in allowing plaintext `http://localhost:*`, `http://127.0.0.1:*`,
    /// and `http://[::1]:*` origins in release builds (SEC-006; defaults to `false`).
    #[serde(default)]
    pub allow_localhost_dev_origins: bool,
    /// Optional override URL for over-the-air TLS certificate bundle refresh
    /// (defaults to `certs::DEFAULT_OTA_CERT_BUNDLE_URL`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ota_cert_bundle_url: Option<String>,
    /// Optional custom upstream Nostr relay URL for own-author self-healing
    /// mirror (defaults to `wss://relay.iyou.me`; loopback URLs are ignored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_relay_url: Option<String>,
    /// High-water mark (Unix timestamp) of the last own-author relay mirror
    /// catch-up pass (non-security preference; updated automatically).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_author_mirror_at: Option<u64>,
    /// Outbound federation proxy mode: `"disabled"` | `"auto"` | `"custom"`.
    /// Loopback hosts (`127.0.0.1`, `localhost`, `[::1]`, `home.iyou.me`)
    /// always bypass the proxy regardless of this setting.
    #[serde(default = "default_tor_mode")]
    pub tor_mode: String,
    /// Custom SOCKS5 endpoint (`host:port`, no embedded credentials);
    /// defaults to the system Tor endpoint.
    #[serde(default = "default_custom_socks_endpoint")]
    pub custom_socks_endpoint: Option<String>,
    /// When `false` (and mode is not disabled) only `.onion` destinations
    /// use the proxy; when `true` all outbound federation traffic does.
    #[serde(default)]
    pub route_all_outbound: bool,
}

pub fn default_tor_mode() -> String {
    "disabled".to_string()
}

pub fn default_custom_socks_endpoint() -> Option<String> {
    Some("127.0.0.1:9050".to_string())
}

pub fn default_enclave_lock_mode() -> String {
    "biometric_only".to_string()
}

pub fn default_appearance() -> String {
    "obsidian".to_string()
}

/// RFC-002 default mutual-contact threshold (5).
pub fn default_invite_min_contacts() -> u32 {
    invites::MEMBER_MIN_CONTACTS as u32
}

pub fn default_relay_mesh() -> Vec<String> {
    vec![
        "ws://127.0.0.1:9003".to_string(),
        "wss://relay.iyou.me".to_string(),
    ]
}

impl Default for UserPreferences {
    fn default() -> Self {
        Self {
            active_profile_id: vault::DEFAULT_PERSONA_PROFILE_ID.to_string(),
            default_signing_profile: vault::DEFAULT_PERSONA_PROFILE_ID.to_string(),
            auto_sign: false,
            last_active_tab: "services".to_string(),
            active_sovereign_did: None,
            last_synced_at: 0,
            seed_backup_confirmed: false,
            app_lock_enabled: false,
            inactivity_timeout_minutes: 15,
            signing_grace_period_minutes: 0,
            app_lock_pin_hash: None,
            app_lock_prf_hash: None,
            last_backup_at: 0,
            relay_mesh: default_relay_mesh(),
            update_preferences: updater::UpdatePreferences::default(),
            age_gate: None,
            mutual_contacts_only_dm: false,
            restricted_feed_indexing: false,
            public_persona_broadcast: true,
            invite_min_contacts: default_invite_min_contacts(),
            enclave_lock_mode: default_enclave_lock_mode(),
            simple_mode: false,
            appearance: default_appearance(),
            custom_origin: None,
            allow_localhost_dev_origins: false,
            ota_cert_bundle_url: None,
            custom_relay_url: None,
            last_author_mirror_at: None,
            tor_mode: default_tor_mode(),
            custom_socks_endpoint: default_custom_socks_endpoint(),
            route_all_outbound: false,
        }
    }
}

/// Bounded in-memory entry holding a gated `:9001` request that arrived while
/// `enclave_locked == true` until the operator unlocks `iyou_home`, cancels,
/// disconnects, or the 60s TTL elapses. Never touches vault/key material while
/// locked; upon unlock, signing frames are re-dispatched with
/// `force_manual_approval = true` so `WsSignPopup` always prompts explicitly.
#[derive(Debug, Clone)]
pub struct LockedWaiter {
    pub waiter_id: u64,
    pub conn_id: u64,
    pub req_id: Option<String>,
    pub origin: String,
    pub action: String,
    pub raw_frame: serde_json::Value,
    pub created_at: std::time::Instant,
    pub arrived_while_locked: bool,
}

pub struct WsState {
    pub response_sender: Mutex<Option<mpsc::UnboundedSender<Message>>>,
    pub client_senders: Mutex<HashMap<u64, mpsc::UnboundedSender<Message>>>,
    /// Verified HTTP `Origin` captured at WebSocket upgrade for each `conn_id`.
    /// Used as the authoritative origin input to `grace::evaluate_signing_policy`.
    pub client_origins: Mutex<HashMap<u64, String>>,
    /// Multi-client fan-out registry for `profile_sync` broadcasts (RFC-006
    /// §6.3). Every active Port 9001 connection registers its response sender
    /// here under a monotonic connection id; broadcasts are best-effort to
    /// each live satellite tab, and dead entries are pruned on send failure.
    pub broadcast_clients: Mutex<Vec<(u64, mpsc::UnboundedSender<Message>)>>,
    /// Monotonic connection id allocator backing `broadcast_clients` and `client_senders`.
    pub next_conn_id: std::sync::atomic::AtomicU64,
    pub challenge_channel: Mutex<Option<tauri::ipc::Channel<String>>>,
    pub pending_messages: Mutex<Vec<String>>,
    pub popup_active: Mutex<bool>,
    /// Bounded queue (max 4 entries, 60s TTL) holding gated `:9001` requests
    /// that arrived while the enclave was locked.
    pub locked_waiters: Mutex<Vec<LockedWaiter>>,
    /// Monotonic id allocator for `locked_waiters` expiry tracking.
    pub next_waiter_id: std::sync::atomic::AtomicU64,
}

/// Short-lived cache for the graduation transit handshake. The client's
/// ephemeral X25519 scalar lives here only between `generate_transit_keypair`
/// and `process_graduation_ingest`; it is taken (removed) on use and wrapped
/// in `Zeroizing` so it is wiped from memory when dropped. It never crosses
/// back over the IPC boundary.
pub struct TransitState {
    pub client_ephemeral_priv: Mutex<Option<Zeroizing<[u8; 32]>>>,
}

impl Default for TransitState {
    fn default() -> Self {
        Self {
            client_ephemeral_priv: Mutex::new(None),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DerivedIdentityPublic {
    pub did: String,
    pub nostr_pubkey_hex: String,
}

#[derive(Debug, Serialize)]
pub struct TransitKeypairPublic {
    pub client_ephemeral_pub_hex: String,
}

#[derive(Debug, Serialize)]
pub struct GraduationConfirmPayload {
    pub receipt: serde_json::Value,
    pub signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SyncSummary {
    pub events_ingested: usize,
    pub blobs_mirrored: usize,
    pub last_synced_at: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SyncStatus {
    pub last_synced_at: u64,
    pub local_notes_count: usize,
    pub local_blobs_count: usize,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct LocalBlobInfo {
    pub sha256: String,
    pub size_bytes: u64,
    pub mime_type: String,
    pub created_at: u64,
}

impl Default for WsState {
    fn default() -> Self {
        Self {
            response_sender: Mutex::new(None),
            client_senders: Mutex::new(HashMap::new()),
            client_origins: Mutex::new(HashMap::new()),
            broadcast_clients: Mutex::new(Vec::new()),
            next_conn_id: std::sync::atomic::AtomicU64::new(0),
            challenge_channel: Mutex::new(None),
            pending_messages: Mutex::new(Vec::new()),
            popup_active: Mutex::new(false),
            locked_waiters: Mutex::new(Vec::new()),
            next_waiter_id: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

// ---------- signing helpers ----------

pub(crate) fn sign_challenge_with_keypair(
    signing_key: &ed25519_dalek::SigningKey,
    did: &str,
    challenge: &str,
) -> Result<String, String> {
    let presentation = serde_json::json!({
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type": ["VerifiablePresentation"],
        "holder": did,
        "challenge": challenge,
        "verifiableCredential": []
    });
    let vp_json = presentation.to_string();
    let key_b58 = bs58::encode(signing_key.to_bytes()).into_string();
    did_rust::issue_vc(&vp_json, did, &key_b58)
        .map_err(|e| format!("Failed to sign presentation: {}", e))
}

pub fn sign_omni_payload(
    app: &AppHandle,
    payload: &serde_json::Value,
    profile_id: Option<String>,
) -> Result<serde_json::Value, String> {
    if crate::enclave_is_locked(app) {
        return Err("Enclave is locked. Unlock iyou_home to authorize signing.".to_string());
    }
    let poll_id = payload["poll_id"]
        .as_str()
        .ok_or("Missing poll_id")?
        .to_string();
    let option_id = payload["option_id"]
        .as_str()
        .ok_or("Missing option_id")?
        .to_string();
    let _ts = payload["timestamp"]
        .as_i64()
        .ok_or("Missing or invalid timestamp")?;

    let (signing_key, did) = resolve_profile_keypair(app, profile_id)?;

    // Canonicalize: BTreeMap guarantees alphabetical key order, serde_json::to_string gives zero spacing
    let canonical_map: BTreeMap<String, serde_json::Value> =
        serde_json::from_value(serde_json::json!({
            "option_id": option_id,
            "poll_id": poll_id,
            "timestamp": _ts,
        }))
        .map_err(|_| "Failed to canonicalize payload")?;
    let canonical_str = serde_json::to_string(&canonical_map)
        .map_err(|_| "Failed to serialize canonical payload")?;

    // SHA-256 of canonical payload, then Ed25519 sign
    let payload_hash = Sha256::digest(canonical_str.as_bytes());
    let signature = signing_key.sign(&payload_hash);
    let sig_hex = hex::encode(signature.to_bytes());

    // id = SHA-256(canonical payload)
    let id_hex = hex::encode(payload_hash);

    // pubkey as lowercase hex
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

    // created_at = current wall-clock UNIX epoch
    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "Time went backwards")?
        .as_secs() as i64;

    let tags: Vec<serde_json::Value> = vec![
        serde_json::json!(["poll", poll_id]),
        serde_json::json!(["p", did]),
    ];

    let envelope = serde_json::json!({
        "kind": 1112,
        "pubkey": pubkey_hex,
        "created_at": created_at,
        "tags": tags,
        "content": canonical_str,
        "id": id_hex,
        "sig": sig_hex,
    });

    Ok(envelope)
}

pub(crate) fn resolve_profile_keypair(
    app: &AppHandle,
    profile_id: Option<String>,
) -> Result<(ed25519_dalek::SigningKey, String), String> {
    let vault = vault::load_vault(app)?;
    let pid = profile_id.unwrap_or_default();
    let kp = vault::get_profile_keypair(&vault, &pid)?;
    Ok((kp.signing_key, kp.did))
}

// ---------- enclave lock gate ----------

/// Read the enclave lock flag mirrored by the frontend app-lock overlay.
pub fn enclave_is_locked(app: &AppHandle) -> bool {
    app.state::<ServiceState>()
        .enclave_locked
        .load(Ordering::SeqCst)
}

/// Guarantee the persistent pairing mesh listener (`wss://relay.iyou.me`,
/// kind 24133 sync-delta/unpair + kind 9113) is running. Idempotent while
/// the task is alive; a Drop guard on the spawned task clears the liveness
/// flag and stale map entries on exit/panic so the next call respawns it.
pub fn ensure_pairing_mesh_listener(app: &AppHandle, state: &ServiceState) {
    let (tx, rx) = watch::channel(false);
    {
        // Check-and-insert under one lock acquisition (and set the
        // liveness flag while holding it) so concurrent ensures cannot
        // spawn two listeners.
        let mut signals = match state.shutdown_signals.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if state.pairing_mesh_alive.load(Ordering::SeqCst)
            && signals.contains_key("PairingMesh")
        {
            return;
        }
        signals.insert("PairingMesh".to_string(), tx);
        state.pairing_mesh_alive.store(true, Ordering::SeqCst);
    }
    if let Ok(mut services) = state.services.lock() {
        services.insert("PairingMesh".to_string(), ServiceStatus::Running);
    }
    pairing_transport::emit_pairing_mesh_status(app, "connecting", None);
    let mesh_app = app.clone();
    tauri::async_runtime::spawn(async move {
        struct MeshListenerGuard(AppHandle);
        impl Drop for MeshListenerGuard {
            fn drop(&mut self) {
                if let Some(state) = self.0.try_state::<ServiceState>() {
                    state.pairing_mesh_alive.store(false, Ordering::SeqCst);
                    if let Ok(mut signals) = state.shutdown_signals.lock() {
                        signals.remove("PairingMesh");
                    }
                    if let Ok(mut services) = state.services.lock() {
                        services.insert("PairingMesh".to_string(), ServiceStatus::Stopped);
                    }
                }
                pairing_transport::emit_pairing_mesh_status(&self.0, "offline", None);
            }
        }
        let _guard = MeshListenerGuard(mesh_app.clone());
        pairing_transport::start_persistent_pairing_mesh_listener(mesh_app, rx).await;
    });
}

/// Current persistent pairing mesh listener status snapshot for the
/// desktop "Sync Relay" pill (`get_pairing_mesh_status` command).
#[tauri::command]
fn get_pairing_mesh_status() -> pairing_transport::PairingMeshStatus {
    pairing_transport::pairing_mesh_status_snapshot()
}

/// Non-blocking fresh `kind: 30078` manifest snapshot publish, only when
/// `pairing.json` has at least one active (non-revoked) companion — so a
/// reinstalled mobile can always pull a current snapshot on `Sync Now`.
/// No-ops silently while locked (see `spawn_manifest_sync`).
fn spawn_manifest_sync_if_paired(app: &AppHandle) {
    let has_active = pairing::load_pairing_store(app)
        .map(|store| store.devices.iter().any(|d| d.revoked_at.is_none()))
        .unwrap_or(false);
    if has_active {
        pairing_transport::spawn_manifest_sync(app.clone());
    }
}

/// Fail-closed payload returned to bridge callers while the enclave is
/// locked, optionally echoing `req_id` to prevent cross-queue error
/// contamination in `bridge_client.js`.
pub fn enclave_locked_error_with_req_id(req_id: Option<&str>) -> serde_json::Value {
    let mut err = serde_json::json!({
        "type": "error",
        "code": "ERR_ENCLAVE_LOCKED",
        "message": "Enclave is locked. Unlock iyou_home to authorize signing."
    });
    if let Some(rid) = req_id.map(str::trim).filter(|s| !s.is_empty()) {
        err["req_id"] = serde_json::Value::String(rid.to_string());
    }
    err
}

/// Fail-closed payload returned to bridge callers while the enclave is
/// locked. Shape matches the satellite contract `ERR_ENCLAVE_LOCKED`.
pub fn enclave_locked_error() -> serde_json::Value {
    enclave_locked_error_with_req_id(None)
}

/// Constant-time comparison of two byte slices to prevent timing leaks on PIN
/// hash verification.
fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Fail-closed PIN verification against the stored SHA-256 PIN hash.
///
/// Explicitly rejects missing (`None`) or empty `stored_pin_hash` so PIN-gated
/// lock modes can never be bypassed with arbitrary non-empty strings.
pub(crate) fn verify_pin_against_stored_hash(
    stored_pin_hash: Option<&str>,
    candidate: Option<&str>,
) -> Result<(), String> {
    let pin_hash = match stored_pin_hash {
        Some(h) if !h.trim().is_empty() => h.trim(),
        _ => {
            return Err(
                "No PIN configured — set a 6-digit PIN or recover with Master Seed".to_string(),
            );
        }
    };
    let cred = match candidate {
        Some(c) if !c.is_empty() => c,
        _ => return Err("PIN / Passphrase required".to_string()),
    };
    let mut hasher = Sha256::new();
    hasher.update(cred.as_bytes());
    let cred_hash = hex::encode(hasher.finalize());
    if !constant_time_eq_bytes(pin_hash.as_bytes(), cred_hash.as_bytes())
        && !constant_time_eq_bytes(pin_hash.as_bytes(), cred.as_bytes())
    {
        return Err("Incorrect PIN / Passphrase".to_string());
    }
    Ok(())
}

/// Rust-authoritative credential verifier shared by `enclave_unlock`,
/// `verify_fresh_credentials`, and security-sensitive `save_user_preferences`.
///
/// Never accepts a frontend boolean for biometric verification; either consumes
/// a short-lived Rust-minted proof from `biometrics::verify_biometric_auth` or
/// directly invokes `biometrics::run_native_biometric_auth` inside Rust.
async fn verify_credentials_internal(
    prefs: &UserPreferences,
    state: &ServiceState,
    credential: Option<String>,
    biometric_reason: String,
) -> Result<grace::UnlockMethod, String> {
    let lock_mode = prefs.enclave_lock_mode.as_str();
    let biometric_proof_ttl = std::time::Duration::from_secs(120);

    match lock_mode {
        "passphrase_only" => {
            // Clear any stale biometric proof in anti-coercion mode.
            state.clear_biometric_proof();
            verify_pin_against_stored_hash(
                prefs.app_lock_pin_hash.as_deref(),
                credential.as_deref(),
            )?;
            Ok(grace::UnlockMethod::Passphrase)
        }
        "biometric_plus_passphrase" => {
            if !state.consume_biometric_proof(biometric_proof_ttl) {
                let ok = biometrics::run_native_biometric_auth(biometric_reason).await?;
                if !ok {
                    return Err("Biometric verification required".to_string());
                }
            }
            verify_pin_against_stored_hash(
                prefs.app_lock_pin_hash.as_deref(),
                credential.as_deref(),
            )?;
            Ok(grace::UnlockMethod::BiometricPlusPassphrase)
        }
        _ => {
            // "biometric_only" (default): PIN fallback allowed only when a valid
            // PIN hash is stored and matched; otherwise native OS biometrics.
            if let Some(ref cred) = credential {
                if !cred.is_empty() {
                    verify_pin_against_stored_hash(
                        prefs.app_lock_pin_hash.as_deref(),
                        Some(cred.as_str()),
                    )?;
                    return Ok(grace::UnlockMethod::Passphrase);
                }
            }
            if !state.consume_biometric_proof(biometric_proof_ttl) {
                let ok = biometrics::run_native_biometric_auth(biometric_reason).await?;
                if !ok {
                    return Err("Biometric verification required".to_string());
                }
            }
            Ok(grace::UnlockMethod::Biometric)
        }
    }
}

/// Immediately lock the enclave, zeroize the in-memory root seed, clear the
/// in-memory `GraceSession` and biometric proof, and emit frontend status events.
pub fn lock_enclave_from_handle(app: &AppHandle) {
    if let Some(state) = app.try_state::<ServiceState>() {
        state.enclave_locked.store(true, Ordering::SeqCst);
        if let Ok(mut buf) = state.secure_seed_buffer.lock() {
            *buf = None;
        }
        grace::clear_grace_session(&state.grace_session);
        if let Ok(mut ts) = state.last_unlocked_at.lock() {
            *ts = None;
        }
        state.clear_biometric_proof();
    }
    let _ = app.emit("enclave-locked", ());
    emit_enclave_status_changed(app);
    bridge::broadcast_enclave_lock_state(app, true, 0);
}

pub(crate) fn emit_enclave_status_changed(app: &AppHandle) {
    if let Some(state) = app.try_state::<ServiceState>() {
        if let Ok(payload) = build_enclave_status_payload(app, &state) {
            let _ = app.emit("enclave://status-changed", payload);
        }
    }
}

fn build_enclave_status_payload(
    app: &AppHandle,
    state: &ServiceState,
) -> Result<serde_json::Value, String> {
    let locked = state.enclave_locked.load(Ordering::SeqCst);
    let has_vault = vault::vault_status(app) == vault::VaultStatus::Ready;
    let prefs = load_preferences(app);
    let lock_mode = prefs.enclave_lock_mode;
    let grace_window_minutes = grace::clamp_grace_minutes(prefs.signing_grace_period_minutes);
    let (grace_remaining_secs, grace_expires_at_unix, auto_sign_count) = if locked {
        grace::clear_grace_session(&state.grace_session);
        (0, 0, 0)
    } else {
        grace::active_grace_snapshot(&state.grace_session).unwrap_or((0, 0, 0))
    };
    Ok(serde_json::json!({
        "locked": locked,
        "has_vault": has_vault,
        "lock_mode": lock_mode,
        "grace_window_minutes": grace_window_minutes,
        "grace_remaining_secs": grace_remaining_secs,
        "grace_expires_at_unix": grace_expires_at_unix,
        "auto_sign_count": auto_sign_count,
    }))
}

#[tauri::command]
fn enclave_lock(app: AppHandle, _state: State<'_, ServiceState>) -> Result<(), String> {
    lock_enclave_from_handle(&app);
    Ok(())
}

#[tauri::command]
async fn enclave_unlock(
    app: AppHandle,
    state: State<'_, ServiceState>,
    credential: Option<String>,
) -> Result<bool, String> {
    let prefs = load_preferences(&app);
    let unlock_method = verify_credentials_internal(
        &prefs,
        &state,
        credential,
        "Unlock iyou_home Enclave".to_string(),
    )
    .await?;

    state.enclave_locked.store(false, Ordering::SeqCst);
    if let Ok(v) = vault::load_vault(&app) {
        if let Ok(seed) = vault::decode_root_seed(&v) {
            if seed.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&seed);
                if let Ok(mut buf) = state.secure_seed_buffer.lock() {
                    *buf = Some(Zeroizing::new(arr));
                }
            }
        }
    }
    let now = grace::current_unix_secs();
    if let Ok(mut ts) = state.last_unlocked_at.lock() {
        *ts = Some(now);
    }
    if let Ok(mut gs) = state.grace_session.lock() {
        *gs = grace::GraceSession::start(prefs.signing_grace_period_minutes, unlock_method);
    }
    let grace_remaining_secs =
        grace::active_grace_remaining_secs(&state.grace_session).unwrap_or(0);
    let _ = app.emit("enclave-unlocked", ());
    emit_enclave_status_changed(&app);
    bridge::broadcast_enclave_lock_state(&app, false, grace_remaining_secs);
    bridge::drain_locked_waiters_on_unlock(&app);
    // Guarantee the persistent sync mesh listener is running post-unlock.
    ensure_pairing_mesh_listener(&app, &state);
    // Fresh kind-30078 snapshot for paired companions (no-op if none paired).
    spawn_manifest_sync_if_paired(&app);
    // RFC-006 v1.2.0 §6.5.2: Non-blocking pull reconciliation against iyou_link
    // for non-L0 personas (strictly excludes Level 0 Master Root Anchor).
    let reconcile_app = app.clone();
    tauri::async_runtime::spawn(async move {
        let _ = reconcile_handles_with_registrar(&reconcile_app).await;
    });
    Ok(true)
}

fn verify_seed_against_vault(vault: &vault::VaultStore, seed_input: &str) -> Result<[u8; 32], String> {
    let candidate = vault::parse_root_seed(seed_input)?;
    let stored = vault::decode_root_seed(vault)?;
    if stored.len() != 32 {
        return Err("Stored vault root seed has invalid length".to_string());
    }
    // Constant-time byte comparison to avoid timing leaks on recovery seed checks.
    let mut diff: u8 = 0;
    for (a, b) in candidate.iter().zip(stored.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err("Recovery seed does not match this enclave's Master Seed".to_string());
    }
    Ok(candidate)
}

#[tauri::command]
fn enclave_unlock_with_seed(
    app: AppHandle,
    state: State<'_, ServiceState>,
    seed_input: String,
) -> Result<(), String> {
    let vault = vault::load_vault(&app).map_err(|e| e.to_string())?;
    let verified_seed = verify_seed_against_vault(&vault, &seed_input)?;

    state.enclave_locked.store(false, Ordering::SeqCst);
    if let Ok(mut buf) = state.secure_seed_buffer.lock() {
        *buf = Some(Zeroizing::new(verified_seed));
    }
    if let Some(primary) = vault.public_persona() {
        if let Ok(mut active) = state.active_did.lock() {
            *active = Some(primary.did.clone());
        }
    }
    let now = grace::current_unix_secs();
    if let Ok(mut ts) = state.last_unlocked_at.lock() {
        *ts = Some(now);
    }
    let prefs = load_preferences(&app);
    if let Ok(mut gs) = state.grace_session.lock() {
        *gs = grace::GraceSession::start(
            prefs.signing_grace_period_minutes,
            grace::UnlockMethod::SeedRecovery,
        );
    }
    let grace_remaining_secs =
        grace::active_grace_remaining_secs(&state.grace_session).unwrap_or(0);
    let _ = app.emit("enclave-unlocked", ());
    emit_enclave_status_changed(&app);
    bridge::broadcast_enclave_lock_state(&app, false, grace_remaining_secs);
    bridge::drain_locked_waiters_on_unlock(&app);
    ensure_pairing_mesh_listener(&app, &state);
    spawn_manifest_sync_if_paired(&app);

    // RFC-006 v1.2.0 §6.5.2: Non-blocking pull reconciliation against iyou_link
    // for non-L0 personas (strictly excludes Level 0 Master Root Anchor).
    let reconcile_app = app.clone();
    tauri::async_runtime::spawn(async move {
        let _ = reconcile_handles_with_registrar(&reconcile_app).await;
    });
    Ok(())
}

fn wipe_and_regenerate_vault_at_dir(
    data_dir: &std::path::Path,
    enclave_locked: bool,
) -> Result<UserPreferences, String> {
    if enclave_locked {
        return Err("ERR_ENCLAVE_LOCKED: Enclave must be unlocked before wiping the vault".to_string());
    }

    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("Failed to prepare enclave data directory: {}", e))?;

    for filename in [
        "vault.json",
        "contacts.json",
        "paired_devices.json",
        "pairing.json",
        "persona_cache.json",
    ] {
        let target = data_dir.join(filename);
        match std::fs::remove_file(&target) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Failed to remove {}: {}", filename, e)),
        }
    }

    // Reset lock and onboarding flags while preserving theme and simple_mode preferences.
    let prefs_path = data_dir.join("preferences.json");
    let mut prefs: UserPreferences = std::fs::read_to_string(&prefs_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    prefs.app_lock_enabled = false;
    prefs.app_lock_pin_hash = None;
    prefs.app_lock_prf_hash = None;
    prefs.seed_backup_confirmed = false;
    prefs.active_sovereign_did = None;
    prefs.last_author_mirror_at = None;
    let prefs_json = serde_json::to_string(&prefs)
        .map_err(|e| format!("Failed to serialize reset preferences: {}", e))?;
    std::fs::write(&prefs_path, prefs_json)
        .map_err(|e| format!("Failed to write reset preferences: {}", e))?;

    // Leave vault.json absent so VaultStatus resolves to Uninitialized and the
    // frontend routes cleanly back to FirstRunGateway (create, restore backup,
    // or adopt an existing iyou_mobile identity).
    Ok(prefs)
}

#[tauri::command]
fn wipe_and_regenerate_vault(
    app: AppHandle,
    state: State<'_, ServiceState>,
) -> Result<serde_json::Value, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave must be unlocked before wiping the vault".to_string());
    }

    // Zeroize active in-memory root seed and clear active DID/grace/auth state before wiping disk.
    if let Ok(mut buf) = state.secure_seed_buffer.lock() {
        *buf = None;
    }
    if let Ok(mut active) = state.active_did.lock() {
        *active = None;
    }
    if let Ok(mut ts) = state.last_unlocked_at.lock() {
        *ts = None;
    }
    state.clear_biometric_proof();
    grace::clear_grace_session(&state.grace_session);
    if let Ok(mut signals) = state.shutdown_signals.lock() {
        if let Some(tx) = signals.remove("AuthorMirror") {
            let _ = tx.send(true);
        }
    }

    let data_dir = app
        .path()
        .app_local_data_dir()
        .unwrap_or_else(|_| PathBuf::from("."));
    let reset_prefs = wipe_and_regenerate_vault_at_dir(&data_dir, false)?;

    let _ = app.emit(
        "vault://wiped",
        serde_json::json!({ "status": "Uninitialized" }),
    );
    let _ = app.emit("profile://changed", serde_json::Value::Null);
    emit_enclave_status_changed(&app);
    bridge::broadcast_enclave_lock_state(&app, false, 0);

    Ok(serde_json::json!({
        "status": "Uninitialized",
        "preferences": reset_prefs,
    }))
}

#[tauri::command]
fn get_enclave_status(
    app: AppHandle,
    state: State<'_, ServiceState>,
) -> Result<serde_json::Value, String> {
    build_enclave_status_payload(&app, &state)
}

#[tauri::command]
fn set_enclave_locked(app: AppHandle, state: State<'_, ServiceState>, locked: bool) -> Result<(), String> {
    if locked {
        enclave_lock(app, state)
    } else {
        Err("Refusing unauthenticated unlock: use enclave_unlock".to_string())
    }
}

#[tauri::command]
fn get_enclave_lock_status(state: State<'_, ServiceState>) -> Result<bool, String> {
    Ok(state.enclave_locked.load(Ordering::SeqCst))
}

#[tauri::command]
fn revoke_contact_attestation(
    app: AppHandle,
    peer_id: String,
) -> Result<contacts::PeerContact, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    let mut store = contacts::load_contact_store(&app)?;
    let revoked = contacts::revoke_contact_attestation(&mut store, &peer_id)?;
    contacts::save_contact_store(&app, &store)?;
    let _ = app.emit("contact://revoked", &revoked);
    Ok(revoked)
}

// ---------- existing commands ----------

#[tauri::command]
fn greet(name: &str) -> String {
    format!("Hello, {}! You've been greeted from Rust!", name)
}

#[tauri::command]
async fn toggle_service(
    name: String,
    action: String,
    app: AppHandle,
    state: State<'_, ServiceState>,
) -> Result<ServiceStatus, String> {
    let status = toggle_service_logic(name.clone(), action.clone(), &state)?;

    match action.as_str() {
        "start" => start_service_internal(&name, &app, &state).await?,
        "stop" => stop_service_internal(&name, &state),
        _ => {}
    }

    Ok(status)
}

fn toggle_service_logic(
    name: String,
    action: String,
    state: &ServiceState,
) -> Result<ServiceStatus, String> {
    let mut services = state.services.lock().unwrap();
    let status = services
        .entry(name.clone())
        .or_insert(ServiceStatus::Stopped);

    match action.as_str() {
        "start" => {
            *status = ServiceStatus::Running;
        }
        "stop" => {
            *status = ServiceStatus::Stopped;
        }
        _ => return Err("Invalid action".to_string()),
    }
    Ok(status.clone())
}

async fn start_service_internal(
    name: &str,
    app: &AppHandle,
    state: &ServiceState,
) -> Result<(), String> {
    {
        let shutdown_signals = state.shutdown_signals.lock().unwrap();
        if shutdown_signals.contains_key(name) {
            return Err("Service already running".to_string());
        }
    }

    let prefs = load_preferences(app);
    let custom_origin = prefs.custom_origin.clone();
    let allow_localhost_dev = cfg!(debug_assertions) || prefs.allow_localhost_dev_origins;

    let tx = match name {
        "Nostr" => {
            let app_data = app
                .path()
                .app_local_data_dir()
                .map_err(|e| format!("Failed to get app data dir: {}", e))?;
            // Strict read-only load: daemon init must NEVER silently
            // bootstrap a greenfield vault. Missing vaults defer the relay
            // to the first-run gateway, which triggers start_ready_services.
            let vault = match vault::load_vault(app) {
                Ok(v) => v,
                Err(vault::VaultLoadError::NotFound) => {
                    eprintln!("Nostr relay deferred: vault not yet provisioned (onboarding pending)");
                    return Ok(());
                }
                Err(e) => return Err(e.to_string()),
            };
            let kp = vault::get_profile_keypair(&vault, "")?;
            let pubkey = nostr_relay::derive_vault_pubkey_from_verifying(&kp.verifying_key)?;
            let db_path = app_data.join("nostr_events.db");
            let (listener_v4, listener_v6) = bridge::bind_dual_loopback(9003)
                .map_err(|e| format!("Failed to bind Nostr relay: {}", e))?;
            let (tx, rx) = watch::channel(false);
            let moderation_path = app_data.join("moderation.db");
            tauri::async_runtime::spawn(async move {
                nostr_relay::start_relay(
                    db_path,
                    listener_v4,
                    listener_v6,
                    rx,
                    pubkey,
                    Some(moderation_path),
                    custom_origin,
                    allow_localhost_dev,
                )
                .await;
            });
            tx
        }
        "Blossom" => {
            let app_data = app
                .path()
                .app_local_data_dir()
                .map_err(|e| format!("Failed to get app data dir: {}", e))?;
            let blobs_dir = app_data.join("blobs");
            std::fs::create_dir_all(&blobs_dir)
                .map_err(|e| format!("Failed to create blobs directory: {}", e))?;
            let (tx, rx) = watch::channel(false);
            let blossom_app = app.clone();
            let pubkey_loader: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(move || {
                vault::load_vault(&blossom_app)
                    .map(|v| {
                        v.profiles
                            .iter()
                            .filter(|p| !grace::is_persona_bridge_prohibited(p))
                            .map(|p| p.nostr_pubkey_hex.clone())
                            .filter(|pk| !pk.is_empty())
                            .collect()
                    })
                    .unwrap_or_default()
            });
            tauri::async_runtime::spawn(async move {
                blossom::start_blossom_server(
                    blobs_dir,
                    rx,
                    custom_origin,
                    allow_localhost_dev,
                    pubkey_loader,
                )
                .await;
            });
            tx
        }
        "Chat" => {
            let app_data = app
                .path()
                .app_local_data_dir()
                .map_err(|e| format!("Failed to get app data dir: {}", e))?;
            let pass_file = app_data.join("xmpp_password.txt");
            let password = if pass_file.exists() {
                std::fs::read_to_string(&pass_file)
                    .map_err(|e| format!("Failed to read password: {}", e))?
            } else {
                let pwd = prosody::generate_password();
                std::fs::write(&pass_file, &pwd)
                    .map_err(|e| format!("Failed to save password: {}", e))?;
                pwd
            };
            let (listener_v4, listener_v6) = bridge::bind_dual_loopback(5222)
                .map_err(|e| format!("Failed to bind XMPP: {}", e))?;
            let (tx, rx) = watch::channel(false);
            let live_tls = app
                .try_state::<certs::LiveTlsState>()
                .map(|s| s.inner().clone())
                .unwrap_or_default();
            tauri::async_runtime::spawn(async move {
                prosody::start_xmpp_server(
                    listener_v4,
                    listener_v6,
                    rx,
                    password,
                    app_data.join("certs"),
                    custom_origin,
                    allow_localhost_dev,
                    live_tls,
                )
                .await;
            });
            tx
        }
        "SigBridge" => {
            let bridge_app = app.clone();
            let (tx, rx) = watch::channel(false);
            tauri::async_runtime::spawn(async move {
                bridge::start_ws_server(bridge_app, rx).await;
            });
            tx
        }
        _ => return Ok(()),
    };

    state
        .services
        .lock()
        .unwrap()
        .insert(name.to_string(), ServiceStatus::Running);
    state
        .shutdown_signals
        .lock()
        .unwrap()
        .insert(name.to_string(), tx);
    Ok(())
}

fn stop_service_internal(name: &str, state: &ServiceState) {
    let mut shutdown_signals = state.shutdown_signals.lock().unwrap();
    if let Some(tx) = shutdown_signals.remove(name) {
        let _ = tx.send(true);
    }
    state
        .services
        .lock()
        .unwrap()
        .insert(name.to_string(), ServiceStatus::Stopped);
}

#[tauri::command]
fn get_service_statuses(state: State<'_, ServiceState>) -> HashMap<String, ServiceStatus> {
    state.services.lock().unwrap().clone()
}

/// Deferred daemon fleet bootstrap: runs once the vault flips to `Ready`
/// (first-run gateway completed via create, seed-restore, or backup-restore).
/// Never runs before the vault exists — the gateway is the sole trigger.
/// Idempotent: SigBridge and already-running auto-start services are skipped.
#[tauri::command]
async fn start_ready_services(
    app: AppHandle,
    state: State<'_, ServiceState>,
) -> Result<(), String> {
    if vault::vault_status(&app) != vault::VaultStatus::Ready {
        return Err("Vault is not Ready; refusing to start services".to_string());
    }

    // The Signature Bridge is alwaysOn but deferred until onboarding so it
    // never binds before an active L1 persona exists.
    if !state.shutdown_signals.lock().unwrap().contains_key("SigBridge") {
        start_service_internal("SigBridge", &app, &state).await?;
    }

    // Remaining auto-start services (Blossom, Nostr relay, Chat).
    let auto_start = state.auto_start_settings.lock().unwrap().clone();
    for (name, enabled) in &auto_start {
        if *enabled && name != "SigBridge" {
            start_service_internal(name, &app, &state).await?;
        }
    }

    // Pairing mesh listener connects to relay.iyou.me to handle continuous mobile unpair
    ensure_pairing_mesh_listener(&app, &state);

    // Background own-author relay & Blossom self-healing mirror (L1/L2+ only; L0 excluded)
    if !state.shutdown_signals.lock().unwrap().contains_key("AuthorMirror") {
        let (tx, rx) = tokio::sync::watch::channel(false);
        state.shutdown_signals.lock().unwrap().insert("AuthorMirror".to_string(), tx);
        let mirror_app = app.clone();
        tauri::async_runtime::spawn(async move {
            nostr_relay::start_own_author_mirror_loop(mirror_app, rx).await;
        });
    }

    // RFC-006 v1.2.0 §6.5.2: Non-blocking pull reconciliation on ready boot
    // (covers startup when app_lock_enabled == false).
    let reconcile_app = app.clone();
    tauri::async_runtime::spawn(async move {
        let _ = reconcile_handles_with_registrar(&reconcile_app).await;
    });

    // Fresh kind-30078 snapshot for paired companions (no-op if none paired
    // or still locked — the unlock path re-triggers it).
    spawn_manifest_sync_if_paired(&app);

    Ok(())
}

#[tauri::command]
fn generate_did(app: AppHandle, state: State<'_, ServiceState>) -> Result<String, String> {
    // Bootstrap is legitimate here: this is the first-run onboarding entry
    // point. Corruption is surfaced, never silently regenerated.
    let vault = vault::load_or_bootstrap_vault(&app).map_err(|e| e.to_string())?;

    let did = vault
        .public_persona()
        .ok_or("No public persona found in vault")?
        .did
        .clone();
    let mut active = state.active_did.lock().unwrap();
    *active = Some(did.clone());
    Ok(did)
}

#[tauri::command]
fn import_did(
    app: AppHandle,
    did: String,
    private_key: String,
    state: State<'_, ServiceState>,
) -> Result<(), String> {
    let mut vault = match vault::load_vault(&app) {
        Ok(v) => v,
        // Only a genuinely missing vault may be seeded from the imported key.
        Err(vault::VaultLoadError::NotFound) => {
            let seed = bs58::decode(&private_key)
                .into_vec()
                .map_err(|_| "Invalid base58 private key".to_string())?;
            let mut arr = [0u8; 32];
            if seed.len() != 32 {
                return Err("Private key must be 32 bytes".to_string());
            }
            arr.copy_from_slice(&seed);
            vault::VaultStore {
                root_seed_base58: bs58::encode(arr).into_string(),
                profiles: vault::initial_profiles(&arr),
                sovereign_identities: Vec::new(),
                dependents: Vec::new(),
                roles: Vec::new(),
                businesses: Vec::new(),
                child_pods: vec![],
            }
        }
        Err(e) => return Err(e.to_string()),
    };

    if vault.get_profile_by_id(&did).is_none() {
        let profile = vault::add_profile(
            &mut vault,
            format!("imported_{}", did.chars().take(8).collect::<String>()),
            "Imported Identity".to_string(),
        )?;
        vault::save_vault(&app, &vault)?;
        let _ = invites::enroll_primary_admin(&app, &vault);
        let mut active = state.active_did.lock().unwrap();
        *active = Some(profile.did);
    } else {
        let _ = invites::enroll_primary_admin(&app, &vault);
        let mut active = state.active_did.lock().unwrap();
        *active = Some(did);
    }

    Ok(())
}

#[tauri::command]
fn get_active_did(
    app: AppHandle,
    state: State<'_, ServiceState>,
) -> Result<Option<String>, String> {
    {
        let active = state.active_did.lock().unwrap();
        if let Some(did) = active.clone() {
            return Ok(Some(did));
        }
    }

    // Try to load preferences and find the active profile
    let prefs = load_preferences(&app);
    match vault::load_vault(&app) {
        Ok(vault) => {
            // A graduated sovereign identity outranks derived personas when
            // the user has claimed custody.
            if let Some(sovereign_did) = &prefs.active_sovereign_did {
                if vault::get_sovereign_identity(&vault, sovereign_did).is_some() {
                    let mut active = state.active_did.lock().unwrap();
                    *active = Some(sovereign_did.clone());
                    return Ok(Some(sovereign_did.clone()));
                }
            }
            if let Some(profile) = vault
                .get_profile_by_id(&prefs.active_profile_id)
                .filter(|p| !p.is_anchor())
            {
                let mut active = state.active_did.lock().unwrap();
                *active = Some(profile.did.clone());
                return Ok(Some(profile.did.clone()));
            }
            // Fallback to the public persona (Level 1) if preferred profile not found
            if let Some(profile) = vault.public_persona() {
                let mut active = state.active_did.lock().unwrap();
                *active = Some(profile.did.clone());
                return Ok(Some(profile.did.clone()));
            }
            Ok(None)
        }
        // First-run: no vault yet is a normal empty state, not an error.
        Err(vault::VaultLoadError::NotFound) => Ok(None),
        // Corruption/IO faults must surface, never masquerade as "no DID".
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn get_active_profile(
    app: AppHandle,
    state: State<'_, ServiceState>,
) -> Result<vault::Profile, String> {
    if enclave_is_locked(&app) {
        if let Ok(cached) = vault::load_persona_cache(&app) {
            if let Some(active_c) = cached.iter().find(|c| c.active && c.level >= 1).or_else(|| cached.iter().find(|c| c.level == 1)) {
                let prof = vault::Profile {
                    profile_id: active_c.profile_id.clone(),
                    profile_name: active_c.name.clone(),
                    derivation_index: active_c.derivation_index,
                    did: active_c.did_key.clone(),
                    credentials: vec![],
                    nostr_pubkey_hex: active_c.nostr_pubkey_hex.clone(),
                    level: active_c.level,
                    is_system_reserved: active_c.level == 0 || active_c.derivation_index == 0,
                    active: active_c.active,
                    imported_seed_b58: None,
                    imported_nostr_sk_hex: None,
                    handle: None,
                    display_name: None,
                    avatar_url: None,
                    banner_url: None,
                    bio: None,
                    nip05: None,
                    linked_credential_ids: vec![],
                };
                let mut active = state.active_did.lock().unwrap();
                *active = Some(prof.did.clone());
                return Ok(prof);
            }
        }
    }
    let vault = vault::load_vault(&app)?;
    let profile = vault::get_active_profile(&vault)?;
    let mut active = state.active_did.lock().unwrap();
    *active = Some(profile.did.clone());
    Ok(profile)
}

#[tauri::command]
fn list_profiles(app: AppHandle) -> Result<Vec<vault::Profile>, String> {
    if enclave_is_locked(&app) {
        if let Ok(cached) = vault::load_persona_cache(&app) {
            if !cached.is_empty() {
                let profiles = cached.into_iter().map(|c| vault::Profile {
                    profile_id: c.profile_id,
                    profile_name: c.name,
                    derivation_index: c.derivation_index,
                    did: c.did_key,
                    credentials: vec![],
                    nostr_pubkey_hex: c.nostr_pubkey_hex,
                    level: c.level,
                    is_system_reserved: c.level == 0 || c.derivation_index == 0,
                    active: c.active,
                    imported_seed_b58: None,
                    imported_nostr_sk_hex: None,
                    handle: None,
                    display_name: None,
                    avatar_url: None,
                    banner_url: None,
                    bio: None,
                    nip05: None,
                    linked_credential_ids: vec![],
                }).collect();
                return Ok(profiles);
            }
        }
    }
    let vault = vault::load_vault(&app)?;
    Ok(vault::list_profiles(&vault))
}

#[tauri::command]
fn add_profile(
    app: AppHandle,
    profile_name: String,
    state: State<'_, ServiceState>,
) -> Result<vault::Profile, String> {
    let mut vault = vault::load_vault(&app)?;
    let profile_id = profile_name
        .to_lowercase()
        .replace(char::is_whitespace, "_")
        .replace(|c: char| !c.is_alphanumeric() && c != '_', "");
    let profile = vault::add_profile(&mut vault, profile_id, profile_name)?;
    vault::save_vault(&app, &vault)?;
    pairing_transport::spawn_manifest_sync(app.clone());
    let mut active = state.active_did.lock().unwrap();
    *active = Some(profile.did.clone());
    Ok(profile)
}

#[tauri::command]
fn set_active_profile(
    app: AppHandle,
    state: State<'_, ServiceState>,
    profile_id: String,
) -> Result<vault::Profile, String> {
    let mut vault = vault::load_vault(&app)?;

    // Atomically persist active: true in vault.json
    let active_persona = vault::activate_persona(&mut vault, &profile_id)?;
    vault::save_vault(&app, &vault)?;

    // Update the active DID in memory
    let mut active = state.active_did.lock().unwrap();
    *active = Some(active_persona.did.clone());

    // Update preferences and save. Selecting a derived persona deactivates
    // any graduated sovereign identity.
    let mut prefs = load_preferences(&app);
    prefs.active_profile_id = profile_id;
    prefs.active_sovereign_did = None;
    save_preferences(&app, &prefs)?;

    // Emit event to all windows
    let _ = app.emit("profile://changed", &active_persona);

    // RFC-006 §9: re-anchor open satellite sessions to the newly active
    // persona by broadcasting `profile_sync` across Port 9001.
    let sync_payload = serde_json::json!({
        "type": "profile_sync",
        "profile": vault::PublicProfileProjection::from(&active_persona)
    });
    crate::bridge::broadcast_profile_sync(&app, &sync_payload);

    Ok(active_persona)
}

#[tauri::command]
fn activate_persona(
    app: AppHandle,
    state: State<'_, ServiceState>,
    profile_id: String,
) -> Result<vault::Profile, String> {
    set_active_profile(app, state, profile_id)
}

/// RFC-006 universal profile metadata update, accessible from the iyou_home
/// frontend directly. Missing/empty/`"primary"` `profile_id` resolves to the
/// active Level 1 Public Persona; any other id must resolve in the vault. The
/// atomic vault write is guarded by the Level 0 Air-Gap Invariant
/// (`ERR_AIR_GAP_VIOLATION`), and the updated public projection is broadcast
/// to every Port 9001 satellite client as a `profile_sync` frame.
#[tauri::command]
fn set_profile_metadata(
    app: AppHandle,
    profile_id: Option<String>,
    handle: Option<String>,
    display_name: Option<String>,
    avatar_url: Option<String>,
    banner_url: Option<String>,
    bio: Option<String>,
) -> Result<vault::Profile, String> {
    // Enclave lock gate: metadata mutation is a scoped write — fail closed.
    if crate::enclave_is_locked(&app) {
        return Err(crate::enclave_locked_error().to_string());
    }

    let mut vault = vault::load_vault(&app)?;
    let target = vault::resolve_metadata_target(&vault, profile_id.as_deref().unwrap_or(""))?;
    let target_id = target.profile_id.clone();

    // Prevent unverified local @handle forgery: iyou_link is the SSOT for handle
    // claims. Non-handle metadata (display_name, avatar_url, banner_url, bio)
    // remains writable locally, and echoing the already-reconciled handle is a
    // no-op; mutating handle directly over local IPC fails closed.
    let gated_handle = match handle.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            if target.is_anchor() || target.is_system_reserved {
                return Err(
                    "ERR_AIR_GAP_VIOLATION: Level 0 identity is air-gapped from public profile metadata"
                        .to_string(),
                );
            }
            let normalized = vault::normalize_profile_handle(raw)?;
            if target.handle.as_deref() == Some(normalized.as_str()) {
                None
            } else {
                return Err(
                    "ERR_HANDLE_AUTHORITY_REQUIRED: @handles must be claimed on iyou_link (https://link.iyou.me/manager) and synced via reconcile_profile_handles"
                        .to_string(),
                );
            }
        }
        None => None,
    };

    let updated = vault::update_profile_metadata(
        &mut vault,
        &target_id,
        gated_handle,
        display_name,
        avatar_url,
        banner_url,
        bio,
    )?;
    vault::save_vault(&app, &vault)?;
    pairing_transport::spawn_manifest_sync(app.clone());

    // Fan the updated profile out to every connected satellite.
    let sync_payload = serde_json::json!({
        "type": "profile_sync",
        "profile": vault::PublicProfileProjection::from(&updated)
    });
    crate::bridge::broadcast_profile_sync(&app, &sync_payload);
    let _ = app.emit("profile://changed", &updated);

    Ok(updated)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedHandleClaim {
    pub did: String,
    pub handle: String,
    pub nip05: String,
    pub claim_signature: String,
}

/// Canonical UTF-8 signing payload for RFC-006 v1.3.0 self-verifying handle claims.
pub(crate) fn canonical_handle_claim_payload(
    did: &str,
    normalized_handle: &str,
    nip05: &str,
) -> String {
    format!("iyou-handle-claim/v1:{}:{}:{}", did, normalized_handle, nip05)
}

/// Verify a 128-char hex Ed25519 signature over
/// `iyou-handle-claim/v1:<did>:<handle>:<nip05>` against `did` (`did:key:z6Mk...`).
/// Fails closed on non-`did:key` DIDs, malformed/non-128-char hex, or invalid signatures.
pub(crate) fn verify_handle_claim_signature(
    did: &str,
    handle: &str,
    nip05: &str,
    sig_hex: &str,
) -> bool {
    let trimmed_sig = sig_hex.trim();
    if trimmed_sig.len() != 128 {
        return false;
    }
    let sig_bytes = match hex::decode(trimmed_sig) {
        Ok(b) if b.len() == 64 => b,
        _ => return false,
    };
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let signature = ed25519_dalek::Signature::from_bytes(&sig_arr);

    let trimmed_did = did.trim();
    let verifying_key = match crate::invites::did_to_verifying_key(trimmed_did) {
        Ok(vk) => vk,
        Err(_) => return false,
    };

    let payload = canonical_handle_claim_payload(trimmed_did, handle, nip05);
    use ed25519_dalek::Verifier as _;
    verifying_key.verify(payload.as_bytes(), &signature).is_ok()
}

/// Sign a canonical RFC-006 v1.3.0 Ed25519 handle claim proof for a non-L0 persona.
pub(crate) fn sign_handle_claim_in_vault(
    vault: &vault::VaultStore,
    profile_id: &str,
    raw_handle: &str,
) -> Result<SignedHandleClaim, String> {
    let target = vault::resolve_metadata_target(vault, profile_id)?;
    if target.level == 0
        || target.derivation_index == 0
        || target.is_system_reserved
        || target.is_anchor()
    {
        return Err(
            "ERR_AIR_GAP_VIOLATION: Level 0 identity is air-gapped from signing handle claims"
                .to_string(),
        );
    }

    let normalized = vault::normalize_profile_handle(raw_handle)?;
    let nip05 = vault::derive_nip05(&normalized);
    let kp = vault::get_profile_keypair(vault, &target.profile_id)?;

    let payload = canonical_handle_claim_payload(&kp.did, &normalized, &nip05);
    use ed25519_dalek::Signer as _;
    let signature = kp.signing_key.sign(payload.as_bytes());
    let claim_signature = hex::encode(signature.to_bytes());

    Ok(SignedHandleClaim {
        did: kp.did,
        handle: normalized,
        nip05,
        claim_signature,
    })
}

/// Tauri IPC command to generate a canonical RFC-006 v1.3.0 Ed25519 handle claim proof locally.
#[tauri::command]
fn sign_handle_claim(
    app: AppHandle,
    profile_id: String,
    handle: String,
) -> Result<SignedHandleClaim, String> {
    if crate::enclave_is_locked(&app) {
        return Err(crate::enclave_locked_error().to_string());
    }
    let vault = vault::load_vault(&app)?;
    sign_handle_claim_in_vault(&vault, &profile_id, &handle)
}

#[derive(Debug, Clone, Serialize)]
pub struct HandleReconcileResult {
    pub checked: usize,
    pub updated: usize,
    pub cleared: usize,
    pub updated_profiles: Vec<vault::PublicProfileProjection>,
}

#[derive(Debug, Clone)]
enum ReconcileOutcome {
    Updated {
        profile: vault::Profile,
        signature_verified: bool,
    },
    Cleared {
        profile: vault::Profile,
        prior_handle: Option<String>,
        prior_nip05: Option<String>,
    },
}

impl ReconcileOutcome {
    #[cfg(test)]
    fn into_profile(self) -> vault::Profile {
        match self {
            ReconcileOutcome::Updated { profile, .. } => profile,
            ReconcileOutcome::Cleared { profile, .. } => profile,
        }
    }
}

#[derive(Debug, Deserialize)]
struct LinkDeckByDidResponse {
    #[serde(default)]
    handle: Option<String>,
    #[serde(default)]
    claim_signature: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    avatar_url: Option<String>,
    #[serde(default)]
    banner_url: Option<String>,
    #[serde(default)]
    bio: Option<String>,
}

fn percent_encode_path_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn resolve_iyou_link_base_url() -> String {
    std::env::var("IYOU_LINK_BASE_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "https://link.iyou.me".to_string())
}

/// Core non-L0 pull reconciliation against an `iyou_link` base URL.
/// Strictly skips Level 0 Anchor profiles (`level == 0 || derivation_index == 0 || is_system_reserved`).
/// Enforces RFC-006 v1.3.0 §6.6.2 + authoritative 404 clearing:
/// - Explicit HTTP `404 Not Found`: authoritative confirmation that this DID has
///   no claimed handle on `iyou_link`. If `profile.handle` or `profile.nip05` is
///   populated locally, clears both to `None`.
/// - `5xx`, `429`, timeouts, or network errors: fail-open no-op so offline boots
///   or registrar outages never wipe valid handles.
/// - Rule A: Any non-empty `claim_signature` MUST verify against `profile.did` (`did:key:z6Mk...`);
///   tampered or malformed signatures fail closed without mutating the vault.
/// - Rule B: An already-set local `profile.handle` differing from the incoming handle can ONLY
///   be overwritten when accompanied by a cryptographically valid `claim_signature`. Unset
///   (`None`) local handles may still hydrate from unsigned legacy registrar rows.
/// Returns `(checked_count, outcomes)` after mutating `vault` in memory.
async fn reconcile_vault_handles_with_base_url_inner(
    vault: &mut vault::VaultStore,
    base_url: &str,
) -> (usize, Vec<ReconcileOutcome>) {
    let trimmed_base = base_url.trim().trim_end_matches('/');
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(4))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("DEBUG: iyou_link reconciler HTTP client init failed: {}", e);
            return (0, vec![]);
        }
    };

    // Strict Level 0 Air-Gap Invariant: only query non-L0 personas.
    let eligible: Vec<(String, String, Option<String>, Option<String>)> = vault
        .profiles
        .iter()
        .filter(|p| p.level >= 1 && p.derivation_index >= 1 && !p.is_system_reserved)
        .map(|p| {
            (
                p.profile_id.clone(),
                p.did.clone(),
                p.handle.clone(),
                p.nip05.clone(),
            )
        })
        .collect();

    let checked = eligible.len();
    let mut outcomes: Vec<ReconcileOutcome> = Vec::new();

    for (profile_id, did, current_handle, current_nip05) in eligible {
        let encoded_did = percent_encode_path_segment(&did);
        let url = format!("{}/api/deck/by-did/{}/", trimmed_base, encoded_did);

        let resp = match client
            .get(&url)
            .header("Accept", "application/json")
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "DEBUG: iyou_link handle reconcile request skipped for {}: {}",
                    profile_id, e
                );
                continue;
            }
        };

        // Authoritative 404 Not Found: this DID has no claimed handle on
        // iyou_link. Clear stale/unverified local handle & nip05 while keeping
        // 5xx/network errors as fail-open no-ops.
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            if current_handle.is_some() || current_nip05.is_some() {
                match vault::clear_profile_handle(vault, &profile_id) {
                    Ok(cleared) => {
                        eprintln!(
                            "INFO: iyou_link returned HTTP 404 for {} ({}); cleared unverified local handle/nip05",
                            profile_id, did
                        );
                        outcomes.push(ReconcileOutcome::Cleared {
                            profile: cleared,
                            prior_handle: current_handle,
                            prior_nip05: current_nip05,
                        });
                    }
                    Err(e) => {
                        eprintln!(
                            "DEBUG: iyou_link 404 handle clear skipped for {}: {}",
                            profile_id, e
                        );
                    }
                }
            }
            continue;
        }

        if !resp.status().is_success() {
            eprintln!(
                "DEBUG: iyou_link handle reconcile HTTP {} for {} (no-op)",
                resp.status(),
                profile_id
            );
            continue;
        }

        let body = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                eprintln!(
                    "DEBUG: iyou_link handle reconcile body read failed for {}: {}",
                    profile_id, e
                );
                continue;
            }
        };

        let deck: LinkDeckByDidResponse = match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(e) => {
                eprintln!(
                    "DEBUG: iyou_link handle reconcile invalid JSON for {}: {}",
                    profile_id, e
                );
                continue;
            }
        };

        let Some(raw_handle) = deck
            .handle
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        let normalized = match vault::normalize_profile_handle(raw_handle) {
            Ok(h) => h,
            Err(e) => {
                eprintln!(
                    "DEBUG: iyou_link handle reconcile rejected invalid handle for {}: {}",
                    profile_id, e
                );
                continue;
            }
        };
        let derived_nip05 = vault::derive_nip05(&normalized);

        // Rule A (Reject Tampered Signatures): If a non-empty `claim_signature`
        // is supplied, verify it fail-closed against `profile.did` before any
        // further processing or vault mutation.
        let claim_sig = deck
            .claim_signature
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let signature_verified = match claim_sig {
            Some(sig) => {
                if !verify_handle_claim_signature(&did, &normalized, &derived_nip05, sig) {
                    eprintln!(
                        "SECURITY WARNING: iyou_link handle reconcile rejected invalid claim_signature for {} ({})",
                        profile_id, did
                    );
                    continue;
                }
                true
            }
            None => false,
        };

        // Rule B (Protect Existing Local Handles from Unsigned DB Mutations):
        // Never overwrite an already-populated differing local handle unless
        // the registrar row carries a cryptographically verified `claim_signature`.
        let local_existing = current_handle
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(existing) = local_existing {
            if existing != normalized.as_str() && !signature_verified {
                eprintln!(
                    "SECURITY WARNING: iyou_link handle reconcile blocked unsigned overwrite of local handle '{}' with '{}' for {} ({})",
                    existing, normalized, profile_id, did
                );
                continue;
            }
        }

        if current_handle.as_deref() == Some(normalized.as_str())
            && current_nip05.as_deref() == Some(derived_nip05.as_str())
        {
            continue;
        }

        let clean_opt = |opt: Option<String>| -> Option<String> {
            opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
        };

        match vault::update_profile_metadata(
            vault,
            &profile_id,
            Some(normalized),
            clean_opt(deck.display_name),
            clean_opt(deck.avatar_url),
            clean_opt(deck.banner_url),
            clean_opt(deck.bio),
        ) {
            Ok(updated) => outcomes.push(ReconcileOutcome::Updated {
                profile: updated,
                signature_verified,
            }),
            Err(e) => {
                eprintln!(
                    "DEBUG: iyou_link handle reconcile vault update skipped for {}: {}",
                    profile_id, e
                );
            }
        }
    }

    (checked, outcomes)
}

/// Core non-L0 pull reconciliation against an `iyou_link` base URL.
/// Strictly skips Level 0 Anchor profiles (`level == 0 || derivation_index == 0 || is_system_reserved`).
/// Returns `(checked_count, updated_profiles)` after mutating `vault` in memory.
#[cfg(test)]
async fn reconcile_vault_handles_with_base_url(
    vault: &mut vault::VaultStore,
    base_url: &str,
) -> (usize, Vec<vault::Profile>) {
    let (checked, entries) = reconcile_vault_handles_with_base_url_inner(vault, base_url).await;
    let profiles = entries.into_iter().map(ReconcileOutcome::into_profile).collect();
    (checked, profiles)
}

/// Non-blocking pull reconciler (`RFC-006` v1.3.0 §6.5.2 / §6.6.2): queries `iyou_link`
/// (`IYOU_LINK_BASE_URL` or `https://link.iyou.me`) for non-L0 personas,
/// clears unverified local handles on authoritative HTTP `404`, verifies
/// `claim_signature` proofs and guards existing local handles, commits any
/// changes atomically to `vault.json`, emits `profile://changed`, and
/// broadcasts `profile_sync` over Port `9001` when the active public persona
/// is updated or cleared.
pub(crate) async fn reconcile_handles_with_registrar(
    app: &AppHandle,
) -> Result<HandleReconcileResult, String> {
    let mut snapshot = match vault::load_vault(app) {
        Ok(v) => v,
        Err(_) => {
            return Ok(HandleReconcileResult {
                checked: 0,
                updated: 0,
                cleared: 0,
                updated_profiles: vec![],
            });
        }
    };

    let base_url = resolve_iyou_link_base_url();
    let (checked, reconciled) =
        reconcile_vault_handles_with_base_url_inner(&mut snapshot, &base_url).await;

    if reconciled.is_empty() {
        return Ok(HandleReconcileResult {
            checked,
            updated: 0,
            cleared: 0,
            updated_profiles: vec![],
        });
    }

    // Reload fresh vault right before atomic commit so concurrent local edits
    // are never clobbered by network latency, and re-enforce Rule B against
    // the freshly reloaded handle.
    let mut fresh_vault = vault::load_vault(app).map_err(|e| e.to_string())?;
    let mut committed: Vec<vault::Profile> = Vec::new();
    let mut cleared_count: usize = 0;

    for outcome in reconciled {
        match outcome {
            ReconcileOutcome::Cleared {
                profile,
                prior_handle,
                prior_nip05,
            } => {
                if let Some(current) = fresh_vault.get_profile_by_id(&profile.profile_id) {
                    // Only clear if the profile still holds the same unverified handle/nip05
                    // (or stale nip05 with no handle) so we never clobber a concurrent fresh claim.
                    let unchanged_stale =
                        current.handle == prior_handle && current.nip05 == prior_nip05;
                    let orphaned_nip05 = prior_handle.is_none()
                        && current.handle.is_none()
                        && current.nip05.is_some();
                    if (current.handle.is_some() || current.nip05.is_some())
                        && (unchanged_stale || orphaned_nip05)
                    {
                        if let Ok(cleared) =
                            vault::clear_profile_handle(&mut fresh_vault, &profile.profile_id)
                        {
                            cleared_count += 1;
                            committed.push(cleared);
                        }
                    }
                }
            }
            ReconcileOutcome::Updated {
                profile: item,
                signature_verified,
            } => {
                if let Some(current) = fresh_vault.get_profile_by_id(&item.profile_id) {
                    if let Some(existing) = current
                        .handle
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if item.handle.as_deref() != Some(existing) && !signature_verified {
                            eprintln!(
                                "SECURITY WARNING: iyou_link handle reconcile commit blocked concurrent unsigned overwrite of local handle '{}' for {}",
                                existing, item.profile_id
                            );
                            continue;
                        }
                    }
                }
                if let Ok(updated) = vault::update_profile_metadata(
                    &mut fresh_vault,
                    &item.profile_id,
                    item.handle,
                    item.display_name,
                    item.avatar_url,
                    item.banner_url,
                    item.bio,
                ) {
                    committed.push(updated);
                }
            }
        }
    }

    if committed.is_empty() {
        return Ok(HandleReconcileResult {
            checked,
            updated: 0,
            cleared: 0,
            updated_profiles: vec![],
        });
    }

    vault::save_vault(app, &fresh_vault).map_err(|e| e.to_string())?;
    spawn_manifest_sync_if_paired(app);

    let active_profile = vault::get_active_profile(&fresh_vault).ok();
    let active_id = active_profile.as_ref().map(|p| p.profile_id.clone());

    let mut projections: Vec<vault::PublicProfileProjection> = Vec::with_capacity(committed.len());
    for updated in &committed {
        let projection = vault::PublicProfileProjection::from(updated);
        if Some(updated.profile_id.as_str()) == active_id.as_deref() {
            let sync_payload = serde_json::json!({
                "type": "profile_sync",
                "profile": &projection,
            });
            crate::bridge::broadcast_profile_sync(app, &sync_payload);
        }
        projections.push(projection);
    }

    // Emit `profile://changed` with the active profile's current projection so
    // App.tsx's active persona pill and ProjectZero's persona list both refresh
    // immediately without clobbering activeProfile with a non-active burner.
    if let Some(ref active) = active_profile {
        let active_projection = vault::PublicProfileProjection::from(active);
        let _ = app.emit("profile://changed", &active_projection);
    } else if let Some(first) = projections.first() {
        let _ = app.emit("profile://changed", first);
    }

    Ok(HandleReconcileResult {
        checked,
        updated: projections.len(),
        cleared: cleared_count,
        updated_profiles: projections,
    })
}

/// On-demand IPC trigger for `iyou_link` handle reconciliation (`RFC-006` v1.2.0).
#[tauri::command]
async fn reconcile_profile_handles(app: AppHandle) -> Result<HandleReconcileResult, String> {
    if crate::enclave_is_locked(&app) {
        return Err(crate::enclave_locked_error().to_string());
    }
    reconcile_handles_with_registrar(&app).await
}

#[tauri::command]
fn remove_profile(
    app: AppHandle,
    state: State<'_, ServiceState>,
    profile_id: String,
) -> Result<(), String> {
    let mut vault = vault::load_vault(&app)?;

    // Structural deletion guard: system-reserved / Level 0 profiles are
    // protected regardless of their id string.
    if let Some(target) = vault.get_profile_by_id(&profile_id) {
        if target.is_system_reserved || target.level == 0 || target.derivation_index == 0 {
            return Err("Cannot delete system reserved profile".to_string());
        }
    }

    // Check if this is the currently active profile
    let prefs = load_preferences(&app);
    let was_active = prefs.active_profile_id == profile_id;

    // Remove the profile
    vault::remove_profile(&mut vault, &profile_id)?;

    // If we removed the active profile, reset to the public persona
    if was_active {
        let mut prefs = load_preferences(&app);
        prefs.active_profile_id = vault::DEFAULT_PERSONA_PROFILE_ID.to_string();
        save_preferences(&app, &prefs)?;

        if let Ok(active_p) = vault::activate_persona(&mut vault, vault::DEFAULT_PERSONA_PROFILE_ID) {
            let _ = vault::save_vault(&app, &vault);
            let mut active = state.active_did.lock().unwrap();
            *active = Some(active_p.did.clone());
            let _ = app.emit("profile://changed", &active_p);
        } else {
            let _ = vault::save_vault(&app, &vault);
            if let Some(profile) = vault.public_persona() {
                let mut active = state.active_did.lock().unwrap();
                *active = Some(profile.did.clone());
                let _ = app.emit("profile://changed", profile);
            }
        }
    } else {
        vault::save_vault(&app, &vault)?;
    }

    pairing_transport::spawn_manifest_sync(app.clone());
    Ok(())
}

#[tauri::command]
fn sign_auth_challenge(
    app: AppHandle,
    challenge: String,
    did_id: String,
    profile_id: Option<String>,
) -> Result<String, String> {
    if crate::enclave_is_locked(&app) {
        return Err("Enclave is locked. Unlock iyou_home to authorize signing.".to_string());
    }
    let (signing_key, did) = resolve_profile_keypair(&app, profile_id)?;
    if !did_id.is_empty() && did != did_id {
        return Err("Requested DID does not match the active Vault identity".to_string());
    }
    sign_challenge_with_keypair(&signing_key, &did, &challenge)
}

#[tauri::command]
fn get_public_did_document(did: String) -> Result<String, String> {
    did_rust::resolve_did(&did).map_err(|e| format!("Failed to resolve DID document: {}", e))
}

// ---------- invite capability tokens (RFC-002) ----------

/// Mint a signed invite capability token with the active Level 1 identity.
/// Issuance is gated on the caller's resolved role (RFC-002 §5.2): Admin is
/// unlimited, Member is vetted and quota-capped at 3 per rolling 30 days,
/// Guest cannot mint. The Genesis / Operator identity is exempt from the
/// rolling cap (see `invites::issuance_quota_limit`); the moderation-flag
/// gate still applies to it.
#[tauri::command]
fn create_invite_token(
    app: AppHandle,
    tier: String,
    max_uses: u32,
    valid_days: u64,
    scope: Vec<String>,
    satellite_id: Option<String>,
) -> Result<invites::InviteCapabilityToken, String> {
    if crate::enclave_is_locked(&app) {
        return Err("Enclave is locked. Unlock iyou_home to authorize signing.".to_string());
    }
    let (signing_key, did) = resolve_profile_keypair(&app, None)?;
    invites::mint_invite_token(
        &app,
        &signing_key,
        &did,
        &tier,
        max_uses,
        valid_days,
        scope,
        satellite_id,
    )
}

/// List every issued invite (newest first) with its computed status pill.
#[tauri::command]
fn list_invites(app: AppHandle) -> Result<Vec<invites::InviteRecord>, String> {
    let conn = invites::invites_connection(&app)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    invites::list_invite_records(&conn, now)
}

/// Revoke an invite by nonce: tombstones the nonce, stamps `revoked_at` on
/// the graph edge and token store, and refuses unknown nonces (fail-closed).
#[tauri::command]
fn revoke_invite(app: AppHandle, nonce: String) -> Result<(), String> {
    if crate::enclave_is_locked(&app) {
        return Err("Enclave is locked. Unlock iyou_home to authorize revocation.".to_string());
    }
    let (_, did) = resolve_profile_keypair(&app, None)?;
    let mut conn = invites::invites_connection(&app)?;
    invites::revoke_invite_nonce(&mut conn, &nonce, &did)
}

/// Admission-gate preview: schema → expiry → signature → revocation → use
/// budget → replay/self-claim, returning the RFC-002 denial code on failure.
#[tauri::command]
fn validate_invite_token(
    app: AppHandle,
    token_json: String,
    presenting_did: String,
) -> Result<invites::ValidationResult, String> {
    let token: invites::InviteCapabilityToken = serde_json::from_str(&token_json)
        .map_err(|e| format!("Invalid token schema: {}", e))?;
    let conn = invites::invites_connection(&app)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let revoked = invites::is_nonce_revoked(&conn, &token.nonce)?;
    let (known_uses, claimed_child) = invites::lookup_issued_uses(&conn, &token.nonce)?
        .map(|(uses, child)| (Some(uses), child))
        .unwrap_or((None, String::new()));
    let claimed = if claimed_child.is_empty() {
        None
    } else {
        Some(claimed_child)
    };
    let outcome = invites::validate_token(
        &token,
        now,
        revoked,
        known_uses,
        claimed.as_deref(),
        &presenting_did,
    );
    match outcome {
        Ok(()) => Ok(invites::ValidationResult {
            valid: true,
            reason: None,
            detail: None,
            issuer_did: Some(token.issuer_did),
            tier: Some(token.tier),
            expires_at: Some(token.expires_at),
        }),
        Err(reason) => Ok(invites::ValidationResult {
            valid: false,
            reason: Some(reason.code().to_string()),
            detail: Some(reason.message()),
            issuer_did: Some(token.issuer_did),
            tier: Some(token.tier),
            expires_at: Some(token.expires_at),
        }),
    }
}

/// Issuer standing for the UI badge: role, rolling quota, vetting progress.
#[tauri::command]
fn get_issuer_status(app: AppHandle) -> Result<invites::IssuerStatus, String> {
    let (_, did) = resolve_profile_keypair(&app, None)?;
    invites::issuer_status(&app, &did)
}

/// Alias for `get_issuer_status` returning full invite vetting and role standing.
#[tauri::command]
fn get_invite_vetting_status(app: AppHandle) -> Result<invites::IssuerStatus, String> {
    get_issuer_status(app)
}

/// Operator configuration: upsert an issuer role in the local registry.
/// This mirrors the RFC-002 node-side `admin_dids` list for the stand-alone
/// client so Admin / Steward issuance can be exercised locally.
#[tauri::command]
fn set_issuer_role(app: AppHandle, did: String, role: String) -> Result<(), String> {
    if did.trim().is_empty() {
        return Err("issuer DID must not be empty".to_string());
    }
    let role_enum = invites::InviteTier::parse(&role)?;
    let conn = invites::invites_connection(&app)?;
    invites::set_issuer_role_in_db(&conn, &did, role_enum)
}

/// Admin / Network Seeding action: mint a signed W3C `StewardDelegation`
/// Verifiable Credential for `friend_did` (`did:key:z6Mk...`) and record them
/// as `steward` in `invites.db` so they can seed the network immediately.
#[tauri::command]
fn mint_steward_delegation(
    app: AppHandle,
    friend_did: String,
    valid_days: Option<u64>,
) -> Result<invites::StewardDelegationResult, String> {
    if crate::enclave_is_locked(&app) {
        return Err("Enclave is locked. Unlock iyou_home to authorize signing.".to_string());
    }
    // Fail closed with 403 Forbidden unless active L1 identity is Admin/Genesis.
    let admin_did = moderation::require_admin(&app)?;
    let (signing_key, resolved_did) = resolve_profile_keypair(&app, None)?;
    if resolved_did != admin_did {
        return Err("403 Forbidden: active signing key does not match admin DID".to_string());
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let delegation = invites::mint_steward_delegation_vc(
        &signing_key,
        &admin_did,
        &friend_did,
        valid_days.unwrap_or(90),
        now,
    )?;

    let conn = invites::invites_connection(&app)?;
    invites::set_issuer_role_in_db(&conn, &delegation.subject_did, invites::InviteTier::Steward)?;

    Ok(delegation)
}

/// Import a signed W3C `StewardDelegation` JSON credential into the active
/// profile's vault, immediately unlocking Founding Steward invite minting
/// (`max_uses <= 25`, `10` tokens / 30d, 0-contact / 0d-age waiver).
#[tauri::command]
fn import_steward_credential(
    app: AppHandle,
    credential_json: String,
) -> Result<invites::IssuerStatus, String> {
    if crate::enclave_is_locked(&app) {
        return Err("Enclave is locked. Unlock iyou_home to import credentials.".to_string());
    }
    let mut vault = vault::load_vault(&app).map_err(|e| e.to_string())?;
    let active_profile = vault::get_active_profile(&vault)?;
    if active_profile.is_anchor() || active_profile.is_system_reserved {
        return Err("ERR_AIR_GAP_VIOLATION: Level 0 Anchor cannot hold Steward credentials".to_string());
    }
    let active_profile_id = active_profile.profile_id.clone();
    let active_did = active_profile.did.clone();

    let conn = invites::invites_connection(&app)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let verified_vc = invites::verify_steward_delegation_vc(
        &credential_json,
        &active_did,
        now,
        None,
        Some(&conn),
    )?;

    vault::add_credential_to_profile(&mut vault, &active_profile_id, verified_vc)?;
    vault::save_vault(&app, &vault)?;

    // Record Steward standing in invites.db unless the caller is already Admin.
    if invites::resolve_issuer_role(&conn, &active_did) != invites::InviteTier::Admin {
        let _ = invites::set_issuer_role_in_db(&conn, &active_did, invites::InviteTier::Steward);
    }

    invites::issuer_status(&app, &active_did)
}

/// Operator-tunable RFC-002 §5.2 mutual-contact threshold.
///
/// Persists `invite_min_contacts` in `preferences.json` and returns the clamped
/// value actually in force. This is an *operator preference*, never a
/// per-request client argument: the value is read back by the enclave at
/// enforcement time, so a member cannot weaken the gate for themselves by
/// passing a lower number to `create_invite_token`.
///
/// Genesis / Admin issuers are unaffected — they already bypass the gate.
/// Moderation flags are never waived, at any threshold.
#[tauri::command]
fn set_vetting_threshold(app: AppHandle, min_contacts: u32) -> Result<u32, String> {
    if min_contacts as usize > invites::MAX_CONTACTS_THRESHOLD_CEILING {
        return Err(format!(
            "invite_min_contacts must not exceed {}",
            invites::MAX_CONTACTS_THRESHOLD_CEILING
        ));
    }
    let mut prefs = load_preferences(&app);
    prefs.invite_min_contacts = min_contacts;
    save_preferences(&app, &prefs)?;
    Ok(invites::clamp_min_contacts(prefs.invite_min_contacts) as u32)
}

/// Render a signed invite token's shareable handoff: the scannable airlock
/// deep link plus a QR data URL encoding that same link.
///
/// The QR carries an absolute `https://` URL, not the raw token JSON, so mobile
/// cameras surface it as a browser link instead of mis-parsing it as an
/// SMS/phone-number payload. Both the link and the QR derive from the same
/// `token_json`, so they cannot drift.
#[tauri::command]
fn render_invite_qr(token_json: String) -> Result<invites::InviteQrPayload, String> {
    invites::render_invite_qr_payload(&token_json)
}

// ---------- RFC-003 satellite admin & moderation ----------

/// Probe whether the active L1 DID is an authorized `admin_dids` entry.
/// Never errors on authorization — the caller renders a lock badge instead.
#[tauri::command]
fn admin_probe(satellite_id: String, app: AppHandle) -> Result<moderation::AdminProbeResult, String> {
    let admin_did = moderation::require_admin(&app).ok();
    Ok(moderation::AdminProbeResult {
        authorized: admin_did.is_some(),
        admin_did,
        satellite_id: if satellite_id.trim().is_empty() {
            None
        } else {
            Some(satellite_id.trim().to_string())
        },
    })
}

/// Member directory projected from the RFC-002 invite graph.
#[tauri::command]
fn admin_list_members(
    satellite_id: String,
    app: AppHandle,
) -> Result<Vec<moderation::MemberRecord>, String> {
    let _admin = moderation::require_admin(&app)?;
    let (_, active_did) = resolve_profile_keypair(&app, None)?;
    let mod_conn = moderation::moderation_connection(&app)?;
    let invite_conn = invites::invites_connection(&app)?;
    let now = moderation::now_unix();
    let members = moderation::list_members(&mod_conn, &invite_conn, &active_did, now)?;
    let _ = satellite_id;
    Ok(members)
}

/// Active (non-expired, non-soft-deleted) ban rows.
#[tauri::command]
fn admin_list_bans(
    satellite_id: String,
    app: AppHandle,
) -> Result<Vec<moderation::BanRecord>, String> {
    let _admin = moderation::require_admin(&app)?;
    let conn = moderation::moderation_connection(&app)?;
    let _ = satellite_id;
    moderation::list_bans(&conn, false)
}

/// Chronological `moderation_actions` audit trail (append-only).
#[tauri::command]
fn admin_list_actions(
    satellite_id: String,
    app: AppHandle,
    limit: Option<u32>,
) -> Result<Vec<moderation::ModerationAction>, String> {
    let _admin = moderation::require_admin(&app)?;
    let conn = moderation::moderation_connection(&app)?;
    let _ = satellite_id;
    moderation::list_actions(&conn, limit.unwrap_or(100))
}

/// Sever live connections for a DID (RFC-003 §5.1): build the typed
/// termination frame, increment `severed_conns`, and append the audit row.
#[tauri::command]
fn admin_sever(
    satellite_id: String,
    target_did: String,
    app: AppHandle,
    state: State<'_, ServiceState>,
) -> Result<u32, String> {
    let admin_did = moderation::require_admin(&app)?;
    let live = state
        .moderation_connections
        .lock()
        .unwrap()
        .get(&target_did)
        .copied()
        .unwrap_or(0);
    let mut conn = moderation::moderation_connection(&app)?;
    let _ = satellite_id;
    moderation::sever_connections(
        &mut conn,
        &target_did,
        live,
        &admin_did,
        "operator: manual disconnect",
        None,
        "node",
    )
}

/// 1-click ban: ledger insert + sever + optional invite-branch pruning and
/// content purge (with kind:1605 tombstone broadcast).
#[tauri::command]
fn admin_ban(
    satellite_id: String,
    target_did: String,
    reason: String,
    scope: String,
    expires_at: Option<u64>,
    prune_branch: bool,
    purge_content: bool,
    evidence_hashes: Vec<String>,
    app: AppHandle,
    state: State<'_, ServiceState>,
) -> Result<moderation::BanReport, String> {
    let admin_did = moderation::require_admin(&app)?;
    let _ = satellite_id;
    if target_did.trim().is_empty() {
        return Err("target DID must not be empty".to_string());
    }
    if admin_did == target_did {
        return Err("Refusing to ban the active admin identity".to_string());
    }
    let scope = if scope.trim().is_empty() {
        "node".to_string()
    } else {
        scope.trim().to_ascii_lowercase()
    };
    let evidence = if evidence_hashes.is_empty() {
        None
    } else {
        Some(
            evidence_hashes
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(","),
        )
    };

    let mut conn = moderation::moderation_connection(&app)?;
    let ban_id = moderation::insert_ban(
        &mut conn,
        &target_did,
        &reason,
        &admin_did,
        &scope,
        expires_at,
        evidence.as_deref(),
    )?;

    let live = state
        .moderation_connections
        .lock()
        .unwrap()
        .get(&target_did)
        .copied()
        .unwrap_or(0);
    let severed = moderation::sever_connections(
        &mut conn,
        &target_did,
        live,
        &admin_did,
        &reason,
        Some(ban_id),
        &scope,
    )?;

    // RFC-002 branch pruning: revoke every invite the banned DID issued.
    let mut invite_conn = invites::invites_connection(&app)?;
    let pruned = if prune_branch {
        invites::prune_issuer_branch(&mut invite_conn, &target_did, &admin_did)?
    } else {
        0
    };

    // Content purge cascade (T1 tombstone + T2 media + T3 peer broadcast).
    let mut tombstones = 0;
    let mut blobs_deleted = 0;
    let mut events_broadcast = 0;
    if purge_content {
        let report = purge_content_internal(&app, &admin_did, &target_did, true)?;
        tombstones = report.tombstones;
        blobs_deleted = report.blobs_deleted;
        events_broadcast = report.events_broadcast;
    }

    println!(
        "[MODERATION] ban #{} {} by {} (severed {}, pruned {}, tombstones {}, media {}, broadcast {})",
        ban_id, target_did, admin_did, severed, pruned, tombstones, blobs_deleted, events_broadcast
    );

    Ok(moderation::BanReport {
        ban_id,
        did: target_did,
        severed_conns: severed,
        pruned_tokens: pruned,
        tombstones,
        blobs_deleted,
        events_broadcast,
    })
}

/// Soft-delete the ban row; the immutable audit trail keeps the origin.
#[tauri::command]
fn admin_unban(satellite_id: String, target_did: String, app: AppHandle) -> Result<(), String> {
    let admin_did = moderation::require_admin(&app)?;
    let _ = satellite_id;
    let mut conn = moderation::moderation_connection(&app)?;
    moderation::soft_delete_ban(&mut conn, &target_did, &admin_did)
}

/// Tombstone & purge engine for a subject DID (RFC-003 §5.3).
#[tauri::command]
fn admin_purge(
    satellite_id: String,
    target_did: String,
    cascade_media: bool,
    app: AppHandle,
) -> Result<moderation::PurgeReport, String> {
    let admin_did = moderation::require_admin(&app)?;
    let _ = satellite_id;
    purge_content_internal(&app, &admin_did, &target_did, cascade_media)
}

/// T1 + T2 purge cascade, then T3: construct, sign and persist a kind:1605
/// moderation tombstone referencing every newly tombstoned event id.
fn purge_content_internal(
    app: &AppHandle,
    actor_did: &str,
    subject_did: &str,
    cascade_media: bool,
) -> Result<moderation::PurgeReport, String> {
    let mod_conn = moderation::moderation_connection(app)?;
    let db_path = moderation::relay_db_path(app);
    let relay = if db_path.exists() {
        Some(
            rusqlite::Connection::open(&db_path)
                .map_err(|e| format!("Failed to open relay ledger: {}", e))?,
        )
    } else {
        None
    };
    let blobs_dir = moderation::blobs_dir_path(app);
    let mut report = moderation::tombstone_and_purge(
        &mod_conn,
        relay.as_ref(),
        &blobs_dir,
        subject_did,
        actor_did,
        cascade_media,
    )?;
    if !report.tombstoned_ids.is_empty() {
        report.events_broadcast = broadcast_moderation_tombstone(app, subject_did, &report.tombstoned_ids)?;
    }
    Ok(report)
}

/// Build, sign (active L1 persona, secp256k1 Schnorr) and persist a NIP-01
/// `kind:1605` moderation_tombstone with `["e", event_id]` refs, written to
/// the local relay datastore as the node's local copy of the peer broadcast.
fn broadcast_moderation_tombstone(
    app: &AppHandle,
    subject_did: &str,
    event_ids: &[String],
) -> Result<usize, String> {
    if event_ids.is_empty() {
        return Ok(0);
    }

    let vault = vault::load_vault(app)?;
    let profile = vault::get_active_profile(&vault).map_err(|e| e.to_string())?;
    let nostr_pubkey_hex = profile.nostr_pubkey_hex.clone();
    let now = moderation::now_unix() as i64;

    let e_tags: Vec<serde_json::Value> = event_ids
        .iter()
        .map(|id| serde_json::json!(["e", id]))
        .collect();
    let mut event = serde_json::json!({
        "pubkey": nostr_pubkey_hex,
        "created_at": now,
        "kind": 1605,
        "tags": serde_json::Value::Array(e_tags),
        "content": serde_json::json!({
            "type": "moderation_tombstone",
            "subject_did": subject_did,
        })
        .to_string(),
    });

    let id_hex = sign_event_with_vault(app, &mut event)?;

    // Persist the tombstone to the local relay datastore.
    let db_path = moderation::relay_db_path(app);
    if db_path.exists() {
        if let Ok(relay) = rusqlite::Connection::open(&db_path) {
            let _ = nostr_relay::ensure_deleted_column(&relay);
            let _ = relay.execute(
                "INSERT OR IGNORE INTO events (id, pubkey, created_at, kind, tags, content, sig) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    id_hex,
                    nostr_pubkey_hex,
                    now,
                    1605_i64,
                    event["tags"].to_string(),
                    event["content"].as_str().unwrap_or(""),
                    event["sig"].as_str().unwrap_or(""),
                ],
            );
        }
    }

    println!(
        "[MODERATION] kind:1605 tombstone {} broadcast for {} ({} event refs)",
        id_hex,
        subject_did,
        event_ids.len()
    );
    Ok(1)
}

#[cfg(target_os = "macos")]
extern "C" {
    fn activate_macos_app_foreground();
}

pub fn focus_main_window(app: &AppHandle) {
    #[cfg(target_os = "macos")]
    {
        let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
        unsafe {
            activate_macos_app_foreground();
        }
    }
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Wake and focus the main window when a locked-enclave `:9001` request
/// requires operator unlock, additionally requesting critical OS user
/// attention so `iyou_home` surfaces reliably from behind a browser.
pub fn focus_main_window_for_unlock(app: &AppHandle) {
    focus_main_window(app);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.request_user_attention(Some(tauri::UserAttentionType::Critical));
    }
}

#[tauri::command]
fn show_main_window(app: AppHandle) {
    focus_main_window(&app);
}

#[tauri::command]
fn cancel_locked_waiters(app: AppHandle, ws_state: State<'_, WsState>) -> usize {
    let cancelled = bridge::cancel_all_locked_waiters_in_state(&ws_state);
    bridge::emit_unlock_requested_snapshot(&app, &ws_state);
    cancelled
}

#[tauri::command]
fn register_challenge_pipe(channel: tauri::ipc::Channel<String>, state: State<'_, WsState>) {
    let pending = state
        .pending_messages
        .lock()
        .unwrap()
        .drain(..)
        .collect::<Vec<_>>();
    *state.challenge_channel.lock().unwrap() = Some(channel.clone());
    let count = pending.len();
    for msg in &pending {
        let _ = channel.send(msg.clone());
    }
    println!(
        "DEBUG: Challenge channel registered by React (flushed {} queued)",
        count
    );
}

#[tauri::command]
async fn submit_ws_response(
    _id: String,
    challenge: String,
    approved: bool,
    app: AppHandle,
    ws_state: State<'_, WsState>,
    profile_id: Option<String>,
    conn_id: Option<u64>,
    req_id: Option<String>,
) -> Result<(), String> {
    let sender = {
        let sender_opt = if let Some(cid) = conn_id {
            ws_state.client_senders.lock().unwrap().get(&cid).cloned()
        } else {
            None
        };
        sender_opt
            .or_else(|| ws_state.response_sender.lock().unwrap().clone())
            .ok_or("No WebSocket connected")?
    };

    if !approved {
        let mut denied = serde_json::json!({"status": "denied"});
        if let Some(ref rid) = req_id {
            denied["req_id"] = serde_json::Value::String(rid.clone());
        }
        let _ = sender.send(Message::Text(denied.to_string().into()));
        println!("WS sign request denied by user");
        return Ok(());
    }

    // Enclave lock gate: an approval arriving while the app is locked must
    // not produce a signature. Fail closed with the satellite contract frame.
    if crate::enclave_is_locked(&app) {
        let _ = sender.send(Message::Text(
            crate::enclave_locked_error_with_req_id(req_id.as_deref())
                .to_string()
                .into(),
        ));
        return Ok(());
    }

    let (signing_key, did) = resolve_profile_keypair(&app, profile_id)?;
    let signed_vp = sign_challenge_with_keypair(&signing_key, &did, &challenge)?;
    let vp_value: serde_json::Value = serde_json::from_str(&signed_vp)
        .map_err(|e| format!("Failed to parse signed VP as JSON: {}", e))?;

    let mut response = serde_json::json!({
        "type": "signature",
        "vp": vp_value
    });
    if let Some(ref rid) = req_id {
        response["req_id"] = serde_json::Value::String(rid.clone());
    }

    println!("Sending signed VP back to browser");
    let _ = sender.send(Message::Text(response.to_string().into()));
    Ok(())
}

#[tauri::command]
async fn submit_ws_event_response(
    event_json: String,
    approved: bool,
    app: AppHandle,
    ws_state: State<'_, WsState>,
    profile_id: Option<String>,
    conn_id: Option<u64>,
    req_id: Option<String>,
) -> Result<(), String> {
    let sender = {
        let sender_opt = if let Some(cid) = conn_id {
            ws_state.client_senders.lock().unwrap().get(&cid).cloned()
        } else {
            None
        };
        sender_opt
            .or_else(|| ws_state.response_sender.lock().unwrap().clone())
            .ok_or("No WebSocket connected")?
    };

    if !approved {
        let mut denied = serde_json::json!({"status": "denied"});
        if let Some(ref rid) = req_id {
            denied["req_id"] = serde_json::Value::String(rid.clone());
        }
        let _ = sender.send(Message::Text(denied.to_string().into()));
        println!("WS event sign request denied by user");
        return Ok(());
    }

    // Enclave lock gate (see submit_ws_response).
    if crate::enclave_is_locked(&app) {
        let _ = sender.send(Message::Text(
            crate::enclave_locked_error_with_req_id(req_id.as_deref())
                .to_string()
                .into(),
        ));
        return Ok(());
    }

    let mut event: serde_json::Value = serde_json::from_str(&event_json)
        .map_err(|e| format!("Failed to parse event JSON: {}", e))?;

    let kind = event["kind"].as_i64().unwrap_or(1);
    let event_id = sign_event_with_vault_for_profile(&app, &mut event, profile_id.as_deref())?;

    let mut response = serde_json::json!({
        "type": "signed_event",
        "event": event
    });
    if let Some(ref rid) = req_id {
        response["req_id"] = serde_json::Value::String(rid.clone());
    }

    println!(
        "[SIGN_DEBUG] Kind {} signed with secp256k1 pubkey `{}` (id {})",
        kind,
        response["event"]["pubkey"].as_str().unwrap_or(""),
        event_id
    );

    println!("Sending signed Nostr event back to browser");
    let _ = sender.send(Message::Text(response.to_string().into()));
    Ok(())
}

/// Sign a NIP-01 event in `vault` with strict Level 0 Anchor air-gap isolation
/// and optional `requested_profile_id` binding.
///
/// Security invariants:
/// - Rejects any profile where `is_anchor() || level == 0 || derivation_index == 0
///   || is_system_reserved || level >= 3`, as well as dependent/role/business IDs,
///   with `ERR_AIR_GAP_VIOLATION`.
/// - When `requested_profile_id` is provided and non-empty, requires that the
///   resolved persona's derived secp256k1 pubkey matches `event["pubkey"]`
///   (or populates `event["pubkey"]` only if explicitly empty).
pub(crate) fn sign_event_in_vault_for_profile(
    vault: &vault::VaultStore,
    event: &mut serde_json::Value,
    requested_profile_id: Option<&str>,
) -> Result<String, String> {
    use k256::schnorr::SigningKey as SecpSigningKey;

    let seed = vault::decode_root_seed(vault)?;
    let derive_secp_key = |profile: &vault::Profile| -> Option<(SecpSigningKey, String)> {
        let sk_bytes = if let Some(ref sk_hex) = profile.imported_nostr_sk_hex {
            let bytes = hex::decode(sk_hex).ok()?;
            if bytes.len() != 32 {
                return None;
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        } else {
            vault::derive_secp256k1_secret_key(&seed, profile.derivation_index)
        };
        let key = SecpSigningKey::from_bytes(&sk_bytes).ok()?;
        let pubkey_hex = hex::encode(key.verifying_key().to_bytes());
        Some((key, pubkey_hex))
    };

    let req_pid = requested_profile_id.map(str::trim).filter(|s| !s.is_empty());
    let event_pubkey_raw = event["pubkey"]
        .as_str()
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    let (secp_key, effective_pubkey) = if let Some(pid) = req_pid {
        if vault.dependents.iter().any(|d| d.dependent_id == pid)
            || vault.roles.iter().any(|r| r.role_id == pid)
            || vault.businesses.iter().any(|b| b.business_id == pid)
        {
            return Err(
                "ERR_AIR_GAP_VIOLATION: Requested identity is air-gapped from Nostr signing"
                    .to_string(),
            );
        }
        let profile = vault
            .get_profile_by_id(pid)
            .ok_or_else(|| format!("ERR_PROFILE_NOT_FOUND: Profile '{}' not found", pid))?;
        if grace::is_persona_bridge_prohibited(profile) {
            return Err(
                "ERR_AIR_GAP_VIOLATION: Level 0 Anchor and system-reserved/L3+ personas cannot sign Nostr events"
                    .to_string(),
            );
        }
        let (key, derived_pubkey) = derive_secp_key(profile)
            .ok_or_else(|| format!("Failed to derive secp256k1 key for profile '{}'", pid))?;
        if event_pubkey_raw.is_empty() {
            event["pubkey"] = serde_json::Value::String(derived_pubkey.clone());
        } else if derived_pubkey != event_pubkey_raw {
            return Err(format!(
                "ERR_PROFILE_PUBKEY_MISMATCH: Requested profile '{}' pubkey does not match event pubkey",
                pid
            ));
        }
        (key, derived_pubkey)
    } else {
        if event_pubkey_raw.is_empty() {
            return Err("Missing pubkey field in event".to_string());
        }
        let mut matched: Option<(SecpSigningKey, String)> = None;
        for profile in &vault.profiles {
            let Some((key, derived_pubkey)) = derive_secp_key(profile) else {
                continue;
            };
            if derived_pubkey == event_pubkey_raw {
                if grace::is_persona_bridge_prohibited(profile) {
                    return Err(
                        "ERR_AIR_GAP_VIOLATION: Level 0 Anchor and system-reserved/L3+ personas cannot sign Nostr events"
                            .to_string(),
                    );
                }
                matched = Some((key, derived_pubkey));
                break;
            }
        }
        matched.ok_or_else(|| {
            format!(
                "Persona not found: no eligible secp256k1 keypair matches pubkey `{}`",
                event_pubkey_raw
            )
        })?
    };

    let kind = event["kind"].as_i64().unwrap_or(1);
    let created_at = event["created_at"].as_i64().unwrap_or(0);
    let tags = event.get("tags").cloned().unwrap_or(serde_json::json!([]));
    let content = event["content"].as_str().unwrap_or("");

    let canonical = serde_json::json!([
        0, effective_pubkey, created_at, kind, tags, content
    ]);
    let canonical_json = serde_json::to_string(&canonical)
        .map_err(|e| format!("Failed to serialize event: {}", e))?;

    // SHA-256 of canonical NIP-01 event array
    let event_hash = Sha256::digest(canonical_json.as_bytes());
    let id_hex = hex::encode(event_hash);

    // sign_raw signs the 32-byte prehash directly (BIP-340 message).
    // DO NOT use sign() here — it applies an extra SHA-256, producing
    // a double-hash that the verifier won't match.
    let schnorr_sig = secp_key
        .sign_raw(&event_hash, &Default::default())
        .map_err(|_| "Schnorr signing failed".to_string())?;
    let sig_hex = hex::encode(schnorr_sig.to_bytes());

    event["id"] = serde_json::Value::String(id_hex.clone());
    event["sig"] = serde_json::Value::String(sig_hex);
    Ok(id_hex)
}

/// Sign a NIP-01 event with strict profile-to-pubkey binding and Level 0 air-gap
/// enforcement.
pub fn sign_event_with_vault_for_profile(
    app: &AppHandle,
    event: &mut serde_json::Value,
    requested_profile_id: Option<&str>,
) -> Result<String, String> {
    let vault = vault::load_vault(app)?;
    sign_event_in_vault_for_profile(&vault, event, requested_profile_id)
}

/// Sign a NIP-01 event with the eligible (non-L0, non-L3+) vault persona whose
/// secp256k1 pubkey matches `event["pubkey"]`.
///
/// Shared by internal enclave callers (RFC-003 moderation tombstones and
/// supervisory revocations).
pub fn sign_event_with_vault(
    app: &AppHandle,
    event: &mut serde_json::Value,
) -> Result<String, String> {
    sign_event_with_vault_for_profile(app, event, None)
}

#[tauri::command]
async fn submit_ws_credential_response(
    credential_json: String,
    holder_did: String,
    approved: bool,
    app: AppHandle,
    ws_state: State<'_, WsState>,
    profile_id: Option<String>,
    conn_id: Option<u64>,
    req_id: Option<String>,
) -> Result<(), String> {
    let sender = {
        let sender_opt = if let Some(cid) = conn_id {
            ws_state.client_senders.lock().unwrap().get(&cid).cloned()
        } else {
            None
        };
        sender_opt
            .or_else(|| ws_state.response_sender.lock().unwrap().clone())
            .ok_or("No WebSocket connected")?
    };

    if !approved {
        let mut denied = serde_json::json!({"status": "denied"});
        if let Some(ref rid) = req_id {
            denied["req_id"] = serde_json::Value::String(rid.clone());
        }
        let _ = sender.send(Message::Text(denied.to_string().into()));
        println!("WS credential sign request denied by user");
        return Ok(());
    }

    // Enclave lock gate (see submit_ws_response).
    if crate::enclave_is_locked(&app) {
        let _ = sender.send(Message::Text(
            crate::enclave_locked_error_with_req_id(req_id.as_deref())
                .to_string()
                .into(),
        ));
        return Ok(());
    }

    let (signing_key, did) = resolve_profile_keypair(&app, profile_id)?;

    let credential_value: serde_json::Value = serde_json::from_str(&credential_json)
        .map_err(|e| format!("Failed to parse credential JSON: {}", e))?;

    let credential_envelope = serde_json::json!({
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type": ["VerifiableCredential"],
        "issuer": holder_did,
        "credentialSubject": credential_value
    });

    let envelope_str = credential_envelope.to_string();
    let key_b58 = bs58::encode(signing_key.to_bytes()).into_string();
    let signed_vc = did_rust::issue_vc(&envelope_str, &did, &key_b58)
        .map_err(|e| format!("Failed to sign credential: {}", e))?;

    let vc_value: serde_json::Value = serde_json::from_str(&signed_vc)
        .map_err(|e| format!("Failed to parse signed VC as JSON: {}", e))?;

    let mut response = serde_json::json!({
        "type": "signed_credential",
        "vc": vc_value
    });
    if let Some(ref rid) = req_id {
        response["req_id"] = serde_json::Value::String(rid.clone());
    }

    println!("Sending signed VC back to browser");
    let _ = sender.send(Message::Text(response.to_string().into()));
    Ok(())
}

// ---------- POLY_CREDENTIAL_REQUEST response ----------

struct PopupGuard {
    ws: *const WsState,
    cleared: bool,
}

impl PopupGuard {
    fn acquire(ws: &WsState) -> Result<Self, String> {
        let mut popup = ws.popup_active.lock().unwrap();
        if *popup {
            return Err("A popup request is already being processed".to_string());
        }
        *popup = true;
        Ok(Self { ws: ws as *const WsState, cleared: false })
    }

    fn release(&mut self) {
        if !self.cleared {
            let ws = unsafe { &*self.ws };
            let mut popup = ws.popup_active.lock().unwrap();
            *popup = false;
            self.cleared = true;
            let pending = ws.pending_messages.lock().unwrap().clone();
            if let Some(channel) = ws.challenge_channel.lock().unwrap().as_ref() {
                for msg in &pending {
                    let _ = channel.send(msg.clone());
                }
                ws.pending_messages.lock().unwrap().clear();
                if !pending.is_empty() {
                    println!("!!! FLUSHED {} queued messages after popup release !!!", pending.len());
                }
            }
        }
    }
}

impl Drop for PopupGuard {
    fn drop(&mut self) {
        self.release();
    }
}

fn build_ws_credential_presentation_response(
    vault: &vault::VaultStore,
    profile_id: Option<&str>,
    credential_type: &str,
    challenge: &str,
    signing_key: &ed25519_dalek::SigningKey,
    did: &str,
) -> Result<serde_json::Value, String> {
    let pid = profile_id.unwrap_or_default();
    // Empty/omitted profile_id resolves to the public persona (Level 1).
    let profile = vault
        .get_profile_by_id(pid)
        .ok_or_else(|| format!("Profile '{}' not found", pid))?;

    // Include both directly stored credentials and linked credentials from
    // `linked_credential_ids` (matching `get_credentials`).
    let mut all_creds = profile.credentials.clone();
    for linked in vault.get_profile_credentials(&profile.profile_id) {
        if !all_creds.iter().any(|c| c.vc_id == linked.vc_id) {
            all_creds.push(linked);
        }
    }

    let mut candidates: Vec<&vault::VaultCredential> = all_creds
        .iter()
        .filter(|c| c.credential_type == credential_type)
        .collect();

    if candidates.is_empty() {
        return Ok(serde_json::json!({
            "status": "error",
            "reason": "no_matching_credential",
            "credential_type": credential_type
        }));
    }

    // Prefer non-expired credentials; sort by fidelity descending
    candidates.sort_by(|a, b| {
        let a_expired = a.expiration_date.as_ref().map_or(false, |exp| {
            DateTime::parse_from_rfc3339(exp)
                .map(|t| Utc::now() > t.with_timezone(&Utc))
                .unwrap_or(false)
        });
        let b_expired = b.expiration_date.as_ref().map_or(false, |exp| {
            DateTime::parse_from_rfc3339(exp)
                .map(|t| Utc::now() > t.with_timezone(&Utc))
                .unwrap_or(false)
        });
        a_expired.cmp(&b_expired).then(
            b.fidelity_score
                .unwrap_or(0.0)
                .partial_cmp(&a.fidelity_score.unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal),
        )
    });
    let chosen = candidates[0];

    // Reject if all candidates are expired
    if chosen.expiration_date.as_ref().map_or(false, |exp| {
        DateTime::parse_from_rfc3339(exp)
            .map(|t| Utc::now() > t.with_timezone(&Utc))
            .unwrap_or(false)
    }) {
        return Ok(serde_json::json!({
            "status": "error",
            "reason": "all_credentials_expired",
            "credential_type": credential_type
        }));
    }

    // Parse raw_payload as structured JSON — mod req #2
    let vc_value: serde_json::Value = serde_json::from_str(&chosen.raw_payload)
        .map_err(|e| format!("Failed to parse stored credential JSON: {}", e))?;

    let key_b58 = bs58::encode(signing_key.to_bytes()).into_string();
    let signed_vp = did_rust::issue_vp(
        &vc_value.to_string(),
        did,
        challenge,
        &key_b58,
    )
    .map_err(|e| format!("Failed to sign VP: {}", e))?;

    let vp_value: serde_json::Value = serde_json::from_str(&signed_vp)
        .map_err(|e| format!("Failed to parse signed VP as JSON: {}", e))?;

    Ok(serde_json::json!({
        "type": "POLY_CREDENTIAL_PRESENTATION",
        "vp": vp_value,
        "challenge": challenge
    }))
}

#[tauri::command]
async fn submit_ws_credential_presentation(
    credential_type: String,
    challenge: String,
    approved: bool,
    app: AppHandle,
    ws_state: State<'_, WsState>,
    profile_id: Option<String>,
    conn_id: Option<u64>,
    req_id: Option<String>,
) -> Result<(), String> {
    if credential_type.is_empty() {
        return Err("credential_type must not be empty".to_string());
    }
    if challenge.is_empty() {
        return Err("challenge must not be empty".to_string());
    }

    let mut guard = PopupGuard::acquire(&*ws_state)?;

    let sender = {
        let sender_opt = if let Some(cid) = conn_id {
            ws_state.client_senders.lock().unwrap().get(&cid).cloned()
        } else {
            None
        };
        sender_opt
            .or_else(|| ws_state.response_sender.lock().unwrap().clone())
            .ok_or("No WebSocket connected")?
    };

    if !approved {
        let mut denied = serde_json::json!({"status": "denied"});
        if let Some(ref rid) = req_id {
            denied["req_id"] = serde_json::Value::String(rid.clone());
        }
        let _ = sender.send(Message::Text(denied.to_string().into()));
        println!("WS credential presentation denied by user");
        guard.release();
        return Ok(());
    }

    // Enclave lock gate (see submit_ws_response).
    if crate::enclave_is_locked(&app) {
        let _ = sender.send(Message::Text(
            crate::enclave_locked_error_with_req_id(req_id.as_deref())
                .to_string()
                .into(),
        ));
        guard.release();
        return Ok(());
    }

    let (signing_key, did) = resolve_profile_keypair(&app, profile_id.clone())?;

    let vault = vault::load_vault(&app)?;
    let response = build_ws_credential_presentation_response(
        &vault,
        profile_id.as_deref(),
        &credential_type,
        &challenge,
        &signing_key,
        &did,
    )?;

    if response.get("type").and_then(|v| v.as_str()) == Some("POLY_CREDENTIAL_PRESENTATION") {
        println!("Signed credential presentation for type: {}", credential_type);
    }
    let mut response = response;
    if let Some(ref rid) = req_id {
        response["req_id"] = serde_json::Value::String(rid.clone());
    }
    let _ = sender.send(Message::Text(response.to_string().into()));

    guard.release();
    Ok(())
}

#[tauri::command]
async fn submit_ws_offline_challenge_response(
    challenge: String,
    audience: String,
    approved: bool,
    app: AppHandle,
    ws_state: State<'_, WsState>,
    profile_id: Option<String>,
    conn_id: Option<u64>,
    req_id: Option<String>,
) -> Result<(), String> {
    let sender = {
        let sender_opt = if let Some(cid) = conn_id {
            ws_state.client_senders.lock().unwrap().get(&cid).cloned()
        } else {
            None
        };
        sender_opt
            .or_else(|| ws_state.response_sender.lock().unwrap().clone())
            .ok_or("No WebSocket connected")?
    };

    if !approved {
        let mut denied = serde_json::json!({"status": "denied"});
        if let Some(ref rid) = req_id {
            denied["req_id"] = serde_json::Value::String(rid.clone());
        }
        let _ = sender.send(Message::Text(denied.to_string().into()));
        return Ok(());
    }

    if crate::enclave_is_locked(&app) {
        let _ = sender.send(Message::Text(
            crate::enclave_locked_error_with_req_id(req_id.as_deref())
                .to_string()
                .into(),
        ));
        return Ok(());
    }

    let vault = vault::load_vault(&app)?;
    let req_json = serde_json::json!({
        "type": "OFFLINE_CHALLENGE_VERIFY",
        "challenge": challenge,
        "audience": audience,
        "profile_id": profile_id,
    });
    let mut resp = match bridge::handle_offline_challenge_verify(&vault, &req_json) {
        Ok(assertion) => assertion,
        Err(err) => err,
    };
    if let Some(ref rid) = req_id {
        resp["req_id"] = serde_json::Value::String(rid.clone());
    }
    let _ = sender.send(Message::Text(resp.to_string().into()));
    Ok(())
}

#[tauri::command]
async fn submit_ws_omni_sign_response(
    protocol: String,
    payload_json: String,
    approved: bool,
    app: AppHandle,
    ws_state: State<'_, WsState>,
    profile_id: Option<String>,
    conn_id: Option<u64>,
    req_id: Option<String>,
) -> Result<(), String> {
    let sender = {
        let sender_opt = if let Some(cid) = conn_id {
            ws_state.client_senders.lock().unwrap().get(&cid).cloned()
        } else {
            None
        };
        sender_opt
            .or_else(|| ws_state.response_sender.lock().unwrap().clone())
            .ok_or("No WebSocket connected")?
    };

    if !approved {
        let mut denied = serde_json::json!({"status": "denied"});
        if let Some(ref rid) = req_id {
            denied["req_id"] = serde_json::Value::String(rid.clone());
        }
        let _ = sender.send(Message::Text(denied.to_string().into()));
        return Ok(());
    }

    if crate::enclave_is_locked(&app) {
        let _ = sender.send(Message::Text(
            crate::enclave_locked_error_with_req_id(req_id.as_deref())
                .to_string()
                .into(),
        ));
        return Ok(());
    }

    if protocol != "POLY_V2" && protocol != "POLLY_V2" {
        let _ = sender.send(Message::Text(
            "{\"status\":\"error\",\"reason\":\"unsupported_protocol\"}".into(),
        ));
        return Ok(());
    }

    let payload_val: serde_json::Value = serde_json::from_str(&payload_json)
        .map_err(|e| format!("Failed to parse OMNI_SIGN_REQUEST payload JSON: {}", e))?;

    match sign_omni_payload(&app, &payload_val, profile_id) {
        Ok(envelope) => {
            let mut response = serde_json::json!({
                "type": "OMNI_SIGN_RESPONSE",
                "protocol": protocol,
                "envelope": envelope,
            });
            if let Some(ref rid) = req_id {
                response["req_id"] = serde_json::Value::String(rid.clone());
            }
            let _ = sender.send(Message::Text(response.to_string().into()));
            Ok(())
        }
        Err(e) => {
            let mut err = serde_json::json!({
                "status": "error",
                "reason": e,
            });
            if let Some(ref rid) = req_id {
                err["req_id"] = serde_json::Value::String(rid.clone());
            }
            let _ = sender.send(Message::Text(err.to_string().into()));
            Ok(())
        }
    }
}

#[tauri::command]
async fn submit_ws_handle_claim_response(
    did: String,
    handle: String,
    approved: bool,
    app: AppHandle,
    ws_state: State<'_, WsState>,
    profile_id: Option<String>,
    conn_id: Option<u64>,
    req_id: Option<String>,
) -> Result<(), String> {
    let sender = {
        let sender_opt = if let Some(cid) = conn_id {
            ws_state.client_senders.lock().unwrap().get(&cid).cloned()
        } else {
            None
        };
        sender_opt
            .or_else(|| ws_state.response_sender.lock().unwrap().clone())
            .ok_or("No WebSocket connected")?
    };

    if !approved {
        let mut denied = serde_json::json!({"status": "denied"});
        if let Some(ref rid) = req_id {
            denied["req_id"] = serde_json::Value::String(rid.clone());
        }
        let _ = sender.send(Message::Text(denied.to_string().into()));
        return Ok(());
    }

    if crate::enclave_is_locked(&app) {
        let _ = sender.send(Message::Text(
            crate::enclave_locked_error_with_req_id(req_id.as_deref())
                .to_string()
                .into(),
        ));
        return Ok(());
    }

    let vault = vault::load_vault(&app)?;
    let req_json = serde_json::json!({
        "type": "SIGN_HANDLE_CLAIM",
        "did": did,
        "handle": handle,
        "profile_id": profile_id,
    });
    let mut resp = match bridge::handle_sign_handle_claim(&vault, &req_json) {
        Ok(signed) => signed,
        Err(err) => err,
    };
    if let Some(ref rid) = req_id {
        resp["req_id"] = serde_json::Value::String(rid.clone());
    }
    let _ = sender.send(Message::Text(resp.to_string().into()));
    Ok(())
}

// ---------- auto-start settings ----------
//
// IMPORTANT — PDS Boundary Invariant:
// This client application is a lean Personal Data Store (PDS). It MUST
// NOT initialize or spawn any IPFS node, DHT discovery service, or
// heavy P2P transport process. IPFS belongs strictly at cloud/server
// boundaries (iyou_idp downloads, server-side governance anchors).
//
// Only lightweight local services (Blossom on :9002, Nostr relay on
// :9003, Chat/XMPP on :5222) are valid auto-start targets. Do NOT add
// IPFS or other P2P daemon entries to this list.

fn auto_start_path(app: &AppHandle) -> PathBuf {
    let mut path = app
        .path()
        .app_local_data_dir()
        .unwrap_or_else(|_| PathBuf::from("."));
    path.push("auto_start.json");
    path
}

fn load_auto_start_settings(app: &AppHandle) -> HashMap<String, bool> {
    let path = auto_start_path(app);
    if !path.exists() {
        return HashMap::new();
    }
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_auto_start_settings(app: &AppHandle, settings: &HashMap<String, bool>) {
    let path = auto_start_path(app);
    if let Ok(json) = serde_json::to_string(settings) {
        let _ = std::fs::write(&path, &json);
    }
}

// ---------- user preferences ----------

fn preferences_path(app: &AppHandle) -> PathBuf {
    let mut path = app
        .path()
        .app_local_data_dir()
        .unwrap_or_else(|_| PathBuf::from("."));
    path.push("preferences.json");
    path
}

pub(crate) fn load_preferences(app: &AppHandle) -> UserPreferences {
    let path = preferences_path(app);
    if !path.exists() {
        let prefs = UserPreferences::default();
        if let Err(e) = save_preferences(app, &prefs) {
            eprintln!("Failed to save default preferences: {}", e);
        }
        return prefs;
    }
    let mut prefs = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<UserPreferences>(&s).ok())
        .unwrap_or_else(|| {
            eprintln!("Failed to parse preferences, using defaults");
            UserPreferences::default()
        });
    // Clamp any legacy grace window duration (e.g. 240m) to the supported <= 60m ceiling.
    prefs.signing_grace_period_minutes =
        grace::clamp_grace_minutes(prefs.signing_grace_period_minutes);
    prefs
}

pub(crate) fn save_preferences(app: &AppHandle, prefs: &UserPreferences) -> Result<(), String> {
    let path = preferences_path(app);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create preferences directory: {}", e))?;
    }
    let json = serde_json::to_string(prefs)
        .map_err(|e| format!("Failed to serialize preferences: {}", e))?;
    std::fs::write(&path, json).map_err(|e| format!("Failed to write preferences: {}", e))?;
    Ok(())
}

/// Returns true if any security-sensitive preference changed between `current`
/// and `next`, requiring fresh Rust-verified re-authentication.
pub(crate) fn security_preferences_changed(
    current: &UserPreferences,
    next: &UserPreferences,
) -> bool {
    current.app_lock_enabled != next.app_lock_enabled
        || current.enclave_lock_mode != next.enclave_lock_mode
        || grace::clamp_grace_minutes(current.signing_grace_period_minutes)
            != grace::clamp_grace_minutes(next.signing_grace_period_minutes)
        || current.custom_origin != next.custom_origin
        || current.allow_localhost_dev_origins != next.allow_localhost_dev_origins
        || current.ota_cert_bundle_url != next.ota_cert_bundle_url
        || current.tor_mode != next.tor_mode
        || current.custom_socks_endpoint != next.custom_socks_endpoint
        || current.route_all_outbound != next.route_all_outbound
}

#[tauri::command]
fn get_auto_start_settings(state: State<'_, ServiceState>) -> HashMap<String, bool> {
    state.auto_start_settings.lock().unwrap().clone()
}

#[tauri::command]
fn get_user_preferences(app: AppHandle) -> Result<UserPreferences, String> {
    Ok(load_preferences(&app))
}

#[tauri::command]
async fn save_user_preferences(
    app: AppHandle,
    state: State<'_, ServiceState>,
    mut preferences: UserPreferences,
    fresh_credential: Option<String>,
) -> Result<(), String> {
    if enclave_is_locked(&app) {
        return Err(
            "ERR_ENCLAVE_LOCKED: Enclave must be unlocked to modify preferences".to_string(),
        );
    }

    preferences.signing_grace_period_minutes =
        grace::clamp_grace_minutes(preferences.signing_grace_period_minutes);

    // Network/privacy-sensitive proxy settings: validate the mode enum and
    // the custom endpoint shape (`host:port`, no embedded credentials)
    // before the fresh-credential gate below.
    if !matches!(
        preferences.tor_mode.trim(),
        "disabled" | "auto" | "custom"
    ) {
        return Err(format!(
            "Invalid tor_mode '{}' (expected disabled, auto, or custom)",
            preferences.tor_mode
        ));
    }
    if let Some(endpoint) = preferences
        .custom_socks_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        preferences.custom_socks_endpoint = Some(network::validate_socks_endpoint(endpoint)?);
    }

    let current = load_preferences(&app);
    let security_changed = security_preferences_changed(&current, &preferences);
    if security_changed {
        verify_credentials_internal(
            &current,
            &state,
            fresh_credential,
            "Verify your identity to update iyou_home security preferences".to_string(),
        )
        .await?;
    }

    save_preferences(&app, &preferences)?;

    // Enforce preference reduction immediately on any active in-memory grace session.
    grace::apply_preference_grace_limit(
        &state.grace_session,
        preferences.signing_grace_period_minutes,
    );
    emit_enclave_status_changed(&app);
    if security_changed {
        let locked = state.enclave_locked.load(Ordering::SeqCst);
        let grace_remaining_secs = if locked {
            0
        } else {
            grace::active_grace_remaining_secs(&state.grace_session).unwrap_or(0)
        };
        bridge::broadcast_enclave_lock_state(&app, locked, grace_remaining_secs);
    }
    Ok(())
}

// ---------- RFC-004 neutral age gate & compliance ----------

/// Classify a birth month/year into `child | teen | adult`, persist the sealed
/// `age_gate` bracket record into `preferences.json`, and (for Teens) apply
/// the RFC-004 §5.2 default-protective policy flags. Fail-closed on invalid or
/// future dates. Only the tier bracket is returned — raw month/year never
/// leaves the local preferences vault.
#[tauri::command]
fn classify_age(birth_month: u8, birth_year: u16, app: AppHandle) -> Result<compliance::AgeTier, String> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let tier = compliance::classify_age(birth_month, birth_year, now_unix)?;

    // Persist the neutral gate sealed record (RFC-004 §5.1) into preferences.
    let mut prefs = load_preferences(&app);
    prefs.age_gate = Some(compliance::AgeGateRecord {
        gate_version: compliance::GATE_VERSION.to_string(),
        tier,
        computed_at: now_unix,
        record_sha256: compliance::seal_record_sha256(birth_month, birth_year, tier),
        month: birth_month,
        year: birth_year,
    });

    // Teen tier: default-protective policies default ON (RFC-004 §5.2).
    if tier == compliance::AgeTier::Teen {
        prefs.mutual_contacts_only_dm = true;
        prefs.restricted_feed_indexing = true;
        prefs.public_persona_broadcast = false;
    }
    save_preferences(&app, &prefs)?;
    Ok(tier)
}

/// Append a legal disclaimer acknowledgment to the append-only
/// `disclaimer_audit.json` log. The enclave seals entry_id, device_id, and
/// presented_did; client-supplied identity fields are never trusted.
#[tauri::command]
fn record_disclaimer_audit(
    entry: compliance::DisclaimerAuditEntry,
    app: AppHandle,
) -> Result<(), String> {
    compliance::append_disclaimer_audit(&app, entry)
}

/// Read the sealed age bracket tier from preferences, if the gate was passed.
#[tauri::command]
fn get_age_tier(app: AppHandle) -> Result<Option<compliance::AgeTier>, String> {
    Ok(load_preferences(&app).age_gate.map(|g| g.tier))
}

// ---------- RFC-005 Custodial Seed Pods ----------

/// Bind a dependent child pod into the parent vault. Stores metadata and
/// public DIDs ONLY (RFC-005 §4.1/§6.2): never a child seed or private key.
/// If an escrow ceremony already exists for this `child_did`, its pod_id is
/// reused so the pod entry and escrow row stay linked.
#[tauri::command]
fn bind_child_pod(
    child_did: String,
    child_pubkey: String,
    child_device_id: String,
    custody_stage: u8,
    app: AppHandle,
) -> Result<vault::ChildPodEntry, String> {
    if child_did.trim().is_empty() {
        return Err("child_did must not be empty".to_string());
    }
    if custody_stage != vault::CUSTODY_STAGE_SUPERVISED
        && custody_stage != vault::CUSTODY_STAGE_TEEN
        && custody_stage != vault::CUSTODY_STAGE_EMANCIPATED
    {
        return Err(format!("invalid custody_stage: {}", custody_stage));
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();

    let mut vault = vault::load_vault(&app)?;
    if vault.child_pods.iter().any(|p| p.child_did == child_did) {
        return Err("child_did is already bound to a pod".to_string());
    }

    // Reuse the ceremony pod_id if an escrow row already exists for this DID.
    let escrow_file = pods::load_escrow_store(&app)?;
    let existing_pod_id = escrow_file
        .pods
        .values()
        .find(|row| row.child_did == child_did)
        .map(|row| row.pod_id.clone());

    let pod_id = existing_pod_id.unwrap_or_else(|| format!("pod_{}", uuid::Uuid::new_v4().simple()));
    let entry = vault::ChildPodEntry {
        pod_id: pod_id.clone(),
        child_did: child_did.clone(),
        child_nostr_pubkey_hex: child_pubkey,
        child_device_id,
        bound_at: now,
        custody_stage,
        active_grants: Vec::new(),
        escrow_ref: format!("escrow_store.json#{}", pod_id),
        emancipated_at: None,
    };

    vault.child_pods.push(entry.clone());
    vault::save_vault(&app, &vault)?;
    Ok(entry)
}

/// RFC-005 §4.1 edge binding ceremony: mints the child's root seed inside the
/// enclave, splits it into the 3 Shamir escrow shares, persists share x=1
/// into the parent's `escrow_store.json`, and zeroizes the seed. Returns the
/// satellite (x=2) and cold-sheet (x=3) payloads for distribution; the seed
/// itself never leaves the ceremony and is never persisted.
#[tauri::command]
fn generate_pod_escrow_shares(
    pod_id: String,
    custody_stage: u8,
    app: AppHandle,
) -> Result<pods::PodEscrowCeremony, String> {
    if pod_id.trim().is_empty() {
        return Err("pod_id must not be empty".to_string());
    }
    if custody_stage != vault::CUSTODY_STAGE_SUPERVISED
        && custody_stage != vault::CUSTODY_STAGE_TEEN
        && custody_stage != vault::CUSTODY_STAGE_EMANCIPATED
    {
        return Err(format!("invalid custody_stage: {}", custody_stage));
    }
    pods::generate_escrow_ceremony(&app, &pod_id, custody_stage)
}

/// Issue an expiring supervisory capability grant (kind:9114) signed with the
/// parent's active L1 Ed25519 key over the canonical JCS payload.
#[tauri::command]
fn create_supervisory_grant(
    pod_id: String,
    capabilities: Vec<pods::GrantCapability>,
    valid_days: u64,
    app: AppHandle,
) -> Result<pods::SupervisoryGrant, String> {
    if valid_days == 0 {
        return Err("valid_days must be > 0".to_string());
    }
    if capabilities.is_empty() {
        return Err("at least one capability is required".to_string());
    }

    let vault = vault::load_vault(&app)?;
    let persona = vault
        .public_persona()
        .ok_or_else(|| "no active L1 persona for grant signing".to_string())?;
    let issuer_kp = vault::get_profile_keypair(&vault, &persona.profile_id)?;

    let (child_did, is_emancipated) = vault
        .child_pods
        .iter()
        .find(|p| p.pod_id == pod_id)
        .map(|p| (p.child_did.clone(), p.is_emancipated()))
        .ok_or_else(|| format!("pod not found: {}", pod_id))?;
    if is_emancipated {
        return Err("cannot grant to an emancipated pod".to_string());
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();

    let mut grant = pods::SupervisoryGrant {
        v: 1,
        issuer_did: issuer_kp.did.clone(),
        subject_did: child_did,
        pod_id: pod_id.clone(),
        nonce: format!("{}", uuid::Uuid::new_v4().simple()),
        capabilities,
        valid_from: now,
        expires_at: now + valid_days.saturating_mul(86_400),
        revocable: true,
        signature: String::new(),
    };
    pods::sign_supervisory_grant(&mut grant, &issuer_kp.signing_key)?;

    // Fail closed: self-verify the freshly minted signature before any grant
    // id is recorded on the pod.
    if !pods::verify_supervisory_grant(&grant, &issuer_kp.verifying_key)? {
        return Err("grant signature failed self-verification".to_string());
    }

    let mut vault = vault;
    let pod = vault
        .child_pods
        .iter_mut()
        .find(|p| p.pod_id == pod_id)
        .ok_or_else(|| format!("pod not found: {}", pod_id))?;
    pod.active_grants.push(pods::grant_id(&grant));
    vault::save_vault(&app, &vault)?;
    Ok(grant)
}

/// Revoke all outstanding supervisory grants for a pod: constructs a Nostr
/// kind:9115 event targeting the pod (signed through the enclave Nostr path)
/// and clears `active_grants` on the pod record.
#[tauri::command]
fn revoke_supervisory_grant(pod_id: String, app: AppHandle) -> Result<(), String> {
    let vault = vault::load_vault(&app)?;
    let persona_pubkey = vault
        .public_persona()
        .map(|p| p.nostr_pubkey_hex.clone())
        .ok_or_else(|| "no active L1 persona for revocation".to_string())?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();

    // Construct + sign the kind:9115 revocation event (NIP-01 secp256k1 path).
    let mut event =
        pods::build_supervisory_revoke_event(&persona_pubkey, &pod_id, now);
    let _signed = sign_event_with_vault(&app, &mut event)?;

    let mut vault = vault;
    let pod = vault
        .child_pods
        .iter_mut()
        .find(|p| p.pod_id == pod_id)
        .ok_or_else(|| format!("pod not found: {}", pod_id))?;
    pod.active_grants.clear();
    vault::save_vault(&app, &vault)?;
    Ok(())
}

#[tauri::command]
fn list_child_pods(app: AppHandle) -> Result<Vec<vault::ChildPodEntry>, String> {
    Ok(vault::load_vault(&app)?.child_pods)
}

/// Emancipate a pod: monotonic custody_stage → 3 (Emancipated), void active
/// grants, stamp `emancipated_at`, and destroy the parent escrow share.
#[tauri::command]
fn emancipate_child_pod(pod_id: String, app: AppHandle) -> Result<(), String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();

    let mut vault = vault::load_vault(&app)?;
    let pod = vault
        .child_pods
        .iter_mut()
        .find(|p| p.pod_id == pod_id)
        .ok_or_else(|| format!("pod not found: {}", pod_id))?;
    pods::apply_emancipation(pod, now)?;
    vault::save_vault(&app, &vault)?;

    // Archive the escrow row: destroy the parent share.
    if let Ok(mut file) = pods::load_escrow_store(&app) {
        if let Some(row) = file.pods.get_mut(&pod_id) {
            pods::destroy_parent_share(row, now);
            let path = pods::escrow_store_path(&app);
            pods::save_escrow_store_at(&path, &file)?;
        }
    }
    Ok(())
}

/// Disaster-recovery reconstruction: combine the parent-held share with one
/// caller-supplied share (satellite or cold sheet), enforce the RFC-005 §6.2
/// DID mismatch invariant, and return the recovered seed hex to the recovery
/// ceremony UI only. Never persisted.
#[tauri::command]
fn verify_and_reconstruct_escrow(
    pod_id: String,
    share_bytes_b64: String,
    app: AppHandle,
) -> Result<String, String> {
    let path = pods::escrow_store_path(&app);
    pods::verify_and_reconstruct_at(&path, &pod_id, &share_bytes_b64)
}

#[tauri::command]
fn set_auto_start(
    name: String,
    enabled: bool,
    app: AppHandle,
    state: State<'_, ServiceState>,
) -> Result<(), String> {
    state
        .auto_start_settings
        .lock()
        .unwrap()
        .insert(name.clone(), enabled);
    let settings = state.auto_start_settings.lock().unwrap().clone();
    save_auto_start_settings(&app, &settings);
    Ok(())
}

// ---------- Stream B: Vote Ledger Commands ----------

#[tauri::command]
fn sync_vote_records(app: AppHandle, records: Vec<vault::VoteRecord>) -> Result<(), String> {
    vault::append_vote_records(&app, records)
}

#[tauri::command]
fn get_vote_history(app: AppHandle) -> Result<Vec<vault::VoteRecord>, String> {
    vault::get_vote_records(&app)
}

// ---------- Cold Governance Anchoring ----------

#[tauri::command]
fn calculate_vote_merkle_root(records: Vec<vault::VoteRecord>) -> String {
    vault::calculate_vote_merkle_root(&records)
}

// ---------- Local Poll Sync & Ingestion ----------

#[tauri::command]
fn sync_poll_ledger(
    poll: vault::LocalPoll,
    records: Vec<vault::VoteRecord>,
) -> Result<String, String> {
    let valid_records: Vec<vault::VoteRecord> = records
        .into_iter()
        .filter(|r| {
            poll.validate_vote_timeline(r.network_timestamp as u64)
                .is_ok()
        })
        .collect();
    Ok(vault::calculate_vote_merkle_root(&valid_records))
}

// ---------- Credential Vault Commands ----------

#[tauri::command]
fn import_verifiable_credential(
    app: AppHandle,
    profile_id: String,
    vc_payload: String,
) -> Result<vault::Profile, String> {
    if profile_id.is_empty() {
        return Err("profile_id must not be empty".to_string());
    }

    let vc_json: serde_json::Value = serde_json::from_str(&vc_payload)
        .map_err(|e| format!("Invalid JSON payload: {}", e))?;

    let mut vault = vault::load_vault(&app).map_err(|e| e.to_string())?;
    let updated_profile = vault::add_credential_to_profile(&mut vault, &profile_id, vc_json)?;
    vault::save_vault(&app, &vault)?;

    Ok(updated_profile)
}

#[tauri::command]
fn save_credential(
    app: AppHandle,
    profile_id: String,
    vc_json: String,
) -> Result<(), String> {
    if profile_id.is_empty() {
        return Err("profile_id must not be empty".to_string());
    }

    let verification = did_rust::verify_vc(&vc_json);
    let result: serde_json::Value = serde_json::from_str(&verification)
        .map_err(|_| "Failed to parse verification result".to_string())?;
    if !result["valid"].as_bool().unwrap_or(false) {
        return Err(format!(
            "Credential verification failed: {}",
            result["error"].as_str().unwrap_or("unknown error")
        ));
    }

    let vc: serde_json::Value = serde_json::from_str(&vc_json)
        .map_err(|_| "Invalid VC JSON".to_string())?;

    let vc_id = vc["id"].as_str().unwrap_or("").to_string();
    if vc_id.is_empty() {
        return Err("VC missing required 'id' field".to_string());
    }

    let vault_credential = vault::VaultCredential {
        vc_id: vc_id.clone(),
        issuer_did: vc["issuer"].as_str().unwrap_or("").to_string(),
        subject_did: vc["credentialSubject"]["id"]
            .as_str()
            .unwrap_or("")
            .to_string(),
        credential_type: vc["type"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|t| t.as_str())
            .unwrap_or("VerifiableCredential")
            .to_string(),
        fidelity_score: None,
        expiration_date: vc["expirationDate"].as_str().map(String::from),
        raw_payload: vc_json,
    };

    let mut vault = vault::load_vault(&app)?;
    let profile = vault
        .profiles
        .iter_mut()
        .find(|p| p.profile_id == profile_id)
        .ok_or_else(|| format!("Profile '{}' not found", profile_id))?;

    if let Some(existing) = profile
        .credentials
        .iter_mut()
        .find(|c| c.vc_id == vc_id)
    {
        *existing = vault_credential;
    } else {
        profile.credentials.push(vault_credential);
    }

    vault::save_vault(&app, &vault)
}

#[tauri::command]
fn get_credentials(
    app: AppHandle,
    profile_id: String,
) -> Result<Vec<vault::VaultCredential>, String> {
    if profile_id.is_empty() {
        return Err("profile_id must not be empty".to_string());
    }
    let vault = vault::load_vault(&app)?;
    let profile = vault
        .profiles
        .iter()
        .find(|p| p.profile_id == profile_id)
        .ok_or_else(|| format!("Profile '{}' not found", profile_id))?;
    let mut creds = profile.credentials.clone();
    for linked in vault.get_profile_credentials(&profile_id) {
        if !creds.iter().any(|c| c.vc_id == linked.vc_id) {
            creds.push(linked);
        }
    }
    Ok(creds)
}

#[tauri::command]
fn link_credential_to_profile_cmd(
    app: AppHandle,
    profile_id: String,
    credential_id: String,
) -> Result<vault::Profile, String> {
    let mut vault = vault::load_vault(&app)?;
    let updated = vault.link_credential_to_profile(&profile_id, &credential_id)?;
    vault::save_vault(&app, &vault)?;
    Ok(updated)
}

#[tauri::command]
fn unlink_credential_from_profile_cmd(
    app: AppHandle,
    profile_id: String,
    credential_id: String,
) -> Result<vault::Profile, String> {
    let mut vault = vault::load_vault(&app)?;
    let updated = vault.unlink_credential_from_profile(&profile_id, &credential_id)?;
    vault::save_vault(&app, &vault)?;
    Ok(updated)
}

#[tauri::command]
fn get_profile_credentials_cmd(
    app: AppHandle,
    profile_id: String,
) -> Result<Vec<vault::VaultCredential>, String> {
    if profile_id.trim().is_empty() {
        return Err("profile_id must not be empty".to_string());
    }
    let vault = vault::load_vault(&app)?;
    if !vault.profiles.iter().any(|p| p.profile_id == profile_id.trim()) {
        return Err(format!("Profile '{}' not found", profile_id));
    }
    Ok(vault.get_profile_credentials(profile_id.trim()))
}

#[tauri::command]
fn store_credential(
    app: AppHandle,
    profile_id: String,
    credential: vault::VaultCredential,
) -> Result<(), String> {
    if profile_id.is_empty() {
        return Err("profile_id must not be empty".to_string());
    }
    let mut vault = vault::load_vault(&app)?;
    let profile = vault
        .profiles
        .iter_mut()
        .find(|p| p.profile_id == profile_id)
        .ok_or_else(|| format!("Profile '{}' not found", profile_id))?;

    if let Some(existing) = profile
        .credentials
        .iter_mut()
        .find(|c| c.vc_id == credential.vc_id)
    {
        *existing = credential;
    } else {
        profile.credentials.push(credential);
    }

    vault::save_vault(&app, &vault)
}

#[tauri::command]
fn delete_credential(
    app: AppHandle,
    profile_id: String,
    vc_id: String,
) -> Result<(), String> {
    if profile_id.is_empty() {
        return Err("profile_id must not be empty".to_string());
    }
    if vc_id.is_empty() {
        return Err("vc_id must not be empty".to_string());
    }
    let mut vault = vault::load_vault(&app)?;
    let profile = vault
        .profiles
        .iter_mut()
        .find(|p| p.profile_id == profile_id)
        .ok_or_else(|| format!("Profile '{}' not found", profile_id))?;

    let len_before = profile.credentials.len();
    profile.credentials.retain(|c| c.vc_id != vc_id);

    if profile.credentials.len() == len_before {
        return Err(format!(
            "Credential '{}' not found in profile '{}'",
            vc_id, profile_id
        ));
    }

    for p in vault.profiles.iter_mut() {
        p.linked_credential_ids.retain(|id| id != &vc_id);
    }

    vault::save_vault(&app, &vault)
}

// ---------- Contact Enclave Commands ----------

#[tauri::command]
fn list_contacts(app: AppHandle) -> Result<Vec<contacts::PeerContact>, String> {
    let store = contacts::load_contact_store(&app)?;
    Ok(store.contacts)
}

#[tauri::command]
fn upsert_contact(
    app: AppHandle,
    contact: contacts::PeerContact,
) -> Result<contacts::PeerContact, String> {
    let mut store = contacts::load_contact_store(&app)?;
    let stored = contacts::upsert_contact(&mut store, contact)?;
    contacts::save_contact_store(&app, &store)?;
    Ok(stored)
}

#[tauri::command]
fn delete_contact(app: AppHandle, peer_id: String) -> Result<(), String> {
    if peer_id.trim().is_empty() {
        return Err("peer_id must not be empty".to_string());
    }
    let mut store = contacts::load_contact_store(&app)?;
    contacts::remove_contact(&mut store, &peer_id)?;
    contacts::save_contact_store(&app, &store)
}

/// Record the sponsor (inviter) of a redeemed invite as the caller's first
/// local contact — the client-side Web-of-Trust edge, with no server-side
/// relational store anywhere in the path.
///
/// The sponsor DID is validated as an Ed25519 `did:key` before anything is
/// written. The call is idempotent: re-bootstrapping an existing sponsor
/// preserves a custom `display_name`, trust tier, aliases, and `created_at`,
/// filling in only absent provenance. Resolves to the stored record so the
/// caller can render the resulting contact immediately.
#[tauri::command]
fn bootstrap_sponsor_contact(
    app: AppHandle,
    sponsor_did: String,
    label: Option<String>,
) -> Result<contacts::PeerContact, String> {
    contacts::bootstrap_sponsor_contact(&app, &sponsor_did, label)
}

#[tauri::command]
fn generate_disclosure_card(
    app: AppHandle,
    profile_id: Option<String>,
    target_peer_did: Option<String>,
    display_name: String,
    disclosed_aliases: Vec<String>,
    tier: Option<String>,
    disclosed_email_credentials: Option<Vec<serde_json::Value>>,
) -> Result<String, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    let (signing_key, did) = resolve_profile_keypair(&app, profile_id)?;
    if let Ok(v) = vault::load_vault(&app) {
        if let Some(anchor) = v.profiles.iter().find(|p| p.is_anchor()) {
            if tier.as_deref() == Some("Level0_5") || tier.as_deref() == Some("Level0.5") {
                if did == anchor.did {
                    return Err("ERR_ANCHOR_AIRGAPPED: Level 0 Anchor identity cannot issue Level 0.5 disclosure cards".to_string());
                }
                if disclosed_aliases.iter().any(|a| a == &anchor.did) {
                    return Err("ERR_ANCHOR_AIRGAPPED: Level 0.5 disclosure card cannot disclose Level 0 Anchor DID".to_string());
                }
            }
        }
    }
    let card_id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let now = chrono::Utc::now().to_rfc3339();

    let mut subject = serde_json::json!({
        "id": did,
        "name": display_name,
        "disclosed_aliases": disclosed_aliases,
    });

    // Email claims are attached ONLY when the user explicitly selected them in
    // the Disclosure UI. Trust-tier defaults are a UI convenience, never a
    // server-side guarantee, so this layer treats an absent or empty list as
    // "disclose nothing" and omits the key entirely. A disclosure card is a
    // durable, retainable, correlatable signed artifact, so failing closed here
    // is the only safe default: an absent key can never be misread as
    // "everything is approved".
    let email_claims = disclosed_email_credentials.unwrap_or_default();
    if !email_claims.is_empty() {
        subject["disclosed_email_credentials"] = serde_json::Value::Array(email_claims);
    }
    if let Some(ref target) = target_peer_did {
        if !target.is_empty() {
            subject["target_peer_did"] = serde_json::Value::String(target.clone());
        }
    }
    if let Some(ref t) = tier {
        if !t.is_empty() {
            subject["tier"] = serde_json::Value::String(t.clone());
        }
    }

    let payload = serde_json::json!({
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "id": card_id,
        "type": ["VerifiableCredential", "SelectiveDisclosureCard"],
        "issuanceDate": now,
        "credentialSubject": subject,
    });

    let payload_str = payload.to_string();
    let key_b58 = bs58::encode(signing_key.to_bytes()).into_string();
    let signed_vc = did_rust::issue_vc(&payload_str, &did, &key_b58)
        .map_err(|e| format!("Failed to sign disclosure card: {}", e))?;

    Ok(signed_vc)
}

#[tauri::command]
fn import_disclosure_card(
    app: AppHandle,
    disclosure_json: Option<String>,
    card_json: Option<String>,
) -> Result<contacts::PeerContact, String> {
    let raw = disclosure_json
        .or(card_json)
        .ok_or_else(|| "Missing disclosure card JSON".to_string())?;

    let card: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|_| "Invalid disclosure card JSON".to_string())?;

    // A disclosure card is a signed VC / presentation. Verify the signature
    // before trusting any of its contents.
    let verification = did_rust::verify_vc(&raw);
    let result: serde_json::Value = serde_json::from_str(&verification)
        .map_err(|_| "Failed to parse verification result".to_string())?;
    if !result["valid"].as_bool().unwrap_or(false) {
        return Err(format!(
            "Disclosure card verification failed: {}",
            result["error"].as_str().unwrap_or("unknown error")
        ));
    }

    let subject = &card["credentialSubject"];
    let peer_id = subject["id"]
        .as_str()
        .map(String::from)
        .or_else(|| card["holder"].as_str().map(String::from))
        .unwrap_or_default();
    if peer_id.is_empty() {
        return Err("Disclosure card missing subject id".to_string());
    }

    let display_name = subject["name"]
        .as_str()
        .or_else(|| subject["nickname"].as_str())
        .unwrap_or("Unnamed Peer")
        .to_string();

    let disclosed_aliases: Vec<String> = subject["disclosed_aliases"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let trust_level = if let Some(tier_str) = subject["tier"].as_str() {
        let lower = tier_str.to_lowercase();
        if lower.contains("0.5") || lower.contains("alliance") {
            contacts::TrustLevel::Level0_5
        } else if lower.contains("tier 0") || lower.contains("level 0") || lower.contains("inner") {
            contacts::TrustLevel::Level0
        } else {
            contacts::TrustLevel::Level1
        }
    } else {
        contacts::TrustLevel::Level1
    };

    let contact = contacts::PeerContact {
        peer_id,
        display_name,
        trust_level,
        disclosed_aliases,
        attestation_receipt: Some(raw),
        // A disclosure card is a manual, operator-driven introduction, not an
        // invite redemption, so it carries no sponsor provenance.
        badge: None,
        is_mutual: false,
        is_blocked: false,
        revoked_at: None,
        created_at: 0,
        updated_at: 0,
    };

    let mut store = contacts::load_contact_store(&app)?;
    let stored = contacts::upsert_contact(&mut store, contact)?;
    contacts::save_contact_store(&app, &store)?;
    Ok(stored)
}

#[tauri::command]
fn resolve_peer_aliases(app: AppHandle, pubkeys: Vec<String>) -> Result<serde_json::Value, String> {
    if pubkeys.is_empty() {
        return Err("pubkeys must not be empty".to_string());
    }
    if pubkeys.len() > contacts::MAX_RESOLVE_KEYS {
        return Err(format!(
            "Too many pubkeys (max {})",
            contacts::MAX_RESOLVE_KEYS
        ));
    }
    let store = contacts::load_contact_store(&app)?;
    Ok(contacts::resolution_json(&store, &pubkeys))
}

// ---------- WebAuthn PRF & Identity Graduation Commands ----------

/// Derives the dual-curve sovereign identity (Ed25519 DID + Nostr pubkey)
/// deterministically from a browser-supplied WebAuthn PRF seed. Only public
/// key material is returned — the derived private scalars stay in Rust and
/// are zeroized when `DerivedIdentity` drops.
#[tauri::command]
fn derive_prf_identity(
    prf_seed_hex: String,
    derivation_index: u32,
) -> Result<DerivedIdentityPublic, String> {
    let decoded = hex::decode(prf_seed_hex.trim())
        .map_err(|_| "Invalid PRF seed hex encoding".to_string())?;
    let prf_seed = Zeroizing::new(
        <[u8; 32]>::try_from(decoded.as_slice())
            .map_err(|_| "PRF seed must be exactly 32 bytes (64 hex chars)".to_string())?,
    );

    let identity = did_rust::derive_identity_from_prf(&prf_seed, derivation_index)
        .map_err(|e| format!("PRF identity derivation failed: {}", e))?;

    Ok(DerivedIdentityPublic {
        did: identity.did.clone(),
        nostr_pubkey_hex: identity.nostr_pubkey_hex.clone(),
    })
}

/// Mints an ephemeral X25519 transit keypair for the graduation handshake.
/// The private scalar is cached in a short-lived managed state (single use:
/// consumed by `process_graduation_ingest`) and never leaves the backend.
#[tauri::command]
fn generate_transit_keypair(state: State<'_, TransitState>) -> Result<TransitKeypairPublic, String> {
    let mut sk_bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(sk_bytes.as_mut());

    let secret = StaticSecret::from(*sk_bytes);
    let public = x25519_dalek::PublicKey::from(&secret);

    *state.client_ephemeral_priv.lock().unwrap() = Some(sk_bytes);

    Ok(TransitKeypairPublic {
        client_ephemeral_pub_hex: hex::encode(public.as_bytes()),
    })
}

/// Unwraps the IdP's sealed custodial identity export, re-seals the raw
/// Ed25519 seed under the WebAuthn PRF KEK (ChaCha20Poly1305) inside
/// `vault.json`, then signs the canonical graduation receipt with the
/// unsealed key. All intermediate secrets are zeroized before returning;
/// only the receipt and its signature cross the IPC boundary.
#[tauri::command]
fn process_graduation_ingest(
    app: AppHandle,
    transit: State<'_, TransitState>,
    server_ephemeral_pub_hex: String,
    nonce_hex: String,
    ciphertext_hex: String,
    custodial_did: String,
    prf_kek_hex: String,
) -> Result<GraduationConfirmPayload, String> {
    let custodial_did = custodial_did.trim().to_string();
    if custodial_did.is_empty() {
        return Err("custodial_did must not be empty".to_string());
    }

    let client_priv = transit
        .client_ephemeral_priv
        .lock()
        .unwrap()
        .take()
        .ok_or_else(|| {
            "No cached transit keypair: call generate_transit_keypair first".to_string()
        })?;

    let server_pub_vec = hex::decode(server_ephemeral_pub_hex.trim())
        .map_err(|_| "Server ephemeral public key is not valid hex".to_string())?;
    let server_pub: [u8; 32] = server_pub_vec
        .try_into()
        .map_err(|_| "Server ephemeral public key must be 32 bytes".to_string())?;
    let nonce =
        hex::decode(nonce_hex.trim()).map_err(|_| "Export nonce is not valid hex".to_string())?;
    let ciphertext = hex::decode(ciphertext_hex.trim())
        .map_err(|_| "Export ciphertext is not valid hex".to_string())?;

    let kek_decoded = hex::decode(prf_kek_hex.trim())
        .map_err(|_| "PRF KEK is not valid hex".to_string())?;
    let prf_kek = Zeroizing::new(
        <[u8; 32]>::try_from(kek_decoded.as_slice())
            .map_err(|_| "PRF KEK must be exactly 32 bytes".to_string())?,
    );

    // ECDH → HKDF-SHA256 → AES-256-GCM unwrap of the custodial Ed25519 seed.
    let seed = vault::unseal_graduation_export(
        &client_priv,
        &server_pub,
        &nonce,
        &ciphertext,
        &custodial_did,
    )?;

    // Persist the persona sealed under the PRF KEK. The plaintext seed never
    // touches disk and never returns to TypeScript.
    let mut vault_store = vault::load_vault(&app)?;
    let record = vault::ingest_graduated_identity(
        &mut vault_store,
        &custodial_did,
        &seed,
        &prf_kek,
    )?;
    vault::save_vault(&app, &vault_store)?;

    // Canonical receipt JSON: alphabetical keys, zero whitespace — byte
    // compatible with the IdP verifier (`json.dumps(sort_keys=True,
    // separators=(",", ":"))`).
    let issued_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "Time went backwards".to_string())?
        .as_secs();
    let mut canonical_map: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    canonical_map.insert("action".to_string(), serde_json::json!("graduate"));
    canonical_map.insert("did".to_string(), serde_json::json!(custodial_did));
    canonical_map.insert("issued_at".to_string(), serde_json::json!(issued_at));
    let canonical_str = serde_json::to_string(&canonical_map)
        .map_err(|e| format!("Failed to serialize graduation receipt: {}", e))?;

    // Sign via the persisted record: proves the ChaCha20Poly1305 sealed blob
    // round-trips under the PRF KEK before we ever report success.
    let signing_key = vault::unseal_sovereign_identity(&record, &prf_kek)?;
    let signature = signing_key.sign(canonical_str.as_bytes());

    Ok(GraduationConfirmPayload {
        receipt: serde_json::Value::Object(canonical_map.into_iter().collect()),
        signature: hex::encode(signature.to_bytes()),
    })
}

/// Switches the active signer to a graduated sovereign identity and persists
/// the pointer so it survives restarts.
#[tauri::command]
fn activate_sovereign_identity(
    app: AppHandle,
    state: State<'_, ServiceState>,
    did: String,
) -> Result<(), String> {
    let vault_store = vault::load_vault(&app)?;
    if vault::get_sovereign_identity(&vault_store, &did).is_none() {
        return Err(format!("Sovereign identity '{}' not found in vault", did));
    }

    {
        let mut active = state.active_did.lock().unwrap();
        *active = Some(did.clone());
    }

    let mut prefs = load_preferences(&app);
    prefs.active_sovereign_did = Some(did);
    save_preferences(&app, &prefs)
}

// ---------- Parent-Stewarded Dependent Personas (OMNI-DEP-GRAD-SPEC-V1) ----------

/// Provisions a new parent-stewarded dependent persona, deriving subkeys from
/// the parent root seed and issuing an AgeBracketCredential verifiable credential.
#[tauri::command]
fn create_dependent_profile(
    app: AppHandle,
    name: String,
    birth_year: u16,
    custody_stage: u8,
) -> Result<vault::DependentProfile, String> {
    let mut vault = vault::load_vault(&app)?;
    let profile = vault::add_dependent_profile(&mut vault, name, birth_year, custody_stage)?;
    vault::save_vault(&app, &vault)?;
    Ok(profile)
}

/// Exports a self-contained leaf-only provisioning bundle for a dependent persona.
/// Fails closed if revoked, and verifies parent root seed and private keys are never exposed.
#[tauri::command]
fn export_dependent_leaf_bundle(
    app: AppHandle,
    dependent_id: String,
) -> Result<vault::DependentProvisioningBundle, String> {
    let vault = vault::load_vault(&app)?;
    vault::export_dependent_leaf_bundle(&vault, &dependent_id)
}

#[tauri::command]
fn get_dependent_provisioning_bundle(
    app: AppHandle,
    dependent_id: String,
) -> Result<vault::DependentProvisioningBundle, String> {
    let vault = vault::load_vault(&app)?;
    vault::get_dependent_provisioning_bundle(&vault, &dependent_id)
}

#[tauri::command]
fn list_dependents(app: AppHandle) -> Result<Vec<vault::DependentProfile>, String> {
    let vault = vault::load_vault(&app)?;
    Ok(vault::list_dependents(&vault))
}

#[tauri::command]
fn render_qr_code(data: String) -> Result<String, String> {
    pairing::render_qr_png_b64(&data)
}

/// Revokes an active non-graduated dependent profile so subsequent leaf-bundle
/// exports and graduation ceremonies fail closed. Never revokes Stage 3
/// graduated sovereign identities.
#[tauri::command]
fn revoke_dependent_profile(
    app: AppHandle,
    dependent_id: String,
) -> Result<vault::DependentProfile, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave must be unlocked to revoke a dependent".to_string());
    }
    let mut vault = vault::load_vault(&app)?;
    let dep = vault::revoke_dependent_profile(&mut vault, &dependent_id)?;
    vault::save_vault(&app, &vault)?;
    if let Ok(active) = vault::get_active_profile(&vault) {
        let _ = app.emit("profile://changed", &active);
    }
    Ok(dep)
}

/// Graduates a dependent who has attained age 18 to sovereign status.
/// Advances custody_stage = 3, stamps graduated_at, emits profile://changed,
/// and returns the leaf-only SovereignGraduationCredential provisioning bundle.
#[tauri::command]
fn graduate_dependent_to_sovereign(
    app: AppHandle,
    dependent_id: String,
) -> Result<vault::DependentProvisioningBundle, String> {
    if enclave_is_locked(&app) {
        return Err(
            "ERR_ENCLAVE_LOCKED: Enclave must be unlocked to graduate a dependent".to_string(),
        );
    }
    let mut vault = vault::load_vault(&app)?;
    let bundle = vault::graduate_dependent(&mut vault, &dependent_id)?;
    vault::save_vault(&app, &vault)?;
    if let Ok(active) = vault::get_active_profile(&vault) {
        let _ = app.emit("profile://changed", &active);
    }
    Ok(bundle)
}

/// Standalone child Import-Not-Rederive bootstrap (`OMNI-DEP-GRAD-SPEC-V1`).
/// Validates leaf Ed25519 + secp256k1 private keys against `bundle.did` and
/// `bundle.nostr_pubkey_hex`, generates an independent OsRng root seed + fresh
/// Level 0 Anchor, installs the imported leaf keys directly onto Level 1
/// `primary`, persists `vault.json` atomically, hydrates enclave state, and
/// emits `vault://initialized` + `profile://changed`.
#[tauri::command]
fn import_graduated_dependent(
    app: AppHandle,
    state: State<'_, ServiceState>,
    bundle_json: String,
) -> Result<serde_json::Value, String> {
    if vault::vault_status(&app) == vault::VaultStatus::Ready && enclave_is_locked(&app) {
        return Err(
            "ERR_ENCLAVE_LOCKED: Unlock your enclave before replacing it with an imported leaf bundle"
                .to_string(),
        );
    }

    let bundle: vault::DependentProvisioningBundle = serde_json::from_str(bundle_json.trim())
        .map_err(|e| format!("Invalid leaf provisioning bundle JSON: {}", e))?;
    let new_vault = vault::import_graduated_dependent(&bundle)?;

    vault::save_vault(&app, &new_vault)?;
    let _ = invites::enroll_primary_admin(&app, &new_vault);
    let _ = vault::refresh_persona_cache_from_vault(&app, &new_vault);

    // Hydrate in-memory enclave state with the fresh independent root seed.
    if let Ok(seed) = vault::decode_root_seed(&new_vault) {
        if seed.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&seed);
            if let Ok(mut buf) = state.secure_seed_buffer.lock() {
                *buf = Some(Zeroizing::new(arr));
            }
        }
    }
    state.enclave_locked.store(false, Ordering::SeqCst);

    let anchor_did = new_vault
        .profiles
        .iter()
        .find(|p| p.is_anchor())
        .map(|p| p.did.clone())
        .unwrap_or_default();
    let primary_profile = new_vault
        .public_persona()
        .cloned()
        .ok_or_else(|| "Imported vault missing Level 1 primary profile".to_string())?;

    if let Ok(mut active) = state.active_did.lock() {
        *active = Some(primary_profile.did.clone());
    }

    let mut prefs = load_preferences(&app);
    prefs.active_profile_id = primary_profile.profile_id.clone();
    prefs.default_signing_profile = primary_profile.profile_id.clone();
    prefs.active_sovereign_did = None;
    prefs.seed_backup_confirmed = true;
    save_preferences(&app, &prefs)?;

    let _ = app.emit(
        "vault://initialized",
        serde_json::json!({
            "status": "Ready",
            "primary_did": primary_profile.did,
        }),
    );
    let _ = app.emit("profile://changed", &primary_profile);
    emit_enclave_status_changed(&app);
    bridge::broadcast_enclave_lock_state(&app, false, 0);

    Ok(serde_json::json!({
        "status": "Ready",
        "anchor_did": anchor_did,
        "primary_did": primary_profile.did,
        "nostr_pubkey_hex": primary_profile.nostr_pubkey_hex,
        "active_profile": primary_profile,
    }))
}

// ---------- Level 3 Accredited Roles & Level 4 Commerce Entities ----------

#[tauri::command]
fn list_roles(app: AppHandle) -> Result<Vec<vault::RoleProfile>, String> {
    let vault = vault::load_vault(&app)?;
    Ok(vault::list_roles(&vault))
}

#[tauri::command]
fn create_role_profile(
    app: AppHandle,
    role_title: String,
    namespace: String,
    organization_did: String,
    delegation_scope: Vec<String>,
) -> Result<vault::RoleProfile, String> {
    let mut vault = vault::load_vault(&app)?;
    let role = vault::create_role_profile(
        &mut vault,
        role_title,
        namespace,
        organization_did,
        delegation_scope,
    )?;
    vault::save_vault(&app, &vault)?;
    Ok(role)
}

#[tauri::command]
fn list_businesses(app: AppHandle) -> Result<Vec<vault::BusinessProfile>, String> {
    let vault = vault::load_vault(&app)?;
    Ok(vault::list_businesses(&vault))
}

#[tauri::command]
fn create_business_profile(
    app: AppHandle,
    business_id: String,
    legal_name: String,
    jurisdiction: String,
    operating_currency: String,
    registration_number: Option<String>,
    merchant_endpoints: Vec<String>,
) -> Result<vault::BusinessProfile, String> {
    let mut vault = vault::load_vault(&app)?;
    let biz = vault::create_business_profile(
        &mut vault,
        business_id,
        legal_name,
        jurisdiction,
        operating_currency,
        registration_number,
        merchant_endpoints,
    )?;
    vault::save_vault(&app, &vault)?;
    Ok(biz)
}

// ---------- Break-Glass Emergency Rotation ----------

/// Burns the active Level 1 Public Persona and provisions a fresh one at the
/// next available derivation index. The Level 0 Anchor and all other profiles
/// remain untouched.
#[tauri::command]
fn rotate_primary_persona(
    app: AppHandle,
    state: State<'_, ServiceState>,
) -> Result<vault::Profile, String> {
    let mut vault = vault::load_vault(&app)?;
    let new_profile = vault::rotate_public_persona(&mut vault)?;
    vault::save_vault(&app, &vault)?;
    let _ = invites::enroll_primary_admin(&app, &vault);

    // Point the active signer at the new primary.
    {
        let mut active = state.active_did.lock().unwrap();
        *active = Some(new_profile.did.clone());
    }

    let mut prefs = load_preferences(&app);
    prefs.active_profile_id = vault::DEFAULT_PERSONA_PROFILE_ID.to_string();
    prefs.active_sovereign_did = None;
    save_preferences(&app, &prefs)?;

    let _ = app.emit("profile://changed", &new_profile);
    pairing_transport::spawn_manifest_sync(app.clone());

    Ok(new_profile)
}

// ---------- Vault Disaster Recovery ----------

#[tauri::command]
fn reveal_master_seed(app: AppHandle) -> Result<String, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    let vault = vault::load_vault(&app)?;
    vault::reveal_root_seed_hex(&vault)
}

#[tauri::command]
fn get_vault_status(app: AppHandle) -> vault::VaultStatus {
    // Read-only lifecycle classification: Uninitialized / Ready / Corrupt.
    // Never creates, heals, or regenerates anything on this path.
    vault::vault_status(&app)
}

/// Deterministically bootstrap the vault from a recovery seed (64-char hex or
/// base58 of 32 bytes), minting the L0 Anchor and L1 Primary. Fail-closed:
/// refuses to run when a vault already exists.
#[tauri::command]
fn bootstrap_from_seed(
    app: AppHandle,
    state: State<'_, ServiceState>,
    seed_phrase_or_hex: String,
) -> Result<String, String> {
    let vault = vault::bootstrap_vault_from_seed(&app, &seed_phrase_or_hex)?;
    let _ = invites::enroll_primary_admin(&app, &vault);

    // Point the active signer and preferences at the canonical L1 primary.
    let persona = vault
        .public_persona()
        .ok_or_else(|| "No public persona found in restored vault".to_string())?;
    {
        let mut active = state.active_did.lock().unwrap();
        *active = Some(persona.did.clone());
    }

    let mut prefs = load_preferences(&app);
    prefs.active_profile_id = vault::DEFAULT_PERSONA_PROFILE_ID.to_string();
    prefs.active_sovereign_did = None;
    // The user just typed this seed back — the backup ceremony is complete.
    prefs.seed_backup_confirmed = true;
    save_preferences(&app, &prefs)?;

    Ok(persona.did.clone())
}

#[tauri::command]
fn set_seed_backup_confirmed(app: AppHandle, confirmed: bool) -> Result<(), String> {
    let mut prefs = load_preferences(&app);
    prefs.seed_backup_confirmed = confirmed;
    save_preferences(&app, &prefs)
}

// ---------- Device pairing ----------

#[tauri::command]
fn pair_begin(
    app: AppHandle,
    state: State<'_, pairing::PairFrameState>,
) -> Result<pairing::PairFrameResponse, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    let resp = pairing::begin_pairing(&state)?;
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    if let Ok(mut senders) = state.cancel_senders.lock() {
        senders.insert(resp.frame_id.clone(), cancel_tx);
    }
    let relay_app = app.clone();
    let frame_id = resp.frame_id.clone();
    tauri::async_runtime::spawn(async move {
        pairing_transport::start_pairing_relay_listener(
            relay_app,
            frame_id,
            "wss://relay.iyou.me".to_string(),
            cancel_rx,
        )
        .await;
    });
    Ok(resp)
}

#[tauri::command]
fn pair_cancel(state: State<'_, pairing::PairFrameState>, frame_id: String) -> Result<(), String> {
    pairing::cancel_pairing(&state, &frame_id)
}

#[tauri::command]
fn pair_process_offline_response(
    app: AppHandle,
    state: State<'_, pairing::PairFrameState>,
    response_uri_or_json: String,
) -> Result<pairing_transport::OfflineSealedResponse, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    let (frame_id, mobile_x25519, device_did, device_name, verification_code) =
        pairing_transport::parse_offline_response_input(&response_uri_or_json)?;

    let outcome = pairing_transport::handle_incoming_mobile_handshake(
        &app,
        &state,
        &frame_id,
        &mobile_x25519,
        &device_did,
        &device_name,
        &verification_code,
        None,
        false,
    )?;

    match outcome {
        pairing::SealOutcome::Sealed { envelope, .. } => {
            let sealed_uri = pairing::export_sealed_envelope_uri(&envelope);
            let sealed_qr_png_b64 = pairing::export_sealed_envelope_qr(&envelope)?;

            Ok(pairing_transport::OfflineSealedResponse {
                envelope,
                sealed_qr_png_b64,
                sealed_uri,
            })
        }
        pairing::SealOutcome::ReauthRequired(payload) => {
            let payload_json = serde_json::to_string(&payload).unwrap_or_default();
            Err(format!("ERR_REVOKED_REAUTH_REQUIRED:{}", payload_json))
        }
    }
}

#[tauri::command]
fn pair_import_mobile_delta(
    app: AppHandle,
    item: pairing_transport::PendingSyncItem,
) -> Result<pairing_transport::SyncDeltaResult, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    pairing_transport::import_mobile_delta(&app, &item, None)
}

/// Publish the current persona manifest snapshot to paired mobile device(s)
/// over `wss://relay.iyou.me` as addressable kind-30078 events. Returns the
/// number of devices whose event the relay accepted.
#[tauri::command]
async fn pair_publish_manifest_sync(
    app: AppHandle,
    device_did: Option<String>,
) -> Result<usize, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    match device_did {
        Some(did) if !did.trim().is_empty() => {
            pairing_transport::publish_manifest_sync_for_device(&app, did.trim()).await
        }
        _ => pairing_transport::publish_manifest_sync_for_all_devices(&app).await,
    }
}

/// Seal a manifest-sync envelope for one paired device and render it as an
/// offline `iyouhome://manifest-sync?payload=...` QR code.
#[tauri::command]
fn pair_export_manifest_sync_qr(
    app: AppHandle,
    device_did: String,
) -> Result<serde_json::Value, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    let did = device_did.trim();
    if did.is_empty() {
        return Err("device_did must not be empty".to_string());
    }
    let vault = vault::load_vault(&app)?;
    let seed_vec = vault::decode_root_seed(&vault)?;
    if seed_vec.len() != 32 {
        return Err("Root seed must be exactly 32 bytes".to_string());
    }
    let mut root_seed = [0u8; 32];
    root_seed.copy_from_slice(&seed_vec);
    let l1_did = vault::derive_deterministic_keypair(&root_seed, 1).did;
    let store = pairing::load_pairing_store(&app)?;
    let has_active_companion = store.devices.iter().any(|d| d.revoked_at.is_none());
    // Accept a registered device DID, the canonical aliases "l1"/"canonical",
    // or the shared-seed L1 DID itself (the latter two require at least one
    // non-revoked companion so a fully-revoked store cannot mint envelopes).
    let target_did: String = if did == "l1" || did == "canonical" || did == l1_did {
        if !has_active_companion {
            return Err(
                "No non-revoked paired companion exists for canonical L1 manifest sync"
                    .to_string(),
            );
        }
        l1_did.clone()
    } else {
        let device = store
            .devices
            .iter()
            .find(|d| d.device_did == did)
            .ok_or_else(|| format!("Device '{}' is not registered in paired devices", did))?;
        if device.revoked_at.is_some() {
            return Err(format!("Device '{}' is revoked and cannot sync data", did));
        }
        did.to_string()
    };
    let payload = pairing::build_manifest_sync_payload(&vault, &[]);
    let envelope = pairing::seal_manifest_sync_envelope(&root_seed, &target_did, &payload)?;
    let uri = pairing::export_manifest_sync_uri(&envelope)?;
    let qr_png_b64 = pairing::render_qr_png_b64(&uri)?;
    Ok(serde_json::json!({ "uri": uri, "qr_png_b64": qr_png_b64 }))
}

/// Ingest an offline mobile sync delta from an `iyouhome://sync?delta=...`
/// URI (with optional trailing `&target=<percent_encoded_did>`, validated
/// against this vault's canonical L1 DID or a registered device DID) or
/// raw `PendingSyncItem` JSON — either a single item object or a
/// multi-item `Vec<PendingSyncItem>` array as generated by mobile's QR
/// export — importing all items in order and aggregating the result, then
/// push an updated manifest back to paired devices when personas changed
/// (including collision re-indexing).
#[tauri::command]
fn pair_import_mobile_delta_uri(
    app: AppHandle,
    uri_or_json: String,
) -> Result<pairing_transport::SyncDeltaResult, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    pairing_transport::validate_sync_delta_target_for_app(&app, &uri_or_json)?;
    let items = pairing_transport::parse_mobile_delta_items_uri_or_json(&uri_or_json)?;
    let mut results = Vec::with_capacity(items.len());
    for item in &items {
        results.push(pairing_transport::import_mobile_delta(&app, item, None)?);
    }
    let result = pairing_transport::aggregate_sync_delta_results(&results);
    if result.personas_imported > 0 || !result.reindexed.is_empty() {
        pairing_transport::spawn_manifest_sync(app.clone());
    }
    Ok(result)
}

#[tauri::command]
fn pair_seal_seed_for_device(
    app: AppHandle,
    state: State<'_, pairing::PairFrameState>,
    frame_id: String,
    mobile_x25519_pub_hex: String,
    device_did: String,
    device_name: String,
    verification_code: String,
) -> Result<pairing::SealOutcome, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    pairing::seal_seed_for_device(
        &app,
        &state,
        &frame_id,
        &mobile_x25519_pub_hex,
        &device_did,
        &device_name,
        &verification_code,
        None,
        false,
    )
}

#[tauri::command]
fn pair_reauthorize_device(
    app: AppHandle,
    state: State<'_, pairing::PairFrameState>,
    frame_id: String,
    mobile_x25519_pub_hex: String,
    device_did: String,
    device_name: String,
    verification_code: String,
) -> Result<pairing_transport::OfflineSealedResponse, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }

    let outcome = pairing::seal_seed_for_device(
        &app,
        &state,
        &frame_id,
        &mobile_x25519_pub_hex,
        &device_did,
        &device_name,
        &verification_code,
        None,
        true,
    )?;

    match outcome {
        pairing::SealOutcome::Sealed { envelope, pending_mobile_pubkey } => {
            if let Some(target_pubkey) = pending_mobile_pubkey {
                let env_clone = envelope.clone();
                let f_id = frame_id.clone();
                let publish_app = app.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = pairing_transport::publish_sealed_envelope_to_relay(
                        &publish_app,
                        "wss://relay.iyou.me",
                        &f_id,
                        &target_pubkey,
                        &env_clone,
                    ).await;
                });
            }

            let sealed_uri = pairing::export_sealed_envelope_uri(&envelope);
            let sealed_qr_png_b64 = pairing::export_sealed_envelope_qr(&envelope)?;

            Ok(pairing_transport::OfflineSealedResponse {
                envelope,
                sealed_qr_png_b64,
                sealed_uri,
            })
        }
        pairing::SealOutcome::ReauthRequired(_) => {
            Err("Failed to re-authorize device".to_string())
        }
    }
}

#[tauri::command]
fn pair_confirm(
    app: AppHandle,
    state: State<'_, pairing::PairFrameState>,
    service_state: State<'_, ServiceState>,
    frame_id: String,
    device_did: String,
    device_name: String,
) -> Result<pairing::PairedDeviceRecord, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    let record = pairing::confirm_pairing(&app, &state, &frame_id, &device_did, &device_name, None, false)?;
    // Guarantee the persistent mesh listener is running for post-pairing sync deltas.
    ensure_pairing_mesh_listener(&app, &service_state);
    Ok(record)
}

#[tauri::command]
fn pair_list_devices(app: AppHandle) -> Result<Vec<pairing::PairedDeviceRecord>, String> {
    pairing::list_devices(&app)
}

#[tauri::command]
fn pair_revoke_device(app: AppHandle, device_id: String) -> Result<bool, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    pairing::revoke_device(&app, &device_id)
}

#[tauri::command]
fn pair_remove_device(app: AppHandle, device_id: String) -> Result<bool, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    pairing::remove_device(&app, &device_id)
}

#[tauri::command]
async fn verify_fresh_credentials(
    app: AppHandle,
    state: State<'_, ServiceState>,
    credential: Option<String>,
) -> Result<bool, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    let prefs = load_preferences(&app);
    verify_credentials_internal(
        &prefs,
        &state,
        credential,
        "Verify your identity for a sensitive enclave action".to_string(),
    )
    .await?;
    Ok(true)
}

#[tauri::command]
async fn broadcast_compromise_revocation(
    app: AppHandle,
    compromised_device_did: String,
) -> Result<usize, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    pairing_transport::publish_compromise_broadcast(&app, &compromised_device_did).await
}

// ---------------------------------------------------------------------------
// OMEMO / XMPP chat: Level 1 persona fail-closed guard for every command.
// The raw anchor (Level 0) can never be used for live communication.
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ChatSessionCredentials {
    pub jid: String,
    pub pubkey_hex: String,
    pub wss_url: String,
}

fn require_l1_persona(vault: &vault::VaultStore) -> Result<vault::Profile, String> {
    let persona = vault
        .public_persona()
        .ok_or_else(|| "No Level 1 public persona available — create one before using chat".to_string())?;
    if persona.is_anchor() || persona.derivation_index == 0 {
        return Err("Level 0 anchor persona cannot be used for chat".to_string());
    }
    Ok(persona.clone())
}

fn l1_persona_jid(
    app: &AppHandle,
) -> Result<(vault::Profile, String, String), String> {
    let vault = vault::load_vault(app)
        .map_err(|e| format!("Failed to load vault: {}", e))?;
    let persona = require_l1_persona(&vault)?;
    let keypair = vault::get_profile_keypair(&vault, &persona.profile_id)
        .map_err(|e| format!("Failed to derive persona keypair: {}", e))?;
    let pubkey_hex = keypair.verifying_key.to_bytes();
    let pubkey_hex = hex::encode(pubkey_hex);
    let jid = format!("{}@127.0.0.1", pubkey_hex);
    Ok((persona, jid, pubkey_hex))
}

#[tauri::command]
fn get_chat_session_credentials(app: AppHandle) -> Result<ChatSessionCredentials, String> {
    let (_persona, jid, pubkey_hex) = l1_persona_jid(&app)?;
    Ok(ChatSessionCredentials {
        jid,
        pubkey_hex,
        wss_url: "wss://home.iyou.me:5222".to_string(),
    })
}

/// Publish this enclave's OMEMO bundle under its own Level 1 JID.
///
/// `bundle_json` may be empty (generate + publish the enclave device bundle)
/// or an already-signed bundle payload to validate and re-record.
#[tauri::command]
fn omemo_publish_bundle(app: AppHandle, bundle_json: String) -> Result<bool, String> {
    let (_persona, jid, _pubkey_hex) = l1_persona_jid(&app)?;
    if bundle_json.trim().is_empty() {
        omemo::publish_local_bundle(&app, &jid)?;
        return Ok(true);
    }
    let mut store = omemo::load_omemo_store(&app)?;
    omemo::publish_bundle_in_memory(&mut store, &jid, &bundle_json)?;
    omemo::save_omemo_store(&app, &store)?;
    Ok(true)
}

#[tauri::command]
fn omemo_fetch_peer_bundle(app: AppHandle, peer_jid: String) -> Result<Option<String>, String> {
    let bare = prosody::normalize_bare_jid(&peer_jid);
    omemo::fetch_bundle_for(&app, &bare)
}

#[tauri::command]
fn omemo_list_devices(
    app: AppHandle,
    peer_jid: String,
) -> Result<Vec<omemo::OmemoDeviceInfo>, String> {
    let bare = prosody::normalize_bare_jid(&peer_jid);
    omemo::list_peer_devices(&app, &bare)
}

#[tauri::command]
fn create_vault_backup(app: AppHandle, password: String) -> Result<Vec<u8>, String> {
    if enclave_is_locked(&app) {
        return Err("ERR_ENCLAVE_LOCKED: Enclave is locked".to_string());
    }
    let app_data = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("Failed to get app data dir: {}", e))?;
    let vault = vault::load_vault(&app)
        .map_err(|e| format!("Failed to load vault: {}", e))?;
    let backup_bytes = vault::export_vault_backup(&vault, &app_data, &password)?;

    let mut prefs = load_preferences(&app);
    let now = chrono::Utc::now().timestamp() as u64;
    prefs.last_backup_at = now;
    let _ = save_preferences(&app, &prefs);

    Ok(backup_bytes)
}

#[tauri::command]
fn write_binary_file(path: String, contents: Vec<u8>) -> Result<(), String> {
    if path.is_empty() {
        return Err("Path must not be empty".to_string());
    }
    let dest = std::path::Path::new(&path);
    vault::atomic_write_bytes(dest, &contents)
}

#[tauri::command]
fn read_binary_file(path: String) -> Result<Vec<u8>, String> {
    if path.is_empty() {
        return Err("Path must not be empty".to_string());
    }
    let src = std::path::Path::new(&path);
    if src.is_dir() {
        return Err(format!("{} is a directory", path));
    }
    std::fs::read(src).map_err(|e| format!("Failed to read {}: {}", path, e))
}

#[tauri::command]
fn restore_vault_backup(
    app: AppHandle,
    state: State<'_, ServiceState>,
    backup_bytes: Vec<u8>,
    password: String,
) -> Result<bool, String> {
    let app_data = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("Failed to get app data dir: {}", e))?;
    let result = vault::import_vault_backup(&app_data, &backup_bytes, &password)?;

    // Reload vault into memory so the running state stays consistent.
    if let Ok(v) = vault::load_vault(&app) {
        let _ = invites::enroll_primary_admin(&app, &v);
        if let Some(profile) = v.public_persona() {
            let mut active = state.active_did.lock().unwrap();
            *active = Some(profile.did.clone());
        }
    }

    Ok(result)
}

#[tauri::command]
async fn revoke_all_sessions(
    app: AppHandle,
    idp_url: Option<String>,
) -> Result<String, String> {
    let vault = vault::load_vault(&app).map_err(|e| e.to_string())?;
    let envelope = vault::build_session_revocation_payload(&vault)?;

    let target_url = idp_url
        .unwrap_or_else(|| "https://iyou.me/api/auth/revoke-all/".to_string());

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {}", e))?;

    let response = client
        .post(&target_url)
        .json(&envelope)
        .send()
        .await
        .map_err(|e| format!("Network error contacting IdP ({}): {}", target_url, e))?;

    let status = response.status();
    if status.is_success() {
        let body = response
            .text()
            .await
            .unwrap_or_else(|_| "All active web sessions revoked successfully.".to_string());
        Ok(body)
    } else {
        let err_text = response.text().await.unwrap_or_default();
        Err(format!("IdP returned error ({}): {}", status, err_text))
    }
}

// ---------- sync-to-home ----------

/// Count plain files whose names are valid 64-char lowercase SHA-256 hex
/// hashes. Replaces the previous dir-walk heuristic so `get_sync_status`
/// only counts real blobs, never stray files in the blobs directory.
fn count_valid_local_blobs(blobs_dir: &std::path::Path) -> usize {
    if !blobs_dir.exists() {
        return 0;
    }
    match std::fs::read_dir(blobs_dir) {
        Ok(entries) => entries
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
            .filter(|e| {
                let file_name = e.file_name();
                let name = file_name.to_string_lossy();
                blossom::is_valid_hash(&name) && name == name.to_ascii_lowercase()
            })
            .count(),
        Err(_) => 0,
    }
}

// ---------- local blob browser ----------

/// Best-effort file creation timestamp (Unix epoch seconds). Prefers the
/// platform birth time (macOS), falling back to the modification time.
fn file_created_at(meta: &std::fs::Metadata) -> u64 {
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        let birth = meta.st_birthtime();
        if birth > 0 {
            return birth as u64;
        }
    }
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[tauri::command]
fn list_local_blobs(app: AppHandle) -> Result<Vec<LocalBlobInfo>, String> {
    let blobs_dir = app
        .path()
        .app_local_data_dir()
        .map_err(|e| e.to_string())?
        .join("blobs");

    let mut blobs = Vec::new();
    if !blobs_dir.exists() {
        return Ok(blobs);
    }

    for entry in std::fs::read_dir(&blobs_dir).map_err(|e| format!("Failed to read blobs dir: {}", e))? {
        let entry = entry.map_err(|e| format!("Failed to read dir entry: {}", e))?;
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if !blossom::is_valid_hash(&name) || name != name.to_ascii_lowercase() {
            continue;
        }
        let path = entry.path();
        let meta = std::fs::metadata(&path).map_err(|e| format!("Failed to stat {}: {}", path.display(), e))?;

        let size_bytes = meta.len();
        let created_at = file_created_at(&meta);

        let mut head = vec![0u8; 64];
        let read_len = {
            use std::io::Read;
            match std::fs::File::open(&path).and_then(|mut f| f.read(&mut head)) {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("Blossom head read failed for {}: {}", path.display(), e);
                    0
                }
            }
        };
        head.truncate(read_len);
        let mime_type = blossom::detect_mime_type(&head).to_string();

        blobs.push(LocalBlobInfo {
            sha256: name.to_string(),
            size_bytes,
            mime_type,
            created_at,
        });
    }

    blobs.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Ok(blobs)
}

#[tauri::command]
fn delete_local_blob(app: AppHandle, sha256: String) -> Result<bool, String> {
    if !blossom::is_valid_hash(&sha256) || sha256 != sha256.to_ascii_lowercase() {
        return Err("Invalid blob hash format".to_string());
    }
    let path = app
        .path()
        .app_local_data_dir()
        .map_err(|e| e.to_string())?
        .join("blobs")
        .join(&sha256);

    match std::fs::metadata(&path) {
        Ok(meta) if meta.is_file() => {
            std::fs::remove_file(&path).map_err(|e| format!("Failed to delete blob: {}", e))?;
            Ok(true)
        }
        Ok(_) => Err("Path is not a blob file".to_string()),
        Err(_) => Ok(false),
    }
}

#[tauri::command]
fn get_local_blobs_count(app: AppHandle) -> Result<u64, String> {
    let blobs_dir = app
        .path()
        .app_local_data_dir()
        .map_err(|e| e.to_string())?
        .join("blobs");
    Ok(count_valid_local_blobs(&blobs_dir) as u64)
}

#[tauri::command]
fn get_sync_status(app: AppHandle) -> Result<SyncStatus, String> {
    let prefs = load_preferences(&app);
    let last_synced_at = prefs.last_synced_at;

    let app_data = app
        .path()
        .app_local_data_dir()
        .map_err(|e| e.to_string())?;

    // Count local Nostr events
    let db_path = app_data.join("nostr_events.db");
    let local_notes_count = if db_path.exists() {
        match rusqlite::Connection::open(&db_path) {
            Ok(conn) => {
                let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
                nostr_relay::count_events(&db).unwrap_or(0)
            }
            Err(_) => 0,
        }
    } else {
        0
    };

    // Count local Blossom blobs (validated 64-hex filenames only)
    let blobs_dir = app_data.join("blobs");
    let local_blobs_count = count_valid_local_blobs(&blobs_dir);

    Ok(SyncStatus {
        last_synced_at,
        local_notes_count,
        local_blobs_count,
    })
}

/// Native encrypted file & folder drop pipeline for `file.iyou.me` / Blossom.
/// Enforces enclave unlock state and Level 0 Anchor air-gap before touching keys.
#[tauri::command]
async fn create_encrypted_file_share(
    app: AppHandle,
    source_path: String,
    passphrase: Option<String>,
    expires_in_hours: Option<u32>,
    max_downloads: Option<u32>,
    upload_remote: Option<bool>,
    remote_blossom_upload_url: Option<String>,
    file_gateway_url: Option<String>,
    profile_id: Option<String>,
    force_chunked: Option<bool>,
) -> Result<file_share::EnclaveShareResult, String> {
    file_share::create_encrypted_file_share_inner(
        &app,
        file_share::CreateEncryptedShareOptions {
            source_path,
            passphrase,
            expires_in_hours,
            max_downloads,
            upload_remote,
            remote_blossom_upload_url,
            file_gateway_url,
            profile_id,
            force_chunked,
        },
    )
    .await
}

/// One-shot manual trigger for the own-author Nostr relay & Blossom mirror.
/// Enclave-lock gated (`ERR_ENCLAVE_LOCKED`); queries strictly the user's
/// non-anchor L1/L2+ pubkeys and returns `{ events_mirrored, blobs_mirrored,
/// last_author_mirror_at }`.
#[tauri::command]
async fn sync_own_author_events_now(app: AppHandle) -> Result<serde_json::Value, String> {
    if enclave_is_locked(&app) {
        return Err(
            "ERR_ENCLAVE_LOCKED: Unlock iyou_home before mirroring own-author relay events"
                .to_string(),
        );
    }
    nostr_relay::sync_own_author_events_once(&app).await
}

#[tauri::command]
async fn trigger_manual_sync(
    app: AppHandle,
    remote_relay_url: Option<String>,
    remote_blossom_url: Option<String>,
) -> Result<SyncSummary, String> {
    let _ = remote_relay_url;
    let remote_blossom = remote_blossom_url
        .unwrap_or_else(|| "https://cdn.iyou.me".to_string());

    let app_data = app
        .path()
        .app_local_data_dir()
        .map_err(|e| e.to_string())?;

    let blobs_dir = app_data.join("blobs");
    let _ = std::fs::create_dir_all(&blobs_dir);

    // Fetch manifest of blob hashes from the remote Blossom server's
    // Blossom List endpoint (BUD-03). If unreachable, degrade gracefully.
    let outbound_prefs = load_preferences(&app);
    let blobs_mirrored = match fetch_and_mirror_blobs(&remote_blossom, &blobs_dir, &outbound_prefs).await {
        Ok(n) => n,
        Err(e) => {
            eprintln!("Sync: blob mirror failed (offline?): {}", e);
            0
        }
    };

    let now = chrono::Utc::now().timestamp() as u64;
    let mut prefs = load_preferences(&app);
    prefs.last_synced_at = now;
    let _ = save_preferences(&app, &prefs);

    Ok(SyncSummary {
        events_ingested: 0, // Event ingestion is handled by bridge SYNC_TO_HOME_REQUEST
        blobs_mirrored,
        last_synced_at: now,
    })
}

/// Fetch the blob hash manifest from a remote Blossom server and mirror
/// any missing blobs locally. Returns the count of newly mirrored blobs.
async fn fetch_and_mirror_blobs(
    remote_url: &str,
    blobs_dir: &PathBuf,
    prefs: &UserPreferences,
) -> Result<usize, String> {
    // Try the Blossom List endpoint (BUD-03) first
    let list_url = format!("{}/list", remote_url.trim_end_matches('/'));
    let client = network::build_outbound_http_client(
        &list_url,
        prefs,
        std::time::Duration::from_secs(15),
    )
    .map_err(|e| e.to_string())?;

    let response = client
        .get(&list_url)
        .send()
        .await
        .map_err(|e| format!("Failed to reach remote Blossom: {}", e))?;

    if !response.status().is_success() {
        return Err(format!("Remote Blossom returned {}", response.status()));
    }

    let items: Vec<serde_json::Value> = response
        .json()
        .await
        .map_err(|e| format!("Failed to parse blob manifest: {}", e))?;

    let mut mirrored = 0usize;
    for item in items {
        if let Some(hash) = item["sha256"].as_str() {
            if let Ok(true) = blossom::mirror_blob_from_remote(hash, remote_url, blobs_dir, prefs).await {
                // Only count if the file is new (was just written)
                let path = blobs_dir.join(hash);
                // Simple heuristic: file mod time < 5 seconds ago = newly written
                if let Ok(meta) = std::fs::metadata(&path) {
                    if let Ok(modified) = meta.modified() {
                        if let Ok(elapsed) = modified.elapsed() {
                            if elapsed.as_secs() < 5 {
                                mirrored += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(mirrored)
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EcosystemFootprint {
    pub social_notes_count: usize,
    pub governance_ballots_count: usize,
    pub evidence_records_count: usize,
    pub kinship_entries_count: usize,
    pub media_blobs_count: usize,
    pub media_storage_bytes: u64,
    pub registered_ledgers_count: usize,
    // Core 8 Satellites
    pub safe_beacons_count: usize,
    pub talk_rooms_count: usize,
    pub clar_entries_count: usize,
    // Extended Mesh Satellites
    pub draw_manifests_count: usize,
    pub ride_ledger_count: usize,
    pub stay_manifests_count: usize,
    pub farm_ledger_count: usize,
    pub blog_posts_count: usize,
}

fn count_records_in_json(candidates: &[PathBuf]) -> usize {
    for path in candidates {
        if path.exists() {
            if let Ok(content) = std::fs::read_to_string(path) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) {
                    if let Some(arr) = val.as_array() {
                        return arr.len();
                    } else if let Some(obj) = val.as_object() {
                        if let Some(arr) = obj
                            .get("records")
                            .or_else(|| obj.get("entries"))
                            .or_else(|| obj.get("items"))
                            .or_else(|| obj.get("votes"))
                            .or_else(|| obj.get("rooms"))
                            .or_else(|| obj.get("beacons"))
                            .or_else(|| obj.get("manifests"))
                            .or_else(|| obj.get("posts"))
                            .and_then(|v| v.as_array())
                        {
                            return arr.len();
                        }
                        return obj.len();
                    }
                }
            }
        }
    }
    0
}

#[tauri::command]
fn get_ecosystem_footprint(app: AppHandle) -> Result<EcosystemFootprint, String> {
    let app_data = app
        .path()
        .app_local_data_dir()
        .map_err(|e| e.to_string())?;

    // 1. Social notes / events count in nostr_events.db or nostr.db
    let mut social_notes_count = 0;
    for db_name in &["nostr_events.db", "nostr.db"] {
        let db_path = app_data.join(db_name);
        if db_path.exists() {
            if let Ok(conn) = rusqlite::Connection::open(&db_path) {
                let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
                social_notes_count += nostr_relay::count_events(&db).unwrap_or(0);
            }
        }
    }

    // 2. Media blobs count & byte size in blobs/
    let blobs_dir = app_data.join("blobs");
    let mut media_blobs_count = 0;
    let mut media_storage_bytes: u64 = 0;
    if blobs_dir.exists() {
        if let Ok(entries) = std::fs::read_dir(&blobs_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if blossom::is_valid_hash(&name) && name == name.to_ascii_lowercase() {
                    media_blobs_count += 1;
                    if let Ok(meta) = entry.metadata() {
                        media_storage_bytes += meta.len();
                    }
                }
            }
        }
    }

    // 3. Count governance ballots & polls (poll_ledger.json)
    let governance_ballots_count = count_records_in_json(&[
        app_data.join("poll_ledger.json"),
        app_data.join("ledgers").join("poll_ledger.json"),
    ]);

    // 4. Evidence vault records count (hive_ledger.json)
    let evidence_records_count = count_records_in_json(&[
        app_data.join("hive_ledger.json"),
        app_data.join("ledgers").join("hive_ledger.json"),
    ]);

    // 5. Kinship registry entries count (name_ledger.json)
    let kinship_entries_count = count_records_in_json(&[
        app_data.join("name_ledger.json"),
        app_data.join("ledgers").join("name_ledger.json"),
    ]);

    // 6. Safety Circles & Beacons (safe_registry.json / safe_ledger.json)
    let safe_beacons_count = count_records_in_json(&[
        app_data.join("safe_registry.json"),
        app_data.join("ledgers").join("safe_registry.json"),
        app_data.join("safe_ledger.json"),
        app_data.join("ledgers").join("safe_ledger.json"),
    ]);

    // 7. Talk rooms & journals (talk_journal.json / talk_ledger.json)
    let talk_rooms_count = count_records_in_json(&[
        app_data.join("talk_journal.json"),
        app_data.join("ledgers").join("talk_journal.json"),
        app_data.join("talk_ledger.json"),
        app_data.join("ledgers").join("talk_ledger.json"),
    ]);

    // 8. Creator bookmarks & ranks (clar_registry.json or Kind 30024 in nostr_events.db)
    let mut clar_entries_count = count_records_in_json(&[
        app_data.join("clar_registry.json"),
        app_data.join("ledgers").join("clar_registry.json"),
    ]);
    if clar_entries_count == 0 {
        let db_path = app_data.join("nostr_events.db");
        if db_path.exists() {
            if let Ok(conn) = rusqlite::Connection::open(&db_path) {
                if let Ok(count) = conn.query_row(
                    "SELECT COUNT(*) FROM events WHERE kind = 30024",
                    [],
                    |row| row.get::<_, usize>(0),
                ) {
                    clar_entries_count = count;
                }
            }
        }
    }

    // Extended Mesh Satellites
    // Draw manifests (draw_manifests.json)
    let draw_manifests_count = count_records_in_json(&[
        app_data.join("draw_manifests.json"),
        app_data.join("ledgers").join("draw_manifests.json"),
    ]);

    // Ride ledger (ride_ledger.json)
    let ride_ledger_count = count_records_in_json(&[
        app_data.join("ride_ledger.json"),
        app_data.join("ledgers").join("ride_ledger.json"),
    ]);

    // Stay manifests (stay_manifests.json)
    let stay_manifests_count = count_records_in_json(&[
        app_data.join("stay_manifests.json"),
        app_data.join("ledgers").join("stay_manifests.json"),
    ]);

    // Farm ledger (farm_ledger.json)
    let farm_ledger_count = count_records_in_json(&[
        app_data.join("farm_ledger.json"),
        app_data.join("ledgers").join("farm_ledger.json"),
    ]);

    // Blog posts (blog_posts.json or Kind 30023 in nostr_events.db)
    let mut blog_posts_count = count_records_in_json(&[
        app_data.join("blog_posts.json"),
        app_data.join("ledgers").join("blog_posts.json"),
    ]);
    if blog_posts_count == 0 {
        let db_path = app_data.join("nostr_events.db");
        if db_path.exists() {
            if let Ok(conn) = rusqlite::Connection::open(&db_path) {
                if let Ok(count) = conn.query_row(
                    "SELECT COUNT(*) FROM events WHERE kind = 30023",
                    [],
                    |row| row.get::<_, usize>(0),
                ) {
                    blog_posts_count = count;
                }
            }
        }
    }

    // Scan registered ledgers in ledgers/ and app_data
    let mut registered_ledgers = std::collections::HashSet::new();
    let ledgers_dir = app_data.join("ledgers");
    if ledgers_dir.exists() {
        if let Ok(entries) = std::fs::read_dir(&ledgers_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".json") {
                    registered_ledgers.insert(name);
                }
            }
        }
    }
    let known_ledger_files = [
        "vault.json",
        "preferences.json",
        "poll_ledger.json",
        "hive_ledger.json",
        "name_ledger.json",
        "talk_journal.json",
        "safe_registry.json",
        "clar_registry.json",
        "draw_manifests.json",
        "ride_ledger.json",
        "stay_manifests.json",
        "farm_ledger.json",
        "blog_posts.json",
        "pairing.json",
        "contacts.json",
        "credentials.json",
    ];
    for filename in &known_ledger_files {
        if app_data.join(filename).exists() {
            registered_ledgers.insert(filename.to_string());
        }
    }

    Ok(EcosystemFootprint {
        social_notes_count,
        governance_ballots_count,
        evidence_records_count,
        kinship_entries_count,
        media_blobs_count,
        media_storage_bytes,
        registered_ledgers_count: registered_ledgers.len(),
        safe_beacons_count,
        talk_rooms_count,
        clar_entries_count,
        draw_manifests_count,
        ride_ledger_count,
        stay_manifests_count,
        farm_ledger_count,
        blog_posts_count,
    })
}

#[tauri::command]
fn dispatch_nostr_event(
    app: AppHandle,
    kind: u32,
    content: String,
    tags: Vec<Vec<String>>,
    profile_id: Option<String>,
) -> Result<serde_json::Value, String> {
    let vault = vault::load_vault(&app)?;
    let pid = profile_id.clone().unwrap_or_default();
    let profile = vault
        .get_profile_by_id(&pid)
        .ok_or_else(|| format!("Profile not found: '{}'", pid))?;

    if profile.is_anchor() || profile.derivation_index == 0 || profile.level == 0 {
        return Err("Level 0 Anchor identity cannot be used for signing".into());
    }

    let (signing_key, _did) = resolve_profile_keypair(&app, profile_id)?;
    let verifying_key = signing_key.verifying_key();
    let pubkey_bytes = verifying_key.to_bytes();
    let pubkey_hex = hex::encode(pubkey_bytes);

    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "Time went backwards")?
        .as_secs() as i64;

    // NIP-01 serialized array for event id computation: [0, pubkey, created_at, kind, tags, content]
    let tags_val = serde_json::to_value(&tags).map_err(|e| e.to_string())?;
    let serialized = serde_json::to_string(&serde_json::json!([
        0,
        pubkey_hex,
        created_at,
        kind,
        tags_val,
        content
    ]))
    .map_err(|e| format!("Serialization failed: {}", e))?;

    let event_id_hash = Sha256::digest(serialized.as_bytes());
    let event_id_hex = hex::encode(event_id_hash);

    // Ed25519 signature over event_id raw bytes
    let signature = signing_key.sign(&event_id_hash);
    let sig_hex = hex::encode(signature.to_bytes());

    let event = serde_json::json!({
        "id": event_id_hex,
        "pubkey": pubkey_hex,
        "created_at": created_at,
        "kind": kind,
        "tags": tags,
        "content": content,
        "sig": sig_hex,
    });

    // Store in local nostr_events.db if available
    let app_data = app.path().app_local_data_dir().map_err(|e| e.to_string())?;
    let db_path = app_data.join("nostr_events.db");
    if let Ok(conn) = rusqlite::Connection::open(&db_path) {
        let _ = conn.execute(
            "CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                pubkey TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                kind INTEGER NOT NULL,
                tags TEXT NOT NULL,
                content TEXT NOT NULL,
                sig TEXT NOT NULL
            );",
            [],
        );
        let _ = conn.execute(
            "INSERT OR REPLACE INTO events (id, pubkey, created_at, kind, tags, content, sig) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                event_id_hex,
                pubkey_hex,
                created_at,
                kind as i64,
                serde_json::to_string(&tags).unwrap_or_default(),
                content,
                sig_hex
            ],
        );
    }

    Ok(event)
}



#[tauri::command]
fn create_ephemeral_burner_cmd(app: AppHandle, challenge: Option<String>) -> Result<Profile, String> {
    let mut vault = vault::load_vault(&app)?;
    let ctx = challenge.unwrap_or_default();
    let profile = vault::create_ephemeral_burner(&mut vault, &ctx)?;
    vault::save_vault(&app, &vault)?;
    Ok(profile)
}
#[tauri::command]
fn get_enclave_diagnostics(
    app: AppHandle,
    _state: State<'_, ServiceState>,
) -> Result<serde_json::Value, String> {
    Ok(bridge::build_enclave_diagnostics(&app))
}

#[tauri::command]
fn record_backup_timestamp(app: AppHandle) -> Result<u64, String> {
    let mut prefs = load_preferences(&app);
    let now = chrono::Utc::now().timestamp() as u64;
    prefs.last_backup_at = now;
    save_preferences(&app, &prefs)?;
    Ok(now)
}

#[tauri::command]
fn get_relay_mesh(app: AppHandle) -> Result<Vec<String>, String> {
    let prefs = load_preferences(&app);
    Ok(prefs.relay_mesh)
}

#[tauri::command]
fn add_mesh_relay(app: AppHandle, relay_url: String) -> Result<Vec<String>, String> {
    let trimmed = relay_url.trim().to_string();
    if !trimmed.starts_with("ws://") && !trimmed.starts_with("wss://") {
        return Err("Relay URL must start with ws:// or wss://".to_string());
    }
    let mut prefs = load_preferences(&app);
    if !prefs.relay_mesh.contains(&trimmed) {
        prefs.relay_mesh.push(trimmed);
        save_preferences(&app, &prefs)?;
    }
    Ok(prefs.relay_mesh)
}

#[tauri::command]
fn remove_mesh_relay(app: AppHandle, relay_url: String) -> Result<Vec<String>, String> {
    let trimmed = relay_url.trim().to_string();
    let mut prefs = load_preferences(&app);
    prefs.relay_mesh.retain(|r| r != &trimmed);
    save_preferences(&app, &prefs)?;
    Ok(prefs.relay_mesh)
}

#[tauri::command]
fn reset_mesh_relays(app: AppHandle) -> Result<Vec<String>, String> {
    let mut prefs = load_preferences(&app);
    prefs.relay_mesh = default_relay_mesh();
    save_preferences(&app, &prefs)?;
    Ok(prefs.relay_mesh)
}

#[tauri::command]
fn get_update_preferences(app: AppHandle) -> Result<updater::UpdatePreferences, String> {
    let prefs = load_preferences(&app);
    Ok(prefs.update_preferences)
}

#[tauri::command]
fn set_update_preferences(app: AppHandle, prefs: updater::UpdatePreferences) -> Result<(), String> {
    let mut user_prefs = load_preferences(&app);
    user_prefs.update_preferences = prefs;
    save_preferences(&app, &user_prefs)
}

struct PendingUpdateState(Mutex<Option<tauri_plugin_updater::Update>>);

/// Managed desktop webview zoom level for the View-menu Zoom In / Zoom Out /
/// Actual Size items (`tray.rs`). Clamped to `0.75..=2.0` in `0.1` steps.
struct WebviewZoomState(Mutex<f64>);

fn clamp_zoom_level(level: f64) -> f64 {
    // Round to one decimal to avoid binary float drift across repeated steps.
    let rounded = (level * 10.0).round() / 10.0;
    rounded.clamp(0.75, 2.0)
}

fn build_app_updater(
    app: &AppHandle,
    prefs: &updater::UpdatePreferences,
) -> Result<tauri_plugin_updater::Updater, String> {
    use tauri_plugin_updater::UpdaterExt;
    if let Some(custom_url) = prefs
        .custom_manifest_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let parsed = tauri::Url::parse(custom_url)
            .map_err(|e| format!("Invalid custom update manifest URL '{}': {}", custom_url, e))?;
        return app
            .updater_builder()
            .endpoints(vec![parsed])
            .map_err(|e| format!("Failed to configure custom updater endpoint: {}", e))?
            .build()
            .map_err(|e| format!("Failed to initialize updater: {}", e));
    }
    app.updater()
        .map_err(|e| format!("Failed to initialize updater: {}", e))
}

#[tauri::command]
async fn check_for_update_vetting(
    app: AppHandle,
    pending_update: State<'_, PendingUpdateState>,
    force: Option<bool>,
) -> Result<Option<updater::UpdateMetadata>, String> {
    let is_forced = force.unwrap_or(false);
    let mut user_prefs = load_preferences(&app);
    if updater::should_skip_check(&user_prefs.update_preferences, is_forced) {
        return Ok(None);
    }

    let app_updater = build_app_updater(&app, &user_prefs.update_preferences)?;
    let check_result = app_updater
        .check()
        .await
        .map_err(|e| format!("Update check failed: {}", e))?;

    user_prefs.update_preferences.last_checked_at = Some(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    );
    let _ = save_preferences(&app, &user_prefs);

    match check_result {
        Some(update) => {
            if updater::is_version_ignored(&user_prefs.update_preferences, &update.version, is_forced) {
                if let Ok(mut guard) = pending_update.0.lock() {
                    *guard = None;
                }
                return Ok(None);
            }
            let metadata = updater::metadata_from_tauri_update(&update);
            if let Ok(mut guard) = pending_update.0.lock() {
                *guard = Some(update);
            }
            Ok(Some(metadata))
        }
        None => {
            if let Ok(mut guard) = pending_update.0.lock() {
                *guard = None;
            }
            Ok(None)
        }
    }
}

#[tauri::command]
async fn install_vetted_update(
    app: AppHandle,
    pending_update: State<'_, PendingUpdateState>,
    target_version: String,
) -> Result<(), String> {
    let app_data = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("Failed to get app data dir: {}", e))?;

    // 1. Stage the currently running binary first so One-Click Binary Rollback remains intact.
    updater::stage_binary_for_rollback(&app_data)?;

    // 2. Take the cached pending update (or re-fetch via tauri-plugin-updater if none cached).
    let cached = pending_update
        .0
        .lock()
        .map_err(|_| "Failed to lock pending update state".to_string())?
        .take();

    let update = match cached {
        Some(u) if target_version.is_empty() || u.version == target_version => u,
        _ => {
            let user_prefs = load_preferences(&app);
            let app_updater = build_app_updater(&app, &user_prefs.update_preferences)?;
            app_updater
                .check()
                .await
                .map_err(|e| format!("Failed to verify update manifest before install: {}", e))?
                .ok_or_else(|| "No update available to install".to_string())?
        }
    };

    // 3. Download, cryptographically verify Minisign signature against plugins.updater.pubkey, and install.
    update
        .download_and_install(|_chunk_len, _content_len| {}, || {})
        .await
        .map_err(|e| format!("Failed to download, verify, or install update: {}", e))?;

    // 4. Restart into the newly installed binary.
    app.restart();
}

#[tauri::command]
fn rollback_to_previous_binary(app: AppHandle) -> Result<bool, String> {
    let app_data = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("Failed to get app data dir: {}", e))?;

    updater::execute_binary_rollback(&app_data)
}

#[tauri::command]
fn has_rollback_binary(app: AppHandle) -> Result<bool, String> {
    let app_data = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("Failed to get app data dir: {}", e))?;

    Ok(updater::is_rollback_available(&app_data))
}

// ---------- app entry ----------

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Install the process-level crypto provider for rustls 0.23+
    let _ = rustls::crypto::ring::default_provider().install_default();

    let initial_services = HashMap::new();
    let service_state = ServiceState {
        services: Mutex::new(initial_services),
        active_did: Mutex::new(None),
        shutdown_signals: Mutex::new(HashMap::new()),
        auto_start_settings: Mutex::new(HashMap::new()),
        enclave_locked: Arc::new(AtomicBool::new(true)),
        pairing_mesh_alive: Arc::new(AtomicBool::new(false)),
        secure_seed_buffer: Arc::new(Mutex::new(None)),
        last_unlocked_at: Arc::new(Mutex::new(None)),
        grace_session: Arc::new(Mutex::new(None)),
        biometric_verified_at: Arc::new(Mutex::new(None)),
        moderation_connections: Arc::new(Mutex::new(HashMap::new())),
    };
    let ws_state = WsState::default();
    let transit_state = TransitState::default();
    let pairing_state = pairing::PairFrameState::default();
    let pending_update_state = PendingUpdateState(Mutex::new(None));
    let webview_zoom_state = WebviewZoomState(Mutex::new(1.0));
    let live_tls_state = certs::LiveTlsState::new();

    let builder = tauri::Builder::default()
        .manage(service_state)
        .manage(ws_state)
        .manage(transit_state)
        .manage(pairing_state)
        .manage(pending_update_state)
        .manage(webview_zoom_state)
        .manage(live_tls_state)
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .on_menu_event(|app, event| {
            if event.id().as_ref() == "hide" {
                // "Hide iyou_home" (Cmd+H): drop to Accessory like window close.
                #[cfg(target_os = "macos")]
                {
                    let _ = app.set_activation_policy(tauri::ActivationPolicy::Accessory);
                }
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.hide();
                }
            } else if event.id().as_ref() == "check_updates" {
                #[cfg(target_os = "macos")]
                {
                    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
                }
                let _ = app.emit("app://check-updates", ());
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.unminimize();
                    let _ = window.set_focus();
                }
            } else if event.id().as_ref() == "encrypted_share" {
                #[cfg(target_os = "macos")]
                {
                    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
                }
                let _ = app.emit("enclave://open-encrypted-share", ());
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.unminimize();
                    let _ = window.set_focus();
                }
            } else if matches!(event.id().as_ref(), "zoom_in" | "zoom_out" | "zoom_actual") {
                // View-menu zoom (Cmd/Ctrl + +/-/0): managed clamped level
                // 0.75..=2.0 in 0.1 steps, applied via `window.set_zoom`.
                let zoom_state = app.state::<WebviewZoomState>();
                let next_zoom = {
                    let mut current = zoom_state.0.lock().unwrap();
                    let next = match event.id().as_ref() {
                        "zoom_in" => clamp_zoom_level(*current + 0.1),
                        "zoom_out" => clamp_zoom_level(*current - 0.1),
                        _ => 1.0, // zoom_actual
                    };
                    *current = next;
                    next
                };
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.set_zoom(next_zoom);
                }
            }
        })
        .setup(|app| {
            let app_handle = app.handle().clone();

            let is_ready = vault::vault_status(&app_handle) == vault::VaultStatus::Ready;
            {
                let state = app_handle.state::<ServiceState>();
                state.enclave_locked.store(is_ready, Ordering::SeqCst);
            }

            let auto_start = load_auto_start_settings(&app_handle);
            {
                let state = app_handle.state::<ServiceState>();
                *state.auto_start_settings.lock().unwrap() = auto_start.clone();
            }
            // Auto-start configured local services. This loop intentionally
            // only starts lightweight PDS services (Blossom, Nostr relay,
            // Chat).  IPFS node/DHT initialization must NEVER be added here
            // — that responsibility belongs to server-side infrastructure.
            // Greenfield vaults are left in the "Uninitialized" state: the
            // daemons and signature bridge only start after the first-run
            // gateway completes via `start_ready_services`.
            if vault::vault_status(&app_handle) == vault::VaultStatus::Ready {
                for (name, enabled) in &auto_start {
                    if *enabled {
                        let app = app_handle.clone();
                        let name = name.clone();
                        tauri::async_runtime::spawn(async move {
                            let state = app.state::<ServiceState>();
                            if let Err(e) = start_service_internal(&name, &app, &state).await {
                                eprintln!("Auto-start {} failed: {}", name, e);
                            }
                        });
                    }
                }
            } else {
                eprintln!(
                    "Auto-start deferred: vault not yet provisioned (status={:?})",
                    vault::vault_status(&app_handle)
                );
            }

            // The Signature Bridge binds 127.0.0.1:9001 and must never listen
            // before a Ready vault exists (no identity to sign for). The
            // FirstRunGateway triggers it via `start_ready_services`.
            if vault::vault_status(&app_handle) == vault::VaultStatus::Ready {
                let state = app_handle.state::<ServiceState>();
                if !state.shutdown_signals.lock().unwrap().contains_key("SigBridge") {
                    let (ws_tx, ws_rx) = tokio::sync::watch::channel(false);
                    state
                        .shutdown_signals
                        .lock()
                        .unwrap()
                        .insert("SigBridge".to_string(), ws_tx);
                    let ws_handle = app_handle.clone();
                    tauri::async_runtime::spawn(async move {
                        bridge::start_ws_server(ws_handle, ws_rx).await;
                    });
                }

                // Spawn persistent pairing mesh listener on relay.iyou.me
                ensure_pairing_mesh_listener(&app_handle, &state);

                // Spawn background own-author relay & Blossom self-healing mirror (L1/L2+ only)
                if !state.shutdown_signals.lock().unwrap().contains_key("AuthorMirror") {
                    let (tx, rx) = tokio::sync::watch::channel(false);
                    state.shutdown_signals.lock().unwrap().insert("AuthorMirror".to_string(), tx);
                    let mirror_app = app_handle.clone();
                    tauri::async_runtime::spawn(async move {
                        nostr_relay::start_own_author_mirror_loop(mirror_app, rx).await;
                    });
                }
            }

            // Native System Tray
            tray::build_tray(app)?;

            // Native Application Menu (macOS Native Menu Bar & desktop shortcuts)
            let app_menu = tray::build_app_menu(app)?;
            let _ = app.set_menu(app_menu);

            // Register OS sleep / screen-lock / session-resign observers to
            // clear in-memory GraceSession and zeroize root seed on suspend.
            grace::register_system_sleep_observer(app_handle.clone());

            // Lightweight background OTA TLS certificate bundle check (startup
            // and every 7 days while unlocked, only when production.crt exists
            // and is expired or < 20 days remaining).
            let ota_tls_handle = app_handle.clone();
            tauri::async_runtime::spawn(async move {
                certs::start_ota_cert_refresh_loop(ota_tls_handle).await;
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            greet,
            toggle_service,
            generate_did,
            import_did,
            bootstrap_from_seed,
            start_ready_services,
            get_active_did,
            list_profiles,
            add_profile,
            set_active_profile,
            activate_persona,
            set_profile_metadata,
            reconcile_profile_handles,
            sign_handle_claim,
            remove_profile,
            sign_auth_challenge,
            get_public_did_document,
            create_invite_token,
            list_invites,
            revoke_invite,
            validate_invite_token,
            get_issuer_status,
            get_invite_vetting_status,
            set_issuer_role,
            mint_steward_delegation,
            import_steward_credential,
            set_vetting_threshold,
            render_invite_qr,
            admin_probe,
            admin_list_members,
            admin_list_bans,
            admin_list_actions,
            admin_sever,
            admin_ban,
            admin_unban,
            admin_purge,
            submit_ws_response,
            submit_ws_event_response,
            submit_ws_credential_response,
            submit_ws_offline_challenge_response,
            submit_ws_omni_sign_response,
            submit_ws_handle_claim_response,
            show_main_window,
            cancel_locked_waiters,
            register_challenge_pipe,
            get_auto_start_settings,
            set_auto_start,
            get_user_preferences,
            save_user_preferences,
            classify_age,
            record_disclaimer_audit,
            get_age_tier,
            bind_child_pod,
            generate_pod_escrow_shares,
            create_supervisory_grant,
            revoke_supervisory_grant,
            list_child_pods,
            emancipate_child_pod,
            verify_and_reconstruct_escrow,
            get_service_statuses,
            sync_vote_records,
            get_vote_history,
            calculate_vote_merkle_root,
            sync_poll_ledger,
            save_credential,
            import_verifiable_credential,
            get_credentials,
            link_credential_to_profile_cmd,
            unlink_credential_from_profile_cmd,
            get_profile_credentials_cmd,
            store_credential,
            delete_credential,
            submit_ws_credential_presentation,
            list_contacts,
            upsert_contact,
            delete_contact,
            bootstrap_sponsor_contact,
            import_disclosure_card,
            generate_disclosure_card,
            resolve_peer_aliases,
            derive_prf_identity,
            generate_transit_keypair,
            process_graduation_ingest,
            activate_sovereign_identity,
            create_dependent_profile,
            export_dependent_leaf_bundle,
            get_dependent_provisioning_bundle,
            list_dependents,
            render_qr_code,
            revoke_dependent_profile,
            graduate_dependent_to_sovereign,
            import_graduated_dependent,
            list_roles,
            create_role_profile,
            list_businesses,
            create_business_profile,
            rotate_primary_persona,
            reveal_master_seed,
            get_vault_status,
            set_seed_backup_confirmed,
            pair_begin,
            pair_cancel,
            pair_process_offline_response,
            pair_import_mobile_delta,
            get_pairing_mesh_status,
            network::probe_socks5_proxy,
            pair_publish_manifest_sync,
            pair_export_manifest_sync_qr,
            pair_import_mobile_delta_uri,
            pair_seal_seed_for_device,
            pair_reauthorize_device,
            pair_confirm,
            pair_list_devices,
            pair_revoke_device,
            pair_remove_device,
            verify_fresh_credentials,
            broadcast_compromise_revocation,
            get_chat_session_credentials,
            omemo_publish_bundle,
            omemo_fetch_peer_bundle,
            omemo_list_devices,
            create_vault_backup,
            restore_vault_backup,
            revoke_all_sessions,
            write_binary_file,
            read_binary_file,
            list_local_blobs,
            delete_local_blob,
            get_local_blobs_count,
            get_sync_status,
            trigger_manual_sync,
            sync_own_author_events_now,
            create_encrypted_file_share,
            get_ecosystem_footprint,
            dispatch_nostr_event,
            create_ephemeral_burner_cmd,
            get_enclave_diagnostics,
            record_backup_timestamp,
            get_relay_mesh,
            add_mesh_relay,
            remove_mesh_relay,
            reset_mesh_relays,
            get_update_preferences,
            set_update_preferences,
            check_for_update_vetting,
            install_vetted_update,
            rollback_to_previous_binary,
            has_rollback_binary,
            get_active_profile,
            biometrics::verify_biometric_auth,
            certs::get_tls_status,
            certs::provision_local_ca,
            certs::revoke_local_ca,
            certs::refresh_tls_cert_bundle,
            set_enclave_locked,
            get_enclave_lock_status,
            enclave_lock,
            enclave_unlock,
            enclave_unlock_with_seed,
            wipe_and_regenerate_vault,
            get_enclave_status,
            revoke_contact_attestation,
        ]);

    builder
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                #[cfg(target_os = "macos")]
                {
                    let app_handle = window.app_handle();
                    let _ = app_handle.set_activation_policy(tauri::ActivationPolicy::Accessory);
                }
                api.prevent_close();
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app_handle, event| match event {
            RunEvent::WindowEvent {
                label,
                event: WindowEvent::CloseRequested { api, .. },
                ..
            } => {
                if label == "main" {
                    if let Some(window) = app_handle.get_webview_window("main") {
                        let _ = window.hide();
                    }
                    #[cfg(target_os = "macos")]
                    {
                        let _ = app_handle.set_activation_policy(tauri::ActivationPolicy::Accessory);
                    }
                    api.prevent_close();
                }
            }
            RunEvent::Exit => {
                // Explicitly zeroize in-memory root seed and clear grace session on exit.
                lock_enclave_from_handle(app_handle);
                let state = app_handle.state::<ServiceState>();
                let shutdown_signals = state.shutdown_signals.lock().unwrap();
                for (_, tx) in shutdown_signals.iter() {
                    let _ = tx.send(true);
                }
            }
            _ => {}
        });
}

// ---------- tests ----------

#[cfg(test)]
mod tests {
    use super::*;
    use std::env::temp_dir;

    fn create_test_state() -> ServiceState {
        let initial_services = HashMap::new();
        ServiceState {
            services: Mutex::new(initial_services),
            active_did: Mutex::new(None),
            shutdown_signals: Mutex::new(HashMap::new()),
            auto_start_settings: Mutex::new(HashMap::new()),
            enclave_locked: Arc::new(AtomicBool::new(false)),
            pairing_mesh_alive: Arc::new(AtomicBool::new(false)),
            secure_seed_buffer: Arc::new(Mutex::new(None)),
            last_unlocked_at: Arc::new(Mutex::new(None)),
            grace_session: Arc::new(Mutex::new(None)),
            biometric_verified_at: Arc::new(Mutex::new(None)),
            moderation_connections: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[test]
    fn test_toggle_service_start() {
        let state = create_test_state();
        let service_name = "TestService".to_string();
        let result = toggle_service_logic(service_name.clone(), "start".to_string(), &state);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), ServiceStatus::Running);
    }

    #[test]
    fn test_toggle_service_stop() {
        let state = create_test_state();
        let service_name = "TestService".to_string();
        let _ = toggle_service_logic(service_name.clone(), "start".to_string(), &state);
        let result = toggle_service_logic(service_name.clone(), "stop".to_string(), &state);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), ServiceStatus::Stopped);
    }

    #[test]
    fn test_sign_auth_challenge_logic() {
        let mut path = temp_dir();
        path.push("test_vault_sign_logic.json");

        let vault_store = vault::create_vault_at_path(&path).expect("Should create vault");
        let kp =
            vault::get_profile_keypair(&vault_store, "primary").expect("Should derive keypair");

        let challenge = "test-challenge-uuid-1234";
        let vp_json_str = sign_challenge_with_keypair(&kp.signing_key, &kp.did, challenge)
            .expect("Should sign successfully");
        let vp: serde_json::Value =
            serde_json::from_str(&vp_json_str).expect("Should be valid JSON");

        assert_eq!(vp["challenge"].as_str().unwrap(), challenge);
        assert_eq!(vp["holder"].as_str().unwrap(), kp.did);
        assert!(
            vp.get("proof").is_some(),
            "VP should contain a proof object"
        );

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_preferences_round_trip() {
        let mut path = temp_dir();
        path.push("test_preferences.json");

        let prefs = UserPreferences {
            active_profile_id: "test_profile".to_string(),
            default_signing_profile: "signing_profile".to_string(),
            auto_sign: true,
            last_active_tab: "keys".to_string(),
            active_sovereign_did: None,
            last_synced_at: 1756241000,
            seed_backup_confirmed: true,
            app_lock_enabled: true,
            inactivity_timeout_minutes: 5,
            signing_grace_period_minutes: 60,
            app_lock_pin_hash: Some("deadbeef".to_string()),
            app_lock_prf_hash: None,
            last_backup_at: 1700000000,
            relay_mesh: vec!["wss://custom.relay.io".to_string()],
            update_preferences: updater::UpdatePreferences {
                policy: updater::UpdatePolicy::Locked,
                release_channel: "beta".to_string(),
                custom_manifest_url: Some("https://custom.updates.iyou.me".to_string()),
                last_checked_at: Some(1700000000),
                ignored_version: Some("0.2.1".to_string()),
            },
            age_gate: None,
            mutual_contacts_only_dm: false,
            restricted_feed_indexing: false,
            public_persona_broadcast: true,
            invite_min_contacts: 3,
            enclave_lock_mode: "passphrase_only".to_string(),
            simple_mode: false,
            appearance: "obsidian".to_string(),
            custom_origin: Some("https://satellite.example.org".to_string()),
            allow_localhost_dev_origins: false,
            ota_cert_bundle_url: None,
            custom_relay_url: None,
            last_author_mirror_at: Some(1760000000),
            tor_mode: "disabled".to_string(),
            custom_socks_endpoint: Some("127.0.0.1:9050".to_string()),
            route_all_outbound: false,
        };

        let json = serde_json::to_string(&prefs).expect("Should serialize");
        std::fs::write(&path, &json).expect("Should write");

        let loaded_json = std::fs::read_to_string(&path).expect("Should read");
        let loaded: UserPreferences =
            serde_json::from_str(&loaded_json).expect("Should deserialize");

        assert_eq!(loaded.active_profile_id, "test_profile");
        assert_eq!(loaded.default_signing_profile, "signing_profile");
        assert!(loaded.auto_sign);
        assert_eq!(loaded.last_active_tab, "keys");
        assert_eq!(loaded.last_synced_at, 1756241000);
        assert!(loaded.seed_backup_confirmed);
        assert!(loaded.app_lock_enabled);
        assert_eq!(loaded.inactivity_timeout_minutes, 5);
        assert_eq!(loaded.signing_grace_period_minutes, 60);
        assert_eq!(loaded.app_lock_pin_hash.as_deref(), Some("deadbeef"));
        assert_eq!(loaded.last_backup_at, 1700000000);
        assert_eq!(loaded.relay_mesh, vec!["wss://custom.relay.io"]);
        assert_eq!(loaded.update_preferences.policy, updater::UpdatePolicy::Locked);
        assert_eq!(loaded.update_preferences.release_channel, "beta");

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_preferences_defaults() {
        let prefs = UserPreferences::default();
        assert_eq!(prefs.active_profile_id, "primary");
        assert_eq!(prefs.default_signing_profile, "primary");
        assert!(!prefs.auto_sign);
        assert_eq!(prefs.last_active_tab, "services");
        assert_eq!(prefs.last_synced_at, 0);
        assert!(!prefs.seed_backup_confirmed);
        assert!(!prefs.app_lock_enabled);
        assert_eq!(prefs.inactivity_timeout_minutes, 15);
        assert_eq!(prefs.signing_grace_period_minutes, 0);
        assert!(prefs.app_lock_pin_hash.is_none());
        assert!(prefs.app_lock_prf_hash.is_none());
        assert_eq!(prefs.last_backup_at, 0);
        assert_eq!(prefs.relay_mesh.len(), 2);
        assert!(prefs.relay_mesh.contains(&"ws://127.0.0.1:9003".to_string()));
        assert!(prefs.relay_mesh.contains(&"wss://relay.iyou.me".to_string()));
    }

    #[test]
    fn test_set_active_profile_validation() {
        let mut path = temp_dir();
        path.push("test_vault_profile_switch.json");

        let mut vault_store = vault::create_vault_at_path(&path).expect("Should create vault");
        let profile = vault::add_profile(
            &mut vault_store,
            "test_profile".to_string(),
            "Test Profile".to_string(),
        )
        .expect("Should add profile");

        // Test activating the newly added persona
        let activated = vault::activate_persona(&mut vault_store, &profile.profile_id)
            .expect("Should activate persona");
        assert!(activated.active);
        assert_eq!(activated.profile_id, "test_profile");

        // Verify anchor cannot be activated
        let anchor_err = vault::activate_persona(&mut vault_store, vault::ANCHOR_PROFILE_ID);
        assert!(anchor_err.is_err(), "Anchor cannot be activated");

        // Verify public_persona resolves to the active profile
        let pub_p = vault_store.public_persona().expect("Should resolve public persona");
        assert_eq!(pub_p.profile_id, "test_profile");

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_profile_removal_fallback() {
        let mut path = temp_dir();
        path.push("test_vault_profile_remove.json");

        let mut vault_store = vault::create_vault_at_path(&path).expect("Should create vault");
        let profile = vault::add_profile(
            &mut vault_store,
            "temp_profile".to_string(),
            "Temp Profile".to_string(),
        )
        .expect("Should add profile");

        // Verify profile was added
        assert_eq!(vault_store.profiles.len(), 3);

        // Remove the profile
        vault::remove_profile(&mut vault_store, &profile.profile_id)
            .expect("Should remove profile");

        // Verify profile was removed
        assert_eq!(vault_store.profiles.len(), 2);
        assert_eq!(vault_store.profiles[0].profile_id, vault::ANCHOR_PROFILE_ID);
        assert_eq!(
            vault_store.profiles[1].profile_id,
            vault::DEFAULT_PERSONA_PROFILE_ID
        );

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_enclave_lock_gate_error_shape() {
        let err = enclave_locked_error();
        assert_eq!(err["type"], "error");
        assert_eq!(err["code"], "ERR_ENCLAVE_LOCKED");
        assert_eq!(
            err["message"],
            "Enclave is locked. Unlock iyou_home to authorize signing."
        );
    }

    #[test]
    fn test_enclave_lock_flag_set_and_read() {
        let state = create_test_state();
        assert!(!state.enclave_locked.load(Ordering::SeqCst));
        state.enclave_locked.store(true, Ordering::SeqCst);
        assert!(state.enclave_locked.load(Ordering::SeqCst));
        state.enclave_locked.store(false, Ordering::SeqCst);
        assert!(!state.enclave_locked.load(Ordering::SeqCst));
    }

    #[test]
    fn test_ecosystem_footprint_structure() {
        let footprint = EcosystemFootprint {
            social_notes_count: 42,
            governance_ballots_count: 5,
            evidence_records_count: 12,
            kinship_entries_count: 3,
            media_blobs_count: 7,
            media_storage_bytes: 1048576,
            registered_ledgers_count: 6,
            safe_beacons_count: 4,
            talk_rooms_count: 2,
            clar_entries_count: 8,
            draw_manifests_count: 1,
            ride_ledger_count: 0,
            stay_manifests_count: 3,
            farm_ledger_count: 9,
            blog_posts_count: 14,
        };

        let json = serde_json::to_string(&footprint).expect("Should serialize");
        let parsed: EcosystemFootprint = serde_json::from_str(&json).expect("Should deserialize");
        assert_eq!(parsed.social_notes_count, 42);
        assert_eq!(parsed.media_storage_bytes, 1048576);
        assert_eq!(parsed.registered_ledgers_count, 6);
        assert_eq!(parsed.safe_beacons_count, 4);
        assert_eq!(parsed.talk_rooms_count, 2);
        assert_eq!(parsed.clar_entries_count, 8);
        assert_eq!(parsed.blog_posts_count, 14);
    }

    #[tokio::test]
    async fn test_reconcile_handles_skips_level0_and_hydrates_collision_handle() {
        use axum::extract::{Path as AxumPath, State as AxumState};
        use axum::http::StatusCode;
        use axum::routing::get;
        use axum::Router;
        use std::sync::{Arc, Mutex};

        let queried_dids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let queried_for_handler = queried_dids.clone();

        let anchor_did = "did:key:z6Mkanchor0000000000000000000000000000";
        let primary_did = "did:key:z6Mkprimary111111111111111111111111111";
        let burner_did = "did:key:z6Mkburner2222222222222222222222222222";

        let app = Router::new()
            .route(
                "/api/deck/by-did/:did/",
                get(
                    |AxumPath(did): AxumPath<String>,
                     AxumState(seen): AxumState<Arc<Mutex<Vec<String>>>>| async move {
                        seen.lock().unwrap().push(did.clone());
                        if did == "did:key:z6Mkprimary111111111111111111111111111" {
                            (
                                StatusCode::OK,
                                serde_json::json!({
                                    "did": did,
                                    "handle": "DCByers13[1]",
                                    "display_name": "Dan Byers"
                                })
                                .to_string(),
                            )
                        } else if did == "did:key:z6Mkburner2222222222222222222222222222" {
                            (
                                StatusCode::OK,
                                serde_json::json!({
                                    "did": did,
                                    "handle": "@field_burner[2]"
                                })
                                .to_string(),
                            )
                        } else {
                            (StatusCode::NOT_FOUND, "{}".to_string())
                        }
                    },
                ),
            )
            .with_state(queried_for_handler);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock registrar");
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base_url = format!("http://127.0.0.1:{}", addr.port());
        std::env::set_var("IYOU_LINK_BASE_URL", &base_url);
        assert_eq!(resolve_iyou_link_base_url(), base_url);

        let root_seed = [0x55u8; 32];
        let mut mock_vault = vault::VaultStore {
            root_seed_base58: bs58::encode(root_seed).into_string(),
            profiles: vec![
                vault::Profile {
                    profile_id: vault::ANCHOR_PROFILE_ID.to_string(),
                    profile_name: "Master Root Anchor".to_string(),
                    derivation_index: 0,
                    did: anchor_did.to_string(),
                    credentials: vec![],
                    nostr_pubkey_hex: "00".repeat(32),
                    level: 0,
                    is_system_reserved: true,
                    active: false,
                    imported_seed_b58: None,
                    imported_nostr_sk_hex: None,
                    handle: None,
                    display_name: None,
                    avatar_url: None,
                    banner_url: None,
                    bio: None,
                    nip05: None,
                    linked_credential_ids: vec![],
                },
                vault::Profile {
                    profile_id: vault::DEFAULT_PERSONA_PROFILE_ID.to_string(),
                    profile_name: "Primary Persona".to_string(),
                    derivation_index: 1,
                    did: primary_did.to_string(),
                    credentials: vec![],
                    nostr_pubkey_hex: "11".repeat(32),
                    level: 1,
                    is_system_reserved: false,
                    active: true,
                    imported_seed_b58: None,
                    imported_nostr_sk_hex: None,
                    handle: None,
                    display_name: None,
                    avatar_url: None,
                    banner_url: None,
                    bio: None,
                    nip05: None,
                    linked_credential_ids: vec![],
                },
                vault::Profile {
                    profile_id: "burner_2".to_string(),
                    profile_name: "Field Burner".to_string(),
                    derivation_index: 2,
                    did: burner_did.to_string(),
                    credentials: vec![],
                    nostr_pubkey_hex: "22".repeat(32),
                    level: 2,
                    is_system_reserved: false,
                    active: false,
                    imported_seed_b58: None,
                    imported_nostr_sk_hex: None,
                    handle: None,
                    display_name: None,
                    avatar_url: None,
                    banner_url: None,
                    bio: None,
                    nip05: None,
                    linked_credential_ids: vec![],
                },
            ],
            sovereign_identities: vec![],
            dependents: vec![],
            roles: vec![],
            businesses: vec![],
            child_pods: vec![],
        };

        let (checked, updated) =
            reconcile_vault_handles_with_base_url(&mut mock_vault, &resolve_iyou_link_base_url())
                .await;

        std::env::remove_var("IYOU_LINK_BASE_URL");
        server_handle.abort();

        // Only non-L0 profiles checked (L1 + L2)
        assert_eq!(checked, 2);
        assert_eq!(updated.len(), 2);

        // Level 0 Anchor DID MUST NEVER have been queried
        let seen = queried_dids.lock().unwrap();
        assert!(!seen.iter().any(|d| d == anchor_did));
        assert!(seen.iter().any(|d| d == primary_did));
        assert!(seen.iter().any(|d| d == burner_did));

        // Persist to temp vault.json and verify round-trip hydration
        let path = std::env::temp_dir().join(format!(
            "iyou_reconcile_test_{}.json",
            uuid::Uuid::new_v4()
        ));
        vault::save_vault_inner(&path, &mock_vault).expect("atomic vault save");
        let reloaded = vault::load_vault_from_path(&path).expect("vault reload");
        let _ = std::fs::remove_file(&path);

        let anchor = reloaded.get_profile_by_id(vault::ANCHOR_PROFILE_ID).unwrap();
        assert_eq!(anchor.handle, None);
        assert_eq!(anchor.nip05, None);

        let primary = reloaded
            .get_profile_by_id(vault::DEFAULT_PERSONA_PROFILE_ID)
            .unwrap();
        assert_eq!(primary.handle.as_deref(), Some("dcbyers13[1]"));
        assert_eq!(primary.nip05.as_deref(), Some("dcbyers13_1@iyou.me"));

        let burner = reloaded.get_profile_by_id("burner_2").unwrap();
        assert_eq!(burner.handle.as_deref(), Some("field_burner[2]"));
        assert_eq!(burner.nip05.as_deref(), Some("field_burner_2@iyou.me"));
    }

    fn build_signed_claim_test_vault() -> vault::VaultStore {
        let seed = [0x42u8; 32];
        let root_seed_b58 = bs58::encode(seed).into_string();
        let make_profile = |id: &str, name: &str, idx: u32, lvl: u8, sys: bool, act: bool| {
            let kp = vault::derive_deterministic_keypair(&seed, idx);
            let nostr_pk = vault::derive_secp256k1_pubkey_hex(&seed, idx);
            vault::Profile {
                profile_id: id.to_string(),
                profile_name: name.to_string(),
                derivation_index: idx,
                did: kp.did,
                credentials: vec![],
                nostr_pubkey_hex: nostr_pk,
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
        vault::VaultStore {
            root_seed_base58: root_seed_b58,
            profiles: vec![
                make_profile(vault::ANCHOR_PROFILE_ID, "Master Root Anchor", 0, 0, true, false),
                make_profile(
                    vault::DEFAULT_PERSONA_PROFILE_ID,
                    "Primary Persona",
                    1,
                    1,
                    false,
                    true,
                ),
                make_profile("burner_2", "Field Burner", 2, 2, false, false),
            ],
            sovereign_identities: vec![],
            dependents: vec![],
            roles: vec![],
            businesses: vec![],
            child_pods: vec![],
        }
    }

    #[test]
    fn test_sign_and_verify_handle_claim_signature() {
        let vault = build_signed_claim_test_vault();

        // L1 bare handle
        let signed_l1 = sign_handle_claim_in_vault(&vault, "primary", "  @DCByers13 ")
            .expect("L1 claim sign must succeed");
        assert_eq!(signed_l1.handle, "dcbyers13");
        assert_eq!(signed_l1.nip05, "dcbyers13@iyou.me");
        assert_eq!(signed_l1.claim_signature.len(), 128);
        assert!(signed_l1
            .claim_signature
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(verify_handle_claim_signature(
            &signed_l1.did,
            &signed_l1.handle,
            &signed_l1.nip05,
            &signed_l1.claim_signature
        ));

        // L2 [N] collision handle
        let signed_l2 = sign_handle_claim_in_vault(&vault, "burner_2", "@Alice_Dev[2]")
            .expect("L2 claim sign must succeed");
        assert_eq!(signed_l2.handle, "alice_dev[2]");
        assert_eq!(signed_l2.nip05, "alice_dev_2@iyou.me");
        assert!(verify_handle_claim_signature(
            &signed_l2.did,
            &signed_l2.handle,
            &signed_l2.nip05,
            &signed_l2.claim_signature
        ));

        // Tampered fields or wrong DID must fail closed
        assert!(!verify_handle_claim_signature(
            &signed_l1.did,
            "evil_handle",
            "evil_handle@iyou.me",
            &signed_l1.claim_signature
        ));
        assert!(!verify_handle_claim_signature(
            &signed_l2.did,
            &signed_l1.handle,
            &signed_l1.nip05,
            &signed_l1.claim_signature
        ));
        assert!(!verify_handle_claim_signature(
            &signed_l1.did,
            &signed_l1.handle,
            &signed_l1.nip05,
            "not-a-valid-hex-sig"
        ));

        // Level 0 Anchor must fail closed with ERR_AIR_GAP_VIOLATION
        let anchor_err = sign_handle_claim_in_vault(&vault, vault::ANCHOR_PROFILE_ID, "anchor_name")
            .unwrap_err();
        assert!(anchor_err.contains("ERR_AIR_GAP_VIOLATION"));
    }

    #[tokio::test]
    async fn test_reconcile_valid_claim_signature_overwrites_existing_handle() {
        use axum::{extract::Path as AxumPath, http::StatusCode, routing::get, Json, Router};

        let mut mock_vault = build_signed_claim_test_vault();
        // Pre-populate L1 with an existing local handle.
        vault::update_profile_metadata(
            &mut mock_vault,
            vault::DEFAULT_PERSONA_PROFILE_ID,
            Some("old_handle".to_string()),
            None,
            None,
            None,
            None,
        )
        .expect("seed existing L1 handle");

        let signed = sign_handle_claim_in_vault(&mock_vault, "primary", "new_handle[1]")
            .expect("sign valid claim");
        let expected_did = signed.did.clone();
        let valid_sig = signed.claim_signature.clone();

        let app = Router::new().route(
            "/api/deck/by-did/:did/",
            get(move |AxumPath(did): AxumPath<String>| {
                let expected_did = expected_did.clone();
                let valid_sig = valid_sig.clone();
                async move {
                    if did == expected_did {
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "did": did,
                                "handle": "new_handle[1]",
                                "nip05": "new_handle_1@iyou.me",
                                "claim_signature": valid_sig,
                            })),
                        )
                    } else {
                        (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "not found" })))
                    }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base_url = format!("http://127.0.0.1:{}", addr.port());
        let (checked, updated) =
            reconcile_vault_handles_with_base_url(&mut mock_vault, &base_url).await;
        server.abort();

        assert_eq!(checked, 2);
        assert_eq!(updated.len(), 1);

        let primary = mock_vault
            .get_profile_by_id(vault::DEFAULT_PERSONA_PROFILE_ID)
            .unwrap();
        assert_eq!(primary.handle.as_deref(), Some("new_handle[1]"));
        assert_eq!(primary.nip05.as_deref(), Some("new_handle_1@iyou.me"));
    }

    #[tokio::test]
    async fn test_reconcile_forged_claim_signature_rejected_fail_closed() {
        use axum::{extract::Path as AxumPath, http::StatusCode, routing::get, Json, Router};

        let mut mock_vault = build_signed_claim_test_vault();
        vault::update_profile_metadata(
            &mut mock_vault,
            vault::DEFAULT_PERSONA_PROFILE_ID,
            Some("trusted_local".to_string()),
            None,
            None,
            None,
            None,
        )
        .expect("seed existing L1 handle");

        let primary_did = mock_vault
            .get_profile_by_id(vault::DEFAULT_PERSONA_PROFILE_ID)
            .unwrap()
            .did
            .clone();
        let burner_did = mock_vault.get_profile_by_id("burner_2").unwrap().did.clone();

        // Forge L1 with a valid signature from the wrong key (burner_2),
        // and forge burner_2 with a corrupted hex signature.
        let wrong_key_sig = sign_handle_claim_in_vault(&mock_vault, "burner_2", "hijacked_l1")
            .unwrap()
            .claim_signature;
        let corrupted_sig = "ff".repeat(64);

        let app = Router::new().route(
            "/api/deck/by-did/:did/",
            get(move |AxumPath(did): AxumPath<String>| {
                let primary_did = primary_did.clone();
                let burner_did = burner_did.clone();
                let wrong_key_sig = wrong_key_sig.clone();
                let corrupted_sig = corrupted_sig.clone();
                async move {
                    if did == primary_did {
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "did": did,
                                "handle": "hijacked_l1",
                                "claim_signature": wrong_key_sig,
                            })),
                        )
                    } else if did == burner_did {
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "did": did,
                                "handle": "forged_burner",
                                "claim_signature": corrupted_sig,
                            })),
                        )
                    } else {
                        (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "not found" })))
                    }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base_url = format!("http://127.0.0.1:{}", addr.port());
        let (checked, updated) =
            reconcile_vault_handles_with_base_url(&mut mock_vault, &base_url).await;
        server.abort();

        assert_eq!(checked, 2);
        assert!(updated.is_empty(), "Forged signatures must never mutate vault");

        let primary = mock_vault
            .get_profile_by_id(vault::DEFAULT_PERSONA_PROFILE_ID)
            .unwrap();
        assert_eq!(primary.handle.as_deref(), Some("trusted_local"));
        assert_eq!(primary.nip05.as_deref(), Some("trusted_local@iyou.me"));

        let burner = mock_vault.get_profile_by_id("burner_2").unwrap();
        assert_eq!(burner.handle, None);
        assert_eq!(burner.nip05, None);
    }

    #[tokio::test]
    async fn test_reconcile_unsigned_change_blocks_overwrite_but_hydrates_unset_handle() {
        use axum::{extract::Path as AxumPath, http::StatusCode, routing::get, Json, Router};

        let mut mock_vault = build_signed_claim_test_vault();
        // L1 already has a local handle; L2 (burner_2) is still unset (None).
        vault::update_profile_metadata(
            &mut mock_vault,
            vault::DEFAULT_PERSONA_PROFILE_ID,
            Some("local_owner".to_string()),
            None,
            None,
            None,
            None,
        )
        .expect("seed existing L1 handle");

        let primary_did = mock_vault
            .get_profile_by_id(vault::DEFAULT_PERSONA_PROFILE_ID)
            .unwrap()
            .did
            .clone();
        let burner_did = mock_vault.get_profile_by_id("burner_2").unwrap().did.clone();

        let app = Router::new().route(
            "/api/deck/by-did/:did/",
            get(move |AxumPath(did): AxumPath<String>| {
                let primary_did = primary_did.clone();
                let burner_did = burner_did.clone();
                async move {
                    if did == primary_did {
                        // Unsigned DB mutation attempting to overwrite existing local handle
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "did": did,
                                "handle": "rogue_db_mutation",
                                "claim_signature": serde_json::Value::Null,
                            })),
                        )
                    } else if did == burner_did {
                        // Unsigned legacy web handle hydrating an unset (None) local handle
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "did": did,
                                "handle": "fresh_burner[2]",
                                "claim_signature": serde_json::Value::Null,
                            })),
                        )
                    } else {
                        (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "not found" })))
                    }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base_url = format!("http://127.0.0.1:{}", addr.port());
        let (checked, updated) =
            reconcile_vault_handles_with_base_url(&mut mock_vault, &base_url).await;
        server.abort();

        assert_eq!(checked, 2);
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0].profile_id, "burner_2");

        // L1 existing handle MUST be preserved against unsigned overwrite
        let primary = mock_vault
            .get_profile_by_id(vault::DEFAULT_PERSONA_PROFILE_ID)
            .unwrap();
        assert_eq!(primary.handle.as_deref(), Some("local_owner"));
        assert_eq!(primary.nip05.as_deref(), Some("local_owner@iyou.me"));

        // L2 unset handle MUST hydrate cleanly
        let burner = mock_vault.get_profile_by_id("burner_2").unwrap();
        assert_eq!(burner.handle.as_deref(), Some("fresh_burner[2]"));
        assert_eq!(burner.nip05.as_deref(), Some("fresh_burner_2@iyou.me"));
    }

    #[test]
    fn test_ws_credential_presentation_includes_linked_l1_credential_on_l2_burner() {
        let mut mock_vault = build_signed_claim_test_vault();
        let primary_did = mock_vault
            .get_profile_by_id(vault::DEFAULT_PERSONA_PROFILE_ID)
            .unwrap()
            .did
            .clone();
        let burner_profile = mock_vault.get_profile_by_id("burner_2").unwrap().clone();
        let root_seed = bs58::decode(&mock_vault.root_seed_base58)
            .into_vec()
            .expect("decode root seed");
        let burner_kp =
            vault::derive_deterministic_keypair(&root_seed, burner_profile.derivation_index);
        assert_eq!(burner_kp.did, burner_profile.did);

        let vc_id = "urn:uuid:vc-email-l1-linked";
        let vc_payload = serde_json::json!({
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "id": vc_id,
            "type": ["VerifiableCredential", "EmailOwnershipCredential"],
            "issuer": "did:key:z6MkIssuerTest",
            "issuanceDate": "2026-01-01T00:00:00Z",
            "expirationDate": "2099-01-01T00:00:00Z",
            "credentialSubject": {
                "id": primary_did,
                "email": "member@iyou.me"
            }
        });

        let vc = vault::VaultCredential {
            vc_id: vc_id.to_string(),
            issuer_did: "did:key:z6MkIssuerTest".to_string(),
            subject_did: primary_did,
            credential_type: "EmailOwnershipCredential".to_string(),
            fidelity_score: Some(0.95),
            expiration_date: Some("2099-01-01T00:00:00Z".to_string()),
            raw_payload: vc_payload.to_string(),
        };

        // Store the VC strictly on L1 (`primary`), not directly on `burner_2`.
        mock_vault
            .profiles
            .iter_mut()
            .find(|p| p.profile_id == vault::DEFAULT_PERSONA_PROFILE_ID)
            .unwrap()
            .credentials
            .push(vc);

        // Before linking, L2 burner must report `no_matching_credential`.
        let before = build_ws_credential_presentation_response(
            &mock_vault,
            Some("burner_2"),
            "EmailOwnershipCredential",
            "chal-linked-l2-test",
            &burner_kp.signing_key,
            &burner_profile.did,
        )
        .expect("presentation check before link");
        assert_eq!(before["status"], "error");
        assert_eq!(before["reason"], "no_matching_credential");

        // Link the L1 VC to the L2 burner via `linked_credential_ids`.
        mock_vault
            .link_credential_to_profile("burner_2", vc_id)
            .expect("link L1 VC to L2 burner");

        // Presentation targeting the L2 burner must now find and sign the linked VC.
        let after = build_ws_credential_presentation_response(
            &mock_vault,
            Some("burner_2"),
            "EmailOwnershipCredential",
            "chal-linked-l2-test",
            &burner_kp.signing_key,
            &burner_profile.did,
        )
        .expect("presentation check after link");

        assert_eq!(after["type"], "POLY_CREDENTIAL_PRESENTATION");
        assert_eq!(after["challenge"], "chal-linked-l2-test");
        assert!(
            after["vp"].to_string().contains(vc_id),
            "signed VP should wrap the linked L1 credential: {}",
            after["vp"]
        );
    }

    #[test]
    fn test_wipe_and_regenerate_vault_rejects_locked_and_leaves_uninitialized_when_unlocked() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "iyou_wipe_test_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp enclave dir");

        // Seed an existing vault, auxiliary enclave files, and preferences.
        let vault_path = tmp_dir.join("vault.json");
        let initial_vault =
            vault::load_or_bootstrap_vault_at_path(&vault_path)
                .expect("bootstrap initial vault");
        let old_primary_did = initial_vault
            .public_persona()
            .expect("initial primary")
            .did
            .clone();

        std::fs::write(tmp_dir.join("contacts.json"), b"{\"contacts\":[]}").unwrap();
        std::fs::write(tmp_dir.join("paired_devices.json"), b"[]").unwrap();
        std::fs::write(tmp_dir.join("pairing.json"), b"{\"devices\":[]}").unwrap();
        std::fs::write(tmp_dir.join("persona_cache.json"), b"[]").unwrap();

        let mut prefs = UserPreferences::default();
        prefs.appearance = "daylight".to_string();
        prefs.simple_mode = true;
        prefs.app_lock_enabled = true;
        prefs.app_lock_pin_hash = Some("abc123pinhash".to_string());
        prefs.app_lock_prf_hash = Some("native_biometrics_enrolled".to_string());
        prefs.seed_backup_confirmed = true;
        std::fs::write(
            tmp_dir.join("preferences.json"),
            serde_json::to_string(&prefs).unwrap(),
        )
        .unwrap();

        // 1. Fail closed when enclave is locked.
        let locked_err = wipe_and_regenerate_vault_at_dir(&tmp_dir, true).unwrap_err();
        assert!(
            locked_err.contains("ERR_ENCLAVE_LOCKED"),
            "expected ERR_ENCLAVE_LOCKED, got: {}",
            locked_err
        );
        assert!(vault_path.exists());
        assert!(tmp_dir.join("contacts.json").exists());
        let still_old =
            vault::load_vault_from_path(&vault_path).expect("vault untouched");
        assert_eq!(
            still_old.public_persona().unwrap().did,
            old_primary_did
        );

        // 2. Factory wipe when unlocked leaves vault Uninitialized (no auto-bootstrap).
        let reset_prefs =
            wipe_and_regenerate_vault_at_dir(&tmp_dir, false).expect("wipe should succeed");

        assert!(!vault_path.exists(), "vault.json must remain absent after factory wipe");
        assert_eq!(
            vault::vault_status_at_path(&vault_path),
            vault::VaultStatus::Uninitialized,
            "vault_status must transition to Uninitialized after factory wipe"
        );
        assert!(!tmp_dir.join("contacts.json").exists());
        assert!(!tmp_dir.join("paired_devices.json").exists());
        assert!(!tmp_dir.join("pairing.json").exists());
        assert!(!tmp_dir.join("persona_cache.json").exists());

        // Lock & onboarding flags cleared; appearance & simple_mode preserved.
        assert!(!reset_prefs.app_lock_enabled);
        assert!(reset_prefs.app_lock_pin_hash.is_none());
        assert!(reset_prefs.app_lock_prf_hash.is_none());
        assert!(!reset_prefs.seed_backup_confirmed);
        assert_eq!(reset_prefs.appearance, "daylight");
        assert!(reset_prefs.simple_mode);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_clamp_zoom_level_bounds_and_steps() {
        assert_eq!(clamp_zoom_level(1.0), 1.0);
        assert_eq!(clamp_zoom_level(1.1), 1.1);
        assert_eq!(clamp_zoom_level(0.9), 0.9);
        assert_eq!(clamp_zoom_level(2.5), 2.0);
        assert_eq!(clamp_zoom_level(0.1), 0.75);
        assert_eq!(clamp_zoom_level(3.33), 2.0);
    }

    #[test]
    fn test_enclave_unlock_with_seed_verifies_matching_and_rejects_wrong_seed() {
        let mock_vault = build_signed_claim_test_vault();
        let expected_seed = vault::decode_root_seed(&mock_vault).expect("decode seed");
        let expected_hex = hex::encode(&expected_seed);

        // Matching Base58 seed unlocks cleanly
        let ok_b58 = verify_seed_against_vault(&mock_vault, &mock_vault.root_seed_base58)
            .expect("matching base58 seed must pass");
        assert_eq!(ok_b58.as_slice(), expected_seed.as_slice());

        // Matching hex seed unlocks cleanly
        let ok_hex = verify_seed_against_vault(&mock_vault, &expected_hex)
            .expect("matching hex seed must pass");
        assert_eq!(ok_hex.as_slice(), expected_seed.as_slice());

        // Wrong valid 32-byte seed fails closed
        let wrong_hex = hex::encode([0x99u8; 32]);
        let wrong_err = verify_seed_against_vault(&mock_vault, &wrong_hex).unwrap_err();
        assert!(
            wrong_err.contains("does not match"),
            "expected mismatch error, got: {}",
            wrong_err
        );

        // Empty or malformed input fails closed
        assert!(verify_seed_against_vault(&mock_vault, "").is_err());
        assert!(verify_seed_against_vault(&mock_vault, "not-a-valid-seed").is_err());
    }

    #[test]
    fn test_sign_event_in_vault_blocks_level0_anchor_and_enforces_profile_pubkey_binding() {
        let mock_vault = build_signed_claim_test_vault();
        let anchor = mock_vault
            .profiles
            .iter()
            .find(|p| p.is_anchor() || p.level == 0)
            .expect("anchor profile");
        let primary = mock_vault
            .get_profile_by_id(vault::DEFAULT_PERSONA_PROFILE_ID)
            .expect("primary profile");
        let burner = mock_vault
            .get_profile_by_id("burner_2")
            .expect("burner profile");

        // 1. Direct Anchor profile_id must fail closed with ERR_AIR_GAP_VIOLATION
        let mut ev_anchor_id = serde_json::json!({
            "kind": 1,
            "pubkey": anchor.nostr_pubkey_hex,
            "created_at": 1750000000,
            "tags": [],
            "content": "attempt anchor signing"
        });
        let err1 = sign_event_in_vault_for_profile(&mock_vault, &mut ev_anchor_id, Some("anchor"))
            .unwrap_err();
        assert!(err1.contains("ERR_AIR_GAP_VIOLATION"), "got: {}", err1);

        // 2. Omitted profile_id with Anchor pubkey in event must STILL fail closed with ERR_AIR_GAP_VIOLATION
        let mut ev_anchor_pk = serde_json::json!({
            "kind": 1,
            "pubkey": anchor.nostr_pubkey_hex,
            "created_at": 1750000000,
            "tags": [],
            "content": "attempt anchor signing via pubkey scan"
        });
        let err2 = sign_event_in_vault_for_profile(&mock_vault, &mut ev_anchor_pk, None)
            .unwrap_err();
        assert!(err2.contains("ERR_AIR_GAP_VIOLATION"), "got: {}", err2);

        // 3. Spoofed profile_id = "primary" with Anchor pubkey must fail closed with ERR_PROFILE_PUBKEY_MISMATCH
        let mut ev_spoof = serde_json::json!({
            "kind": 1,
            "pubkey": anchor.nostr_pubkey_hex,
            "created_at": 1750000000,
            "tags": [],
            "content": "spoofed primary id with anchor pubkey"
        });
        let err3 = sign_event_in_vault_for_profile(&mock_vault, &mut ev_spoof, Some("primary"))
            .unwrap_err();
        assert!(err3.contains("ERR_PROFILE_PUBKEY_MISMATCH"), "got: {}", err3);

        // 4. Mismatched L1 profile_id with L2 burner pubkey must fail closed
        let mut ev_cross = serde_json::json!({
            "kind": 1,
            "pubkey": burner.nostr_pubkey_hex,
            "created_at": 1750000000,
            "tags": [],
            "content": "cross persona pubkey mismatch"
        });
        let err4 = sign_event_in_vault_for_profile(&mock_vault, &mut ev_cross, Some("primary"))
            .unwrap_err();
        assert!(err4.contains("ERR_PROFILE_PUBKEY_MISMATCH"), "got: {}", err4);

        // 5. Valid L1 Primary profile_id + matching pubkey succeeds and populates id + sig
        let mut ev_ok = serde_json::json!({
            "kind": 1,
            "pubkey": primary.nostr_pubkey_hex,
            "created_at": 1750000000,
            "tags": [],
            "content": "legitimate primary note"
        });
        let id_hex = sign_event_in_vault_for_profile(&mock_vault, &mut ev_ok, Some("primary"))
            .expect("matching L1 event must sign");
        assert_eq!(id_hex.len(), 64);
        assert_eq!(ev_ok["id"].as_str(), Some(id_hex.as_str()));
        assert_eq!(ev_ok["sig"].as_str().map(str::len), Some(128));
    }

    #[test]
    fn test_verify_pin_fails_closed_when_pin_hash_unset() {
        // Missing stored PIN hash must ALWAYS reject arbitrary non-empty strings
        assert!(verify_pin_against_stored_hash(None, Some("123456")).is_err());
        assert!(verify_pin_against_stored_hash(Some(""), Some("123456")).is_err());
        assert!(verify_pin_against_stored_hash(Some("   "), Some("123456")).is_err());

        // Stored SHA-256 hash matches exact PIN and rejects wrong/empty PIN
        let mut hasher = Sha256::new();
        hasher.update(b"654321");
        let pin_hash = hex::encode(hasher.finalize());

        assert!(verify_pin_against_stored_hash(Some(&pin_hash), Some("654321")).is_ok());
        assert!(verify_pin_against_stored_hash(Some(&pin_hash), Some("123456")).is_err());
        assert!(verify_pin_against_stored_hash(Some(&pin_hash), Some("")).is_err());
        assert!(verify_pin_against_stored_hash(Some(&pin_hash), None).is_err());
    }

    #[test]
    fn test_security_preferences_changed_and_single_use_biometric_proof() {
        let base = UserPreferences::default();

        // Cosmetic change does NOT trigger fresh-auth requirement
        let mut cosmetic = base.clone();
        cosmetic.appearance = "daylight".to_string();
        cosmetic.simple_mode = true;
        assert!(!security_preferences_changed(&base, &cosmetic));

        // Security-sensitive fields DO trigger fresh-auth requirement
        let mut lock_toggle = base.clone();
        lock_toggle.app_lock_enabled = true;
        assert!(security_preferences_changed(&base, &lock_toggle));

        let mut mode_change = base.clone();
        mode_change.enclave_lock_mode = "passphrase_only".to_string();
        assert!(security_preferences_changed(&base, &mode_change));

        let mut grace_change = base.clone();
        grace_change.signing_grace_period_minutes = 30;
        assert!(security_preferences_changed(&base, &grace_change));

        let mut origin_change = base.clone();
        origin_change.custom_origin = Some("https://satellite.example.org".to_string());
        assert!(security_preferences_changed(&base, &origin_change));

        // Tor / SOCKS5 outbound proxy settings are network-security-sensitive
        let mut tor_change = base.clone();
        tor_change.tor_mode = "auto".to_string();
        assert!(security_preferences_changed(&base, &tor_change));

        let mut endpoint_change = base.clone();
        endpoint_change.custom_socks_endpoint = Some("127.0.0.1:9150".to_string());
        assert!(security_preferences_changed(&base, &endpoint_change));

        let mut route_all_change = base.clone();
        route_all_change.route_all_outbound = true;
        assert!(security_preferences_changed(&base, &route_all_change));

        // Rust-internal biometric proof is single-use and cleared on lock
        let state = create_test_state();
        assert!(!state.consume_biometric_proof(std::time::Duration::from_secs(60)));
        state.record_biometric_proof();
        assert!(state.consume_biometric_proof(std::time::Duration::from_secs(60)));
        assert!(!state.consume_biometric_proof(std::time::Duration::from_secs(60)));
        state.record_biometric_proof();
        state.clear_biometric_proof();
        assert!(!state.consume_biometric_proof(std::time::Duration::from_secs(60)));
    }

    #[test]
    fn test_dependent_revocation_graduation_and_leaf_bundle_import_signing() {
        use chrono::Datelike;
        use ed25519_dalek::{Signer as _, Verifier as _};

        let tmp_path = std::env::temp_dir().join(format!(
            "iyou_dep_grad_test_{}.json",
            uuid::Uuid::new_v4()
        ));
        let mut parent_vault =
            vault::load_or_bootstrap_vault_at_path(&tmp_path).expect("bootstrap parent vault");
        let current_year = chrono::Utc::now().year() as u16;

        // 1. Revocation blocks subsequent export & graduation.
        let minor = vault::add_dependent_profile(
            &mut parent_vault,
            "MinorRevoke".to_string(),
            current_year - 12,
            1,
        )
        .expect("add minor");
        let revoked = vault::revoke_dependent_profile(&mut parent_vault, &minor.dependent_id)
            .expect("revoke minor must succeed");
        assert!(revoked.revoked);
        assert!(vault::export_dependent_leaf_bundle(&parent_vault, &minor.dependent_id).is_err());
        assert!(vault::graduate_dependent(&mut parent_vault, &minor.dependent_id).is_err());

        // 2. Graduation rejects under-18 dependent with age of majority error.
        let teen = vault::add_dependent_profile(
            &mut parent_vault,
            "Teen17".to_string(),
            current_year - 17,
            2,
        )
        .expect("add teen");
        let err_underage =
            vault::graduate_dependent(&mut parent_vault, &teen.dependent_id).unwrap_err();
        assert!(
            err_underage.contains("age of majority (18+)"),
            "unexpected underage error: {}",
            err_underage
        );

        // 3. Graduation succeeds for 18+ dependent, sets Stage 3 + graduated_at, excludes parent root seed,
        //    and subsequent revocation fails closed on the graduated identity.
        let adult = vault::add_dependent_profile(
            &mut parent_vault,
            "SovereignChild".to_string(),
            current_year - 18,
            2,
        )
        .expect("add 18yo dependent");
        let bundle = vault::graduate_dependent(&mut parent_vault, &adult.dependent_id)
            .expect("18+ graduation must succeed");
        assert_eq!(bundle.custody_stage, 3);
        assert_eq!(bundle.did, adult.did);
        assert_eq!(bundle.nostr_pubkey_hex, adult.nostr_pubkey_hex);
        assert_eq!(
            bundle.attestation_vc["credentialSubject"]["status"].as_str(),
            Some("GRADUATED")
        );
        let bundle_json = serde_json::to_string(&bundle).unwrap();
        assert!(!bundle_json.contains(&parent_vault.root_seed_base58));

        let dep_after = parent_vault
            .dependents
            .iter()
            .find(|d| d.dependent_id == adult.dependent_id)
            .unwrap();
        assert_eq!(dep_after.custody_stage, 3);
        assert!(dep_after.graduated_at.is_some());

        // Cannot revoke or re-graduate an already graduated identity.
        let revoke_grad_err =
            vault::revoke_dependent_profile(&mut parent_vault, &adult.dependent_id).unwrap_err();
        assert!(
            revoke_grad_err.contains("Cannot revoke a graduated sovereign identity"),
            "unexpected error: {}",
            revoke_grad_err
        );
        assert!(vault::graduate_dependent(&mut parent_vault, &adult.dependent_id).is_err());

        // 4. import_graduated_dependent rejects tampered Ed25519 or Nostr private keys.
        let mut tampered_ed = bundle.clone();
        tampered_ed.did = "did:key:z6MkTamperedWrongDid".to_string();
        assert!(vault::import_graduated_dependent(&tampered_ed).is_err());

        let mut tampered_nostr = bundle.clone();
        tampered_nostr.nostr_pubkey_hex = "00".repeat(32);
        assert!(vault::import_graduated_dependent(&tampered_nostr).is_err());

        // 5. Valid import creates an independent root seed, preserves exact did & nostr_pubkey_hex
        //    on "primary", and signs valid Ed25519 + BIP-340 Nostr events with the imported leaf keys.
        let child_vault =
            vault::import_graduated_dependent(&bundle).expect("valid leaf bundle must import");
        assert_ne!(child_vault.root_seed_base58, parent_vault.root_seed_base58);
        assert!(child_vault.dependents.is_empty());

        let child_primary = child_vault
            .public_persona()
            .expect("child vault must have L1 primary");
        assert_eq!(child_primary.profile_id, "primary");
        assert_eq!(child_primary.did, bundle.did);
        assert_eq!(child_primary.nostr_pubkey_hex, bundle.nostr_pubkey_hex);
        assert_eq!(
            child_primary.imported_seed_b58.as_deref(),
            Some(bundle.ed25519_private_key_b58.as_str())
        );
        assert_eq!(
            child_primary.imported_nostr_sk_hex.as_deref(),
            Some(bundle.nostr_private_key_hex.as_str())
        );

        // Verify Ed25519 signing via get_profile_keypair matches bundle.did.
        let kp = vault::get_profile_keypair(&child_vault, "primary")
            .expect("imported L1 Ed25519 keypair must resolve");
        assert_eq!(kp.did, bundle.did);
        let msg = b"iyou sovereign graduation ed25519 check";
        let sig = kp.signing_key.sign(msg);
        assert!(kp.verifying_key.verify(msg, &sig).is_ok());

        // Verify BIP-340 Schnorr Nostr event signing uses imported_nostr_sk_hex.
        let mut nostr_event = serde_json::json!({
            "kind": 1,
            "pubkey": bundle.nostr_pubkey_hex,
            "created_at": 1760000000,
            "tags": [],
            "content": "hello from graduated sovereign child enclave"
        });
        let event_id = sign_event_in_vault_for_profile(&child_vault, &mut nostr_event, Some("primary"))
            .expect("graduated L1 Nostr signing must succeed");
        assert_eq!(event_id.len(), 64);
        assert_eq!(nostr_event["pubkey"].as_str(), Some(bundle.nostr_pubkey_hex.as_str()));
        assert!(pairing_transport::verify_nostr_event_signature(&nostr_event).unwrap());

        let _ = std::fs::remove_file(&tmp_path);
    }

    #[tokio::test]
    async fn test_reconcile_authoritative_404_clears_unverified_handle_and_persists() {
        use axum::{extract::Path as AxumPath, http::StatusCode, routing::get, Json, Router};

        let mut mock_vault = build_signed_claim_test_vault();
        vault::update_profile_metadata(
            &mut mock_vault,
            vault::DEFAULT_PERSONA_PROFILE_ID,
            Some("zork".to_string()),
            Some("Zork Display".to_string()),
            None,
            None,
            None,
        )
        .expect("seed unverified L1 handle");
        vault::update_profile_metadata(
            &mut mock_vault,
            "burner_2",
            Some("stale_burner".to_string()),
            None,
            None,
            None,
            None,
        )
        .expect("seed unverified L2 handle");

        let anchor_did = mock_vault
            .get_profile_by_id(vault::ANCHOR_PROFILE_ID)
            .unwrap()
            .did
            .clone();
        let queried_dids = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let queried_clone = queried_dids.clone();

        let app = Router::new().route(
            "/api/deck/by-did/:did/",
            get(move |AxumPath(did): AxumPath<String>| {
                let queried = queried_clone.clone();
                async move {
                    queried.lock().unwrap().push(did);
                    (
                        StatusCode::NOT_FOUND,
                        Json(serde_json::json!({ "error": "deck not found" })),
                    )
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base_url = format!("http://127.0.0.1:{}", addr.port());
        let (checked, outcomes) =
            reconcile_vault_handles_with_base_url_inner(&mut mock_vault, &base_url).await;
        server.abort();

        assert_eq!(checked, 2);
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes
            .iter()
            .all(|o| matches!(o, ReconcileOutcome::Cleared { .. })));

        // Air-gap invariant: Level 0 Anchor DID must NEVER be queried.
        let seen = queried_dids.lock().unwrap();
        assert!(!seen.iter().any(|d| d == &anchor_did));

        // Persist cleared state atomically and reload to verify round-trip.
        let path = std::env::temp_dir().join(format!(
            "iyou_reconcile_404_clear_{}.json",
            uuid::Uuid::new_v4()
        ));
        vault::save_vault_inner(&path, &mock_vault).expect("atomic save cleared vault");
        let reloaded = vault::load_vault_from_path(&path).expect("reload cleared vault");
        let _ = std::fs::remove_file(&path);

        let primary = reloaded
            .get_profile_by_id(vault::DEFAULT_PERSONA_PROFILE_ID)
            .unwrap();
        assert_eq!(primary.handle, None);
        assert_eq!(primary.nip05, None);
        // Display name remains intact when unverified handle is cleared.
        assert_eq!(primary.display_name.as_deref(), Some("Zork Display"));

        let proj = serde_json::to_value(vault::PublicProfileProjection::from(primary)).unwrap();
        assert!(proj.get("handle").is_none());
        assert!(proj.get("nip05").is_none());

        let burner = reloaded.get_profile_by_id("burner_2").unwrap();
        assert_eq!(burner.handle, None);
        assert_eq!(burner.nip05, None);
    }

    #[tokio::test]
    async fn test_reconcile_preserves_handles_on_500_503_and_connection_failure() {
        use axum::{extract::Path as AxumPath, http::StatusCode, routing::get, Json, Router};

        let mut mock_vault = build_signed_claim_test_vault();
        vault::update_profile_metadata(
            &mut mock_vault,
            vault::DEFAULT_PERSONA_PROFILE_ID,
            Some("valid_l1".to_string()),
            None,
            None,
            None,
            None,
        )
        .expect("seed valid L1 handle");
        vault::update_profile_metadata(
            &mut mock_vault,
            "burner_2",
            Some("valid_l2".to_string()),
            None,
            None,
            None,
            None,
        )
        .expect("seed valid L2 handle");

        let primary_did = mock_vault
            .get_profile_by_id(vault::DEFAULT_PERSONA_PROFILE_ID)
            .unwrap()
            .did
            .clone();

        let app = Router::new().route(
            "/api/deck/by-did/:did/",
            get(move |AxumPath(did): AxumPath<String>| {
                let primary_did = primary_did.clone();
                async move {
                    if did == primary_did {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": "db outage" })),
                        )
                    } else {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(serde_json::json!({ "error": "maintenance" })),
                        )
                    }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base_url = format!("http://127.0.0.1:{}", addr.port());
        let (checked, outcomes) =
            reconcile_vault_handles_with_base_url_inner(&mut mock_vault, &base_url).await;
        assert_eq!(checked, 2);
        assert!(outcomes.is_empty(), "500/503 must be a fail-open no-op");
        assert_eq!(
            mock_vault
                .get_profile_by_id(vault::DEFAULT_PERSONA_PROFILE_ID)
                .unwrap()
                .handle
                .as_deref(),
            Some("valid_l1")
        );
        assert_eq!(
            mock_vault
                .get_profile_by_id("burner_2")
                .unwrap()
                .handle
                .as_deref(),
            Some("valid_l2")
        );

        // Shut down server to simulate offline/connection failure.
        server.abort();
        let _ = server.await;

        let (checked_offline, outcomes_offline) =
            reconcile_vault_handles_with_base_url_inner(&mut mock_vault, &base_url).await;
        assert_eq!(checked_offline, 2);
        assert!(
            outcomes_offline.is_empty(),
            "Connection failure must be a fail-open no-op"
        );
        assert_eq!(
            mock_vault
                .get_profile_by_id(vault::DEFAULT_PERSONA_PROFILE_ID)
                .unwrap()
                .handle
                .as_deref(),
            Some("valid_l1")
        );
        assert_eq!(
            mock_vault
                .get_profile_by_id(vault::DEFAULT_PERSONA_PROFILE_ID)
                .unwrap()
                .nip05
                .as_deref(),
            Some("valid_l1@iyou.me")
        );
        assert_eq!(
            mock_vault
                .get_profile_by_id("burner_2")
                .unwrap()
                .handle
                .as_deref(),
            Some("valid_l2")
        );
        assert_eq!(
            mock_vault
                .get_profile_by_id("burner_2")
                .unwrap()
                .nip05
                .as_deref(),
            Some("valid_l2@iyou.me")
        );
    }

    #[tokio::test]
    async fn test_reconcile_skips_level0_anchor_air_gap_invariant() {
        use axum::{extract::Path as AxumPath, http::StatusCode, routing::get, Json, Router};

        let mut mock_vault = build_signed_claim_test_vault();
        let anchor_did = mock_vault
            .get_profile_by_id(vault::ANCHOR_PROFILE_ID)
            .unwrap()
            .did
            .clone();
        // Even if a legacy/tampered vault had a handle on L0, the reconciler
        // must never query L0 over the network or touch L0.
        mock_vault
            .profiles
            .iter_mut()
            .find(|p| p.profile_id == vault::ANCHOR_PROFILE_ID)
            .unwrap()
            .handle = Some("should_not_query".to_string());

        let queried_dids = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let queried_clone = queried_dids.clone();

        let app = Router::new().route(
            "/api/deck/by-did/:did/",
            get(move |AxumPath(did): AxumPath<String>| {
                let queried = queried_clone.clone();
                async move {
                    queried.lock().unwrap().push(did);
                    (
                        StatusCode::NOT_FOUND,
                        Json(serde_json::json!({ "error": "not found" })),
                    )
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base_url = format!("http://127.0.0.1:{}", addr.port());
        let (checked, _outcomes) =
            reconcile_vault_handles_with_base_url_inner(&mut mock_vault, &base_url).await;
        server.abort();

        // Only L1 + L2 checked, never L0.
        assert_eq!(checked, 2);
        let seen = queried_dids.lock().unwrap();
        assert!(!seen.iter().any(|d| d == &anchor_did));
    }
}
