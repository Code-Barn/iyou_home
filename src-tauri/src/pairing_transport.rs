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

//! Dual-mode mobile pairing transport: Nostr relay signaling and air-gapped QR fallback.
//!
//! Provides the network adapter allowing `iyou_mobile_swift` to exchange ephemeral
//! X25519 public keys and receive a sealed root master seed envelope either over
//! an encrypted Nostr signaling channel (`wss://relay.iyou.me`) or through an
//! offline two-way QR scan exchange.

use base64::{
    engine::general_purpose::{STANDARD as base64, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use ed25519_dalek::Verifier as _;
use futures_util::{SinkExt, StreamExt};
use k256::schnorr::{Signature as SecpSignature, SigningKey as SecpSigningKey, VerifyingKey as SecpVerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::time::Duration;
use tauri::{AppHandle, Emitter as _, Manager};
use tokio_tungstenite::tungstenite::Message;

use crate::pairing::{self, PairingManifestPersona, SealOutcome, SealedSeedEnvelope};

/// Kind 24133 is the ephemeral encrypted device pairing handshake event.
pub const NOSTR_KIND_PAIRING: u64 = 24133;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineSealedResponse {
    pub envelope: SealedSeedEnvelope,
    pub sealed_qr_png_b64: String,
    pub sealed_uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayStatusPayload {
    pub frame_id: String,
    pub status: String, // "connecting" | "connected" | "offline" | "completed" | "error"
    pub relay: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingSyncItem {
    pub item_id: String,
    pub device_did: String,
    #[serde(default)]
    pub item_type: String, // "persona" | "contact" | "batch"
    pub payload: serde_json::Value,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub timestamp: u64,
}

/// Record of a mobile burner whose concurrent `derivation_index` collided
/// with a different desktop persona and was re-allocated to `to_index`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReindexedPersona {
    pub profile_id: String,
    pub from_index: u32,
    pub to_index: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncDeltaResult {
    pub item_id: String,
    pub personas_imported: usize,
    pub contacts_imported: usize,
    pub success: bool,
    #[serde(default)]
    pub reindexed: Vec<ReindexedPersona>,
    /// Present only on failure acknowledgments (`success: false`) so mobile
    /// can surface the exact authorization/import rejection reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// How an inbound sync delta was authorized (see `authorize_sync_delta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizedSyncSource {
    /// Path R: the pre-pairing registered device identity (`device_did` in
    /// `pairing.json`), verified by its own Ed25519 key and, when registered,
    /// its stable Nostr pubkey. This is also the path for dependent-leaf
    /// companions that never receive the shared root seed.
    RegisteredDevice(String),
    /// Path S: the companion now presents the shared vault's L1 identity
    /// (index-1 Ed25519 DID + L1 Nostr pubkey derived from the shared root
    /// seed). Accepted only while at least one companion is non-revoked.
    SharedSeedL1,
}

/// Live snapshot of the persistent pairing mesh listener, surfaced to the
/// desktop UI via `pair://mesh-status` and `get_pairing_mesh_status`.
#[derive(Debug, Clone, Serialize)]
pub struct PairingMeshStatus {
    pub state: String, // "connecting" | "subscribed" | "reconnecting" | "offline"
    pub relay: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Default for PairingMeshStatus {
    fn default() -> Self {
        Self {
            state: "offline".to_string(),
            relay: "wss://relay.iyou.me".to_string(),
            error: None,
        }
    }
}

fn pairing_mesh_status_slot() -> &'static std::sync::Mutex<PairingMeshStatus> {
    static SLOT: std::sync::OnceLock<std::sync::Mutex<PairingMeshStatus>> =
        std::sync::OnceLock::new();
    SLOT.get_or_init(|| std::sync::Mutex::new(PairingMeshStatus::default()))
}

/// Current persistent mesh listener status snapshot (for the
/// `get_pairing_mesh_status` command and tests).
pub fn pairing_mesh_status_snapshot() -> PairingMeshStatus {
    pairing_mesh_status_slot()
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default()
}

/// Record and broadcast a mesh listener state transition.
pub fn emit_pairing_mesh_status(app: &AppHandle, state: &str, error: Option<String>) {
    let status = PairingMeshStatus {
        state: state.to_string(),
        relay: "wss://relay.iyou.me".to_string(),
        error,
    };
    if let Ok(mut slot) = pairing_mesh_status_slot().lock() {
        *slot = status.clone();
    }
    let _ = app.emit("pair://mesh-status", &status);
}

/// Maximum number of recently processed relay event ids remembered by the
/// persistent mesh listener for reconnect deduplication.
pub const MAX_SEEN_SYNC_EVENT_IDS: usize = 256;

/// Bounded FIFO set of recently processed event ids. Returns `true` when
/// `event_id` was already seen (duplicate frame to skip). Empty ids are
/// never considered duplicates.
pub fn remember_event_id(
    seen_order: &mut VecDeque<String>,
    seen_set: &mut HashSet<String>,
    event_id: &str,
) -> bool {
    let event_id = event_id.trim();
    if event_id.is_empty() {
        return false;
    }
    if seen_set.contains(event_id) {
        return true;
    }
    seen_order.push_back(event_id.to_string());
    seen_set.insert(event_id.to_string());
    while seen_order.len() > MAX_SEEN_SYNC_EVENT_IDS {
        if let Some(oldest) = seen_order.pop_front() {
            seen_set.remove(&oldest);
        }
    }
    false
}

/// Enclave lock posture for sync-delta gating. Fails closed (`true`) when
/// no `ServiceState` is managed (e.g. detached contexts).
pub(crate) fn enclave_locked_for_sync_delta(app: &AppHandle) -> bool {
    app.try_state::<crate::ServiceState>()
        .map(|state| state.enclave_locked.load(std::sync::atomic::Ordering::SeqCst))
        .unwrap_or(true)
}

/// The exact fail-closed result emitted when a relay sync delta arrives
/// while the enclave is locked. Mobile retains its outbox item until an
/// unlocked ack arrives; the desktop UI prompts for unlock.
pub(crate) fn sync_delta_locked_result(item_id: &str) -> SyncDeltaResult {
    SyncDeltaResult {
        item_id: item_id.to_string(),
        personas_imported: 0,
        contacts_imported: 0,
        success: false,
        reindexed: Vec::new(),
        error: Some("ERR_ENCLAVE_LOCKED".to_string()),
    }
}

/// Pure lock-gate decision for `handle_sync_delta_event` (unit-tested
/// without an `AppHandle`).
pub(crate) fn sync_delta_lock_rejection(locked: bool, item_id: &str) -> Option<SyncDeltaResult> {
    if locked {
        Some(sync_delta_locked_result(item_id))
    } else {
        None
    }
}

/// Best-effort `item_id` peek from a relay event's JSON content, used only
/// to label locked/rejected sync-delta feedback without touching the vault.
fn sync_delta_item_id_hint(event: &serde_json::Value) -> String {
    let content = event.get("content").and_then(|v| v.as_str()).unwrap_or("");
    serde_json::from_str::<serde_json::Value>(content)
        .ok()
        .and_then(|v| v.get("item_id").and_then(|i| i.as_str()).map(str::to_string))
        .unwrap_or_default()
}

/// Serializes vault mutation for mobile delta imports so concurrent relay
/// events (persistent + ephemeral listeners, QR IPC) cannot race the
/// load-modify-save cycle in `import_mobile_delta`.
fn mobile_delta_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

/// Decode a 64-byte Ed25519 signature from base58 (optional 'z' prefix), hex, or base64.
pub fn decode_signature_bytes(sig: &str) -> Result<[u8; 64], String> {
    let s = sig.trim();
    if s.is_empty() {
        return Err("Signature is empty".to_string());
    }

    // 1. Try base58
    let b58 = s.strip_prefix('z').unwrap_or(s);
    if let Ok(bytes) = bs58::decode(b58).into_vec() {
        if bytes.len() == 64 {
            let mut arr = [0u8; 64];
            arr.copy_from_slice(&bytes);
            return Ok(arr);
        }
    }

    // 2. Try hex
    if let Ok(bytes) = hex::decode(s) {
        if bytes.len() == 64 {
            let mut arr = [0u8; 64];
            arr.copy_from_slice(&bytes);
            return Ok(arr);
        }
    }

    // 3. Try base64
    if let Ok(bytes) = base64.decode(s) {
        if bytes.len() == 64 {
            let mut arr = [0u8; 64];
            arr.copy_from_slice(&bytes);
            return Ok(arr);
        }
    }

    Err("Signature format unrecognized or not 64 bytes".to_string())
}

/// Verify signature on a PendingSyncItem against the device's Ed25519 DID key.
pub fn verify_sync_item_signature(item: &PendingSyncItem) -> Result<(), String> {
    let sig_str = item.signature.trim();
    if sig_str.is_empty() {
        return Err("Sync item signature is empty".to_string());
    }

    if let Ok(verifying_key) = crate::invites::did_to_verifying_key(&item.device_did) {
        let sig_bytes = decode_signature_bytes(sig_str)?;
        let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);

        let raw_payload_bytes = item.payload.to_string();
        let digest_payload: [u8; 32] = Sha256::digest(raw_payload_bytes.as_bytes()).into();

        let item_payload_bytes = format!("{}\0{}", item.item_id, item.payload);
        let digest_item_payload: [u8; 32] = Sha256::digest(item_payload_bytes.as_bytes()).into();

        if verifying_key.verify(&digest_item_payload, &signature).is_ok()
            || verifying_key.verify(&digest_payload, &signature).is_ok()
            || verifying_key.verify(item_payload_bytes.as_bytes(), &signature).is_ok()
            || verifying_key.verify(raw_payload_bytes.as_bytes(), &signature).is_ok()
        {
            return Ok(());
        }

        return Err("Device DID signature verification failed for sync item".to_string());
    }

    // Fail closed: an unparseable device DID can never authenticate a delta.
    Err(format!(
        "Device DID '{}' is not a parseable did:key Ed25519 identity",
        item.device_did
    ))
}

/// Deserialize one persona wire value, tolerating the `display_name` alias
/// collision on `name`: payloads carrying both `name` and `display_name`
/// would otherwise fail as a duplicate `name` field, so `display_name` is
/// held aside during parsing and restored afterwards.
fn persona_from_value(item: serde_json::Value) -> Option<PairingManifestPersona> {
    let mut value = item;
    let saved_display_name = value
        .get("display_name")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let has_name_or_label = value.get("name").is_some() || value.get("label").is_some();
    if has_name_or_label {
        if let Some(obj) = value.as_object_mut() {
            obj.remove("display_name");
        }
    }
    let mut persona = serde_json::from_value::<PairingManifestPersona>(value).ok()?;
    if persona.display_name.is_none() {
        persona.display_name = saved_display_name;
    }
    Some(persona)
}

fn extract_personas_from_payload(
    payload: &serde_json::Value,
) -> Result<Vec<PairingManifestPersona>, String> {
    let mut result = Vec::new();

    if let Some(arr) = payload.get("personas").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(p) = persona_from_value(item.clone()) {
                result.push(p);
            }
        }
        // Fail closed: a non-empty personas array that parses to zero valid
        // personas means the mobile payload shape was not understood —
        // silently dropping every burner would report a false success.
        if !arr.is_empty() && result.is_empty() {
            return Err(
                "Mobile sync delta personas array contained entries but none parsed as valid personas"
                    .to_string(),
            );
        }
    } else if let Some(arr) = payload.as_array() {
        for item in arr {
            if let Some(p) = persona_from_value(item.clone()) {
                result.push(p);
            }
        }
    } else if let Some(p) = persona_from_value(payload.clone()) {
        result.push(p);
    }

    Ok(result)
}

fn extract_contacts_from_payload(payload: &serde_json::Value) -> Vec<crate::contacts::PeerContact> {
    let mut result = Vec::new();

    if let Some(arr) = payload.get("contacts").and_then(|v| v.as_array()) {
        for item in arr {
            if let Ok(c) = serde_json::from_value::<crate::contacts::PeerContact>(item.clone()) {
                result.push(c);
            }
        }
    } else if let Some(arr) = payload.as_array() {
        for item in arr {
            if let Ok(c) = serde_json::from_value::<crate::contacts::PeerContact>(item.clone()) {
                result.push(c);
            }
        }
    } else if let Ok(c) = serde_json::from_value::<crate::contacts::PeerContact>(payload.clone()) {
        result.push(c);
    }

    result
}

/// Validate optional `handle` / `nip05` fields from an inbound mobile persona delta.
/// Always normalizes via `vault::normalize_profile_handle` and derives canonical
/// `nip05 = "<handle>@iyou.me"` (never trusting client-supplied domains).
fn resolve_delta_handle_and_nip05(
    p: &PairingManifestPersona,
) -> Result<(Option<String>, Option<String>), String> {
    let raw_candidate = p
        .handle
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            p.nip05
                .as_deref()
                .map(str::trim)
                .and_then(|s| s.strip_suffix("@iyou.me"))
                .filter(|s| !s.is_empty())
        });

    match raw_candidate {
        Some(raw) => {
            let normalized = crate::vault::normalize_profile_handle(raw)?;
            let nip05 = crate::vault::derive_nip05(&normalized);
            Ok((Some(normalized), Some(nip05)))
        }
        None => Ok((None, None)),
    }
}

/// Apply inbound mobile L2+ persona deltas (new personas or handle/nip05 metadata
/// updates on existing L2+ personas) to a loaded `VaultStore`.
/// Returns `(personas_imported, updated_profiles_for_sync, reindexed)`.
///
/// Identity is keyed by `profile_id` (the logical persona), **never** by
/// `derivation_index` alone: after full pairing both enclaves share one root
/// seed, so a concurrent offline creation on each side can allocate the same
/// index to two *different* logical burners. Same `profile_id` ⇒ update in
/// place at the desktop index. Index occupied by a different `profile_id` ⇒
/// re-allocate the mobile burner to `max(indices) + 1`, derive its keypair
/// there, and preserve its label/`@handle`/`nip05` (the remap is echoed back
/// to mobile via manifest sync so both sides converge).
pub(crate) fn apply_mobile_persona_delta(
    vault: &mut crate::vault::VaultStore,
    incoming_personas: &[PairingManifestPersona],
) -> Result<(usize, Vec<crate::vault::Profile>, Vec<ReindexedPersona>), String> {
    if incoming_personas.is_empty() {
        return Ok((0, vec![], vec![]));
    }

    let seed = bs58::decode(&vault.root_seed_base58)
        .into_vec()
        .map_err(|_| "Invalid root seed base58".to_string())?;

    let mut personas_imported = 0;
    let mut synced_profiles: Vec<crate::vault::Profile> = Vec::new();
    let mut reindexed: Vec<ReindexedPersona> = Vec::new();

    for p in incoming_personas {
        // Level 2+ check: L0 (Anchor) and L1 (Primary) are desktop-authoritative
        if p.level < 2 || p.derivation_index < 2 {
            continue;
        }

        // Validate handle first — invalid syntax fails the whole delta closed.
        let (mut validated_handle, mut derived_nip05) = resolve_delta_handle_and_nip05(p)?;

        // Duplicate-handle guard: if a *different* persona already holds this
        // normalized handle, import the burner without the handle rather than
        // creating a collision in the vault.
        if let Some(handle) = validated_handle.as_deref() {
            if vault
                .profiles
                .iter()
                .any(|existing| existing.profile_id != p.profile_id && existing.handle.as_deref() == Some(handle))
            {
                eprintln!(
                    "[iyou_home] Mobile delta handle '@{}' already held by another persona; importing '{}' without handle",
                    handle, p.profile_id
                );
                validated_handle = None;
                derived_nip05 = None;
            }
        }

        let incoming_display_name = p
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let incoming_name = if p.name.trim().is_empty() {
            None
        } else {
            Some(p.name.trim().to_string())
        };

        // Step 1 — Same logical persona (matched by profile_id): update in
        // place, keeping the desktop derivation_index regardless of the
        // index mobile sent (it may be echoing a remap).
        if let Some(existing_pos) = vault
            .profiles
            .iter()
            .position(|existing| existing.profile_id == p.profile_id)
        {
            let existing = &mut vault.profiles[existing_pos];
            if existing.level < 2 || existing.derivation_index < 2 || existing.is_system_reserved {
                continue;
            }
            let mut changed = false;
            if validated_handle.is_some()
                && (existing.handle != validated_handle || existing.nip05 != derived_nip05)
            {
                existing.handle = validated_handle.clone();
                existing.nip05 = derived_nip05.clone();
                changed = true;
            }
            if let Some(name) = incoming_name.as_ref() {
                if &existing.profile_name != name {
                    existing.profile_name = name.clone();
                    changed = true;
                }
            }
            let wanted_display = incoming_display_name.clone().or_else(|| incoming_name.clone());
            if let Some(display) = wanted_display.as_ref() {
                if existing.display_name.as_ref() != Some(display) {
                    existing.display_name = Some(display.clone());
                    changed = true;
                }
            }
            if changed {
                synced_profiles.push(existing.clone());
                personas_imported += 1;
            }
            continue;
        }

        // Step 2 — Concurrent derivation_index collision: a different logical
        // persona already occupies p.derivation_index. Re-allocate to
        // max(live indices) + 1 (floor 2, recomputed per item so batch
        // collisions allocate distinct indices).
        let target_index = if vault
            .profiles
            .iter()
            .any(|existing| existing.derivation_index == p.derivation_index)
        {
            let allocated = vault
                .profiles
                .iter()
                .map(|prof| prof.derivation_index)
                .max()
                .unwrap_or(1)
                .max(1)
                + 1;
            let allocated = allocated.max(2);
            reindexed.push(ReindexedPersona {
                profile_id: p.profile_id.clone(),
                from_index: p.derivation_index,
                to_index: allocated,
            });
            allocated
        } else {
            // Step 3 — Free index: create at the mobile-assigned index.
            p.derivation_index
        };

        let kp = crate::vault::derive_deterministic_keypair(&seed, target_index);
        let nostr_pk = crate::vault::derive_secp256k1_pubkey_hex(&seed, target_index);
        let profile_name = incoming_name
            .clone()
            .unwrap_or_else(|| format!("Persona {}", target_index));
        let display_name = incoming_display_name.or_else(|| Some(profile_name.clone()));

        let new_profile = crate::vault::Profile {
            profile_id: p.profile_id.clone(),
            profile_name: profile_name.clone(),
            derivation_index: target_index,
            did: kp.did,
            credentials: vec![],
            nostr_pubkey_hex: nostr_pk,
            level: p.level,
            is_system_reserved: false,
            active: false,
            imported_seed_b58: None,
            imported_nostr_sk_hex: None,
            handle: validated_handle,
            display_name,
            avatar_url: p.avatar_url.clone(),
            banner_url: p.banner_url.clone(),
            bio: p.bio.clone(),
            nip05: derived_nip05,
            linked_credential_ids: vec![],
        };

        synced_profiles.push(new_profile.clone());
        vault.profiles.push(new_profile);
        personas_imported += 1;
    }

    Ok((personas_imported, synced_profiles, reindexed))
}

/// Pure authorization core for mobile sync deltas (no AppHandle; unit-tested
/// directly). Mutates `store` `last_seen_at` stamps on success — the caller
/// persists the store. Path R: active registered `device_did` + inner
/// Ed25519 signature + (when both present) registered-pubkey author match.
/// Path S: `item.device_did` is the shared-seed L1 DID, inner signature
/// verifies against it, outer author (when present) is the L1 Nostr pubkey,
/// and at least one companion remains non-revoked. Everything else — L0
/// anchor, L2+ burner DIDs, revoked or unknown DIDs — fails closed.
pub(crate) fn authorize_sync_delta_with_store(
    store: &mut pairing::PairingStore,
    vault_seed: &[u8],
    item: &PendingSyncItem,
    event_pubkey: Option<&str>,
) -> Result<AuthorizedSyncSource, String> {
    let did = item.device_did.trim();
    if did.is_empty() {
        return Err("device_did must not be empty".to_string());
    }
    let l1_did = crate::vault::derive_deterministic_keypair(vault_seed, 1).did;
    let l1_nostr_pubkey = crate::vault::derive_secp256k1_pubkey_hex(vault_seed, 1);
    let now = pairing::unix_now();

    // Path R — registered pre-pairing (or dependent-leaf) device identity.
    if let Some(device) = store
        .devices
        .iter_mut()
        .find(|d| d.device_did == did && d.revoked_at.is_none())
    {
        verify_sync_item_signature(item)?;
        if let (Some(author), Some(registered_pk)) =
            (event_pubkey, device.device_nostr_pubkey_hex.as_deref())
        {
            let registered_pk = registered_pk.trim();
            if !registered_pk.is_empty() && !author.eq_ignore_ascii_case(registered_pk) {
                return Err(format!(
                    "Sync delta author {} does not match registered device pubkey for {}",
                    author, did
                ));
            }
        }
        device.last_seen_at = now;
        return Ok(AuthorizedSyncSource::RegisteredDevice(device.device_did.clone()));
    }
    if store.devices.iter().any(|d| d.device_did == did) {
        return Err(format!("Device '{}' is revoked and cannot sync data", did));
    }

    // Path S — shared-seed post-pairing L1 companion identity.
    if did == l1_did {
        if !store.devices.iter().any(|d| d.revoked_at.is_none()) {
            return Err(
                "Shared-seed L1 sync rejected: no non-revoked paired companion exists"
                    .to_string(),
            );
        }
        verify_sync_item_signature(item)?;
        if let Some(author) = event_pubkey {
            if !author.eq_ignore_ascii_case(&l1_nostr_pubkey) {
                return Err(format!(
                    "Sync delta author {} does not match shared-seed L1 nostr pubkey {}",
                    author, l1_nostr_pubkey
                ));
            }
        }
        for device in store.devices.iter_mut().filter(|d| d.revoked_at.is_none()) {
            device.last_seen_at = now;
        }
        return Ok(AuthorizedSyncSource::SharedSeedL1);
    }

    Err(format!(
        "Device '{}' is neither a registered paired device nor the shared-seed L1 identity",
        did
    ))
}

/// Unified sync-delta authorization gate (single entry point used by relay,
/// ephemeral-listener, and offline/IPC ingestion). Derives the shared-seed
/// L1 identities from the vault root seed, resolves Path R / Path S against
/// `pairing.json`, stamps `last_seen_at`, and persists the pairing store.
pub(crate) fn authorize_sync_delta(
    app: &AppHandle,
    item: &PendingSyncItem,
    event_pubkey: Option<&str>,
) -> Result<AuthorizedSyncSource, String> {
    let vault = crate::vault::load_vault(app).map_err(|e| e.to_string())?;
    let vault_seed = crate::vault::decode_root_seed(&vault)?;
    let mut store = pairing::load_pairing_store(app)?;
    let source = authorize_sync_delta_with_store(&mut store, &vault_seed, item, event_pubkey)?;
    pairing::save_pairing_store(app, &store)?;
    Ok(source)
}

/// Import an inbound mobile sync delta (newly created or updated L2+ personas or new contacts)
/// idempotently without overwriting desktop-authoritative L0/L1 records.
/// `event_pubkey` is the outer Nostr author when the delta arrived over the
/// relay (`Some`) and `None` for offline/IPC ingestion.
pub fn import_mobile_delta(
    app: &AppHandle,
    item: &PendingSyncItem,
    event_pubkey: Option<&str>,
) -> Result<SyncDeltaResult, String> {
    let did = item.device_did.trim();
    if did.is_empty() {
        return Err("device_did must not be empty".to_string());
    }

    // Serialize authorization + vault mutation across persistent/ephemeral/QR
    // delta sources so concurrent events cannot race load-modify-save cycles.
    let _delta_guard = mobile_delta_lock()
        .lock()
        .map_err(|_| "Mobile delta import lock poisoned".to_string())?;

    // Unified dual-path gate (registered device OR shared-seed L1 companion).
    // Fails closed on empty signature, unparseable DID, revoked/unknown DID,
    // or outer-author mismatch — before any vault mutation.
    authorize_sync_delta(app, item, event_pubkey)?;

    let mut personas_imported = 0;
    let mut contacts_imported = 0;
    let mut reindexed: Vec<ReindexedPersona> = Vec::new();

    // 1. Ingest new or updated L2+ Personas (with RFC-006 handle/nip05 validation)
    let incoming_personas = extract_personas_from_payload(&item.payload)?;
    if !incoming_personas.is_empty() {
        let mut vault = crate::vault::load_vault(app).map_err(|e| e.to_string())?;
        let (imported_count, synced_profiles, remaps) =
            apply_mobile_persona_delta(&mut vault, &incoming_personas)?;
        personas_imported = imported_count;
        reindexed = remaps;

        if !synced_profiles.is_empty() {
            crate::vault::save_vault(app, &vault).map_err(|e| e.to_string())?;
            for updated in &synced_profiles {
                let sync_payload = serde_json::json!({
                    "type": "profile_sync",
                    "profile": crate::vault::PublicProfileProjection::from(updated)
                });
                crate::bridge::broadcast_profile_sync(app, &sync_payload);
                let _ = app.emit("profile://changed", updated);
            }
        }
    }

    // 2. Ingest Contacts
    let incoming_contacts = extract_contacts_from_payload(&item.payload);
    if !incoming_contacts.is_empty() {
        let mut contact_store = crate::contacts::load_contact_store(app)?;

        for c in incoming_contacts {
            let pid = c.peer_id.trim();
            if pid.is_empty() {
                continue;
            }

            // Idempotent: skip existing records to never overwrite
            if contact_store.contacts.iter().any(|existing| existing.peer_id == pid) {
                continue;
            }

            contact_store.contacts.push(c);
            contacts_imported += 1;
        }

        if contacts_imported > 0 {
            crate::contacts::save_contact_store(app, &contact_store)?;
        }
    }

    let result = SyncDeltaResult {
        item_id: item.item_id.clone(),
        personas_imported,
        contacts_imported,
        success: true,
        reindexed,
        error: None,
    };

    let _ = app.emit("pair://sync-delta", &result);
    Ok(result)
}

/// Parse delta JSON text as either a single `PendingSyncItem` object or a
/// `Vec<PendingSyncItem>` array (mobile's multi-item QR export).
fn parse_pending_items_text(text: &str) -> Option<Vec<PendingSyncItem>> {
    let trimmed = text.trim();
    if let Ok(item) = serde_json::from_str::<PendingSyncItem>(trimmed) {
        return Some(vec![item]);
    }
    if let Ok(items) = serde_json::from_str::<Vec<PendingSyncItem>>(trimmed) {
        if items.is_empty() {
            return None;
        }
        return Some(items);
    }
    None
}

/// Parse an offline mobile sync delta from either a single
/// `PendingSyncItem` (raw JSON object or `iyouhome://sync?delta=` URI).
pub fn parse_mobile_delta_uri_or_json(input: &str) -> Result<PendingSyncItem, String> {
    let mut items = parse_mobile_delta_items_uri_or_json(input)?;
    if items.is_empty() {
        return Err("Mobile sync delta input contained no items".to_string());
    }
    Ok(items.remove(0))
}

/// Parse an offline mobile sync payload accepting a single
/// `PendingSyncItem` JSON object, a `Vec<PendingSyncItem>` JSON array, or
/// an `iyouhome://sync?delta=<base64>` URI encoding either form (standard
/// or URL-safe base64, padded or unpadded, percent-encoded or raw).
pub fn parse_mobile_delta_items_uri_or_json(
    input: &str,
) -> Result<Vec<PendingSyncItem>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Mobile sync delta input must not be empty".to_string());
    }

    // Raw JSON forms (single object or array of items).
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_pending_items_text(trimmed).ok_or_else(|| {
            "Invalid PendingSyncItem JSON (expected a sync item object or array of sync items)"
                .to_string()
        });
    }

    // URI form: extract the `delta=` query parameter.
    let query_part = if let Some((_, q)) = trimmed.split_once('?') {
        q
    } else {
        trimmed
    };
    let mut delta_param: Option<String> = None;
    for pair in query_part.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.trim().eq_ignore_ascii_case("delta") {
                delta_param = Some(
                    pairing::percent_decode(v).unwrap_or_else(|_| v.to_string()),
                );
            }
        }
    }
    let encoded = delta_param.ok_or_else(|| {
        "URI query missing 'delta' parameter (expected iyouhome://sync?delta=...)".to_string()
    })?;

    // The decoded bytes are JSON text (single object or item array).
    if let Some(items) = parse_pending_items_text(&encoded) {
        return Ok(items);
    }

    for (label, bytes) in [
        ("standard", base64.decode(encoded.trim())),
        ("url-safe", URL_SAFE.decode(encoded.trim())),
        ("standard-no-pad", STANDARD_NO_PAD.decode(encoded.trim())),
        ("url-safe-no-pad", URL_SAFE_NO_PAD.decode(encoded.trim())),
    ] {
        match bytes {
            Ok(raw) => {
                let text = String::from_utf8(raw)
                    .map_err(|_| format!("Decoded delta ({}) is not UTF-8", label))?;
                return parse_pending_items_text(&text).ok_or_else(|| {
                    "Invalid PendingSyncItem JSON in delta (expected a sync item object or array of sync items)"
                        .to_string()
                });
            }
            Err(_) => continue,
        }
    }
    Err("Delta parameter is not valid base64 (standard or URL-safe, padded or unpadded)".to_string())
}

/// Extract the optional `target=<percent_encoded_did>` query parameter
/// from an `iyouhome://sync?...` URI (mobile companions append it after
/// `delta=<base64url>`). Returns `None` for raw-JSON inputs, absent
/// parameters, and empty values. Query parameters are split on `&` first,
/// so a trailing `&target=...` never corrupts base64url `delta` decoding.
pub fn extract_sync_delta_target(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return None;
    }
    let query_part = trimmed.split_once('?').map(|(_, q)| q)?;
    for pair in query_part.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.trim().eq_ignore_ascii_case("target") {
                let decoded = pairing::percent_decode(v).unwrap_or_else(|_| v.to_string());
                let decoded = decoded.trim().to_string();
                return if decoded.is_empty() { None } else { Some(decoded) };
            }
        }
    }
    None
}

/// Pure target gate for offline sync URIs: an absent/empty target is
/// accepted (legacy mobile exports); a present target must match the
/// canonical L1 DID or one of the registered (non-revoked) device DIDs.
pub fn validate_sync_delta_target(
    target: Option<&str>,
    l1_did: &str,
    registered_device_dids: &[String],
) -> Result<(), String> {
    let Some(target) = target.map(str::trim).filter(|t| !t.is_empty()) else {
        return Ok(());
    };
    if target == l1_did.trim()
        || registered_device_dids
            .iter()
            .any(|did| did.trim() == target)
    {
        return Ok(());
    }
    Err(format!(
        "Mobile sync delta target '{}' does not match this vault (expected canonical L1 DID '{}' or a registered device DID)",
        target,
        l1_did.trim()
    ))
}

/// App-level target gate used by `pair_import_mobile_delta_uri`: resolves
/// the URI's optional `target=` against this vault's canonical L1 DID and
/// its non-revoked registered device DIDs in `pairing.json`.
pub fn validate_sync_delta_target_for_app(app: &AppHandle, input: &str) -> Result<(), String> {
    let Some(target) = extract_sync_delta_target(input) else {
        return Ok(());
    };
    let vault = crate::vault::load_vault(app).map_err(|e| e.to_string())?;
    let vault_seed = crate::vault::decode_root_seed(&vault)?;
    let l1_did = crate::vault::derive_deterministic_keypair(&vault_seed, 1).did;
    let store = pairing::load_pairing_store(app)?;
    let registered: Vec<String> = store
        .devices
        .iter()
        .filter(|d| d.revoked_at.is_none())
        .map(|d| d.device_did.clone())
        .collect();
    validate_sync_delta_target(Some(&target), &l1_did, &registered)
}

/// Aggregate per-item sync results (multi-item QR import) into one
/// `SyncDeltaResult`: counts sum, reindex notices concatenate, and the
/// first failure error (if any) is preserved.
pub fn aggregate_sync_delta_results(results: &[SyncDeltaResult]) -> SyncDeltaResult {
    let item_id = results
        .iter()
        .map(|r| r.item_id.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let first_error = results.iter().find_map(|r| r.error.clone());
    SyncDeltaResult {
        item_id,
        personas_imported: results.iter().map(|r| r.personas_imported).sum(),
        contacts_imported: results.iter().map(|r| r.contacts_imported).sum(),
        success: first_error.is_none() && results.iter().all(|r| r.success),
        reindexed: results.iter().flat_map(|r| r.reindexed.clone()).collect(),
        error: first_error,
    }
}

/// True when `event` is a kind-24133 frame tagged `["t", "iyou-sync-delta"]`.
pub fn is_sync_delta_event(event: &serde_json::Value) -> bool {
    if event.get("kind").and_then(|k| k.as_u64()) != Some(NOSTR_KIND_PAIRING) {
        return false;
    }
    event
        .get("tags")
        .and_then(|t| t.as_array())
        .map(|tags| {
            tags.iter().any(|tag| {
                tag.get(0).and_then(|v| v.as_str()) == Some("t")
                    && tag.get(1).and_then(|v| v.as_str()) == Some("iyou-sync-delta")
            })
        })
        .unwrap_or(false)
}

/// Extract and authenticate a `PendingSyncItem` from a signed
/// `iyou-sync-delta` relay event. Verifies the outer BIP-340 signature and
/// parses the JSON content; pairing-store standing and the inner Ed25519
/// signature are enforced by `import_mobile_delta`. Returns `Ok(None)` for
/// events that are not sync deltas.
pub fn extract_sync_delta_item(
    event: &serde_json::Value,
) -> Result<Option<PendingSyncItem>, String> {
    if !is_sync_delta_event(event) {
        return Ok(None);
    }
    verify_nostr_event_signature(event)?;
    let content = event
        .get("content")
        .and_then(|c| c.as_str())
        .ok_or_else(|| "Sync delta event missing string content".to_string())?;
    let item: PendingSyncItem = serde_json::from_str(content)
        .map_err(|e| format!("Sync delta content is not a PendingSyncItem: {}", e))?;
    Ok(Some(item))
}

/// Shared processor for incoming mobile handshake payloads (from either relay or offline QR).
pub fn handle_incoming_mobile_handshake(
    app: &AppHandle,
    state: &pairing::PairFrameState,
    frame_id: &str,
    mobile_x25519_pub_hex: &str,
    device_did: &str,
    device_name: &str,
    verification_code: &str,
    mobile_pubkey: Option<&str>,
    reauthorize_confirmed: bool,
) -> Result<SealOutcome, String> {
    let frame_id = frame_id.trim();
    let mobile_x25519_pub_hex = mobile_x25519_pub_hex.trim();
    let device_did = device_did.trim();
    let device_name = device_name.trim();
    let verification_code = pairing::normalize_verification_code(verification_code);

    if frame_id.is_empty() {
        return Err("frame_id must not be empty".to_string());
    }
    if mobile_x25519_pub_hex.is_empty() {
        return Err("mobile_x25519_pub_hex must not be empty".to_string());
    }
    if device_did.is_empty() {
        return Err("device_did must not be empty".to_string());
    }
    if device_name.is_empty() {
        return Err("device_name must not be empty".to_string());
    }
    if verification_code.is_empty() {
        return Err("verification_code must not be empty".to_string());
    }

    let outcome = pairing::seal_seed_for_device(
        app,
        state,
        frame_id,
        mobile_x25519_pub_hex,
        device_did,
        device_name,
        &verification_code,
        mobile_pubkey,
        reauthorize_confirmed,
    )?;
    // `seal_seed_for_device` internally confirmed the pairing; guarantee
    // the persistent mesh listener is running for post-pairing sync deltas.
    if let Some(service_state) = app.try_state::<crate::ServiceState>() {
        crate::ensure_pairing_mesh_listener(app, &service_state);
    }
    Ok(outcome)
}

/// Verify BIP-340 Schnorr signature on a Nostr event.
pub fn verify_nostr_event_signature(event: &serde_json::Value) -> Result<bool, String> {
    let pubkey_hex = event.get("pubkey").and_then(|v| v.as_str()).ok_or("Missing pubkey")?;
    let created_at = event.get("created_at").and_then(|v| v.as_u64()).ok_or("Missing created_at")?;
    let kind = event.get("kind").and_then(|v| v.as_u64()).ok_or("Missing kind")?;
    let tags = event.get("tags").ok_or("Missing tags")?;
    let content = event.get("content").and_then(|v| v.as_str()).unwrap_or("");
    let sig_hex = event.get("sig").and_then(|v| v.as_str()).ok_or("Missing sig")?;
    let id_hex = event.get("id").and_then(|v| v.as_str()).ok_or("Missing id")?;

    let serialized_prehash = serde_json::to_string(&serde_json::json!([
        0,
        pubkey_hex,
        created_at,
        kind,
        tags,
        content
    ])).map_err(|e| format!("Failed to serialize prehash: {}", e))?;

    let hash: [u8; 32] = Sha256::digest(serialized_prehash.as_bytes()).into();
    if hex::encode(hash) != id_hex {
        return Err("Event id does not match prehash digest".to_string());
    }

    let pubkey_bytes = hex::decode(pubkey_hex).map_err(|e| format!("Invalid pubkey hex: {}", e))?;
    let verifying_key = SecpVerifyingKey::from_bytes(&pubkey_bytes)
        .map_err(|e| format!("Invalid secp256k1 verifying key: {}", e))?;

    let sig_bytes = hex::decode(sig_hex).map_err(|e| format!("Invalid sig hex: {}", e))?;
    let signature = SecpSignature::try_from(sig_bytes.as_slice())
        .map_err(|e| format!("Invalid Schnorr signature: {}", e))?;

    verifying_key
        .verify_raw(&hash, &signature)
        .map_err(|_| "Schnorr signature verification failed".to_string())?;

    Ok(true)
}

/// Helper to publish a sealed envelope to relay on behalf of a frame.
/// Awaits the relay's matching `["OK", event_id, true]` acknowledgement
/// (bounded 5s, mirroring `publish_manifest_sync_to_devices`) and sends a
/// clean WebSocket `Close` before returning — never fire-and-forget.
pub async fn publish_sealed_envelope_to_relay(
    app: &AppHandle,
    relay_url: &str,
    frame_id: &str,
    mobile_pubkey: &str,
    envelope: &SealedSeedEnvelope,
) -> Result<(), String> {
    let (mut ws_stream, _) = tokio::time::timeout(
        Duration::from_secs(10),
        crate::network::connect_outbound_ws(relay_url, &crate::load_preferences(app)),
    )
    .await
    .map_err(|_| "Failed to connect to relay: connection timed out".to_string())?
    .map_err(|e| format!("Failed to connect to relay: {}", e))?;
    let ephemeral_signing_key = SecpSigningKey::random(&mut OsRng);
    let envelope_json = serde_json::to_string(envelope)
        .map_err(|e| format!("Envelope serialization error: {}", e))?;
    let tags = vec![
        vec!["d".to_string(), frame_id.to_string()],
        vec!["p".to_string(), mobile_pubkey.to_string()],
    ];
    let signed_event = build_signed_nostr_event(
        &ephemeral_signing_key,
        NOSTR_KIND_PAIRING,
        tags,
        &envelope_json,
    )?;
    let event_id = signed_event
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let out_msg = serde_json::json!(["EVENT", signed_event]);
    ws_stream
        .send(Message::Text(out_msg.to_string()))
        .await
        .map_err(|e| format!("Failed to send event to relay: {}", e))?;

    // Await the relay `OK` for this event id (bounded 5s wait).
    let mut acked = false;
    let mut reject_reason: Option<String> = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match tokio::time::timeout_at(deadline, ws_stream.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                    if val.get(0).and_then(|v| v.as_str()) == Some("OK")
                        && val.get(1).and_then(|v| v.as_str()) == Some(event_id.as_str())
                    {
                        if val.get(2).and_then(|v| v.as_bool()) == Some(true) {
                            acked = true;
                        } else {
                            reject_reason = Some(text.clone());
                        }
                        break;
                    }
                }
            }
            Ok(_) => break,
            Err(_) => break,
        }
    }
    let _ = ws_stream.send(Message::Close(None)).await;

    if acked {
        Ok(())
    } else if let Some(reason) = reject_reason {
        Err(format!("Relay rejected sealed envelope: {}", reason))
    } else {
        Err("Relay OK acknowledgement timed out for sealed envelope".to_string())
    }
}

fn root_seed_array(vault: &crate::vault::VaultStore) -> Result<[u8; 32], String> {
    let seed = crate::vault::decode_root_seed(vault)?;
    if seed.len() != 32 {
        return Err("Root seed must be exactly 32 bytes".to_string());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&seed);
    Ok(arr)
}

/// Core manifest-sync publisher: seals the current persona snapshot per
/// non-revoked paired device and publishes addressable kind-30078 events
/// signed with the stable L1 Nostr key to `wss://relay.iyou.me`, awaiting
/// the relay `OK` for each event. `only_device_did` narrows to one device.
async fn publish_manifest_sync_to_devices(
    app: &AppHandle,
    only_device_did: Option<&str>,
) -> Result<usize, String> {
    if crate::enclave_is_locked(app) {
        return Ok(0);
    }
    let vault = crate::vault::load_vault(app).map_err(|e| e.to_string())?;
    let root_seed = root_seed_array(&vault)?;
    let store = pairing::load_pairing_store(app)?;
    let active_devices: Vec<&pairing::PairedDeviceRecord> = store
        .devices
        .iter()
        .filter(|d| d.revoked_at.is_none())
        .collect();

    // Canonical post-pairing target: the shared-seed L1 DID. A mobile that
    // re-identified itself with the vault seed after pairing queries
    // `#d: ["iyou-home-manifest-sync:<l1_did>"]`, so the L1 envelope is
    // published first, followed by each distinct legacy registered
    // `device_did` envelope for backward compatibility.
    let l1_did = crate::vault::derive_deterministic_keypair(&root_seed, 1).did;
    let legacy_pk_of = |d: &pairing::PairedDeviceRecord| -> Option<String> {
        d.device_nostr_pubkey_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let targets: Vec<(String, Option<String>)> = match only_device_did {
        Some(only) => {
            let only = only.trim();
            if only == l1_did {
                if active_devices.is_empty() {
                    Vec::new()
                } else {
                    let pk = active_devices
                        .iter()
                        .find(|d| d.device_did == l1_did)
                        .and_then(|d| legacy_pk_of(d));
                    vec![(l1_did.clone(), pk)]
                }
            } else {
                match active_devices.iter().find(|d| d.device_did == only) {
                    Some(rec) => vec![(only.to_string(), legacy_pk_of(rec))],
                    None => Vec::new(),
                }
            }
        }
        None => {
            if active_devices.is_empty() {
                Vec::new()
            } else {
                let l1_pk = active_devices
                    .iter()
                    .find(|d| d.device_did == l1_did)
                    .and_then(|d| legacy_pk_of(d));
                let mut v: Vec<(String, Option<String>)> = vec![(l1_did.clone(), l1_pk)];
                for d in &active_devices {
                    if d.device_did != l1_did {
                        v.push((d.device_did.clone(), legacy_pk_of(d)));
                    }
                }
                v
            }
        }
    };
    if targets.is_empty() {
        return Ok(0);
    }

    let signer_bytes = crate::vault::derive_secp256k1_secret_key(&root_seed, 1);
    let signer = SecpSigningKey::from_bytes(&signer_bytes)
        .map_err(|_| "Invalid L1 secp256k1 signing key".to_string())?;
    let payload = pairing::build_manifest_sync_payload(&vault, &[]);

    let relay_url = "wss://relay.iyou.me";
    let (ws_stream, _) = crate::network::connect_outbound_ws(relay_url, &crate::load_preferences(app))
        .await
        .map_err(|e| format!("Failed to connect to relay for manifest sync: {}", e))?;
    let (mut ws_sender, mut ws_receiver) = ws_stream.split();

    let mut published = 0usize;
    for (target_did, legacy_pk) in &targets {
        let envelope = pairing::seal_manifest_sync_envelope(&root_seed, target_did, &payload)?;
        let content = serde_json::to_string(&envelope)
            .map_err(|e| format!("Manifest sync envelope serialization failed: {}", e))?;
        let mut tags = vec![
            vec![
                "d".to_string(),
                format!("iyou-home-manifest-sync:{}", target_did),
            ],
            vec!["t".to_string(), "iyou-manifest-sync".to_string()],
        ];
        if let Some(pk) = legacy_pk {
            tags.push(vec!["p".to_string(), pk.clone()]);
        }
        let signed_event = build_signed_nostr_event(&signer, 30078, tags, &content)?;
        let event_id = signed_event
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let out_msg = serde_json::json!(["EVENT", signed_event]);
        if ws_sender
            .send(Message::Text(out_msg.to_string()))
            .await
            .is_err()
        {
            eprintln!(
                "[iyou_home] Manifest sync send failed for target {}",
                target_did
            );
            break;
        }
        // Await the relay OK for this event id (bounded wait; keep the
        // connection usable for the next device).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            match tokio::time::timeout_at(deadline, ws_receiver.next()).await {
                Ok(Some(Ok(Message::Text(text)))) => {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                        if val.get(0).and_then(|v| v.as_str()) == Some("OK")
                            && val.get(1).and_then(|v| v.as_str()) == Some(event_id.as_str())
                        {
                            if val.get(2).and_then(|v| v.as_bool()) == Some(true) {
                                published += 1;
                            } else {
                                eprintln!(
                                    "[iyou_home] Relay rejected manifest sync for {}: {}",
                                    target_did, text
                                );
                            }
                            break;
                        }
                    }
                }
                Ok(_) => break,
                Err(_) => {
                    eprintln!(
                        "[iyou_home] Relay OK timeout for manifest sync to {}",
                        target_did
                    );
                    break;
                }
            }
        }
    }

    let _ = app.emit(
        "pair://manifest-sync",
        serde_json::json!({ "published": published, "devices": targets.len() }),
    );
    Ok(published)
}

/// Publish the current manifest snapshot to every non-revoked paired device.
/// Skips silently while the enclave is locked or no devices are paired.
pub async fn publish_manifest_sync_for_all_devices(app: &AppHandle) -> Result<usize, String> {
    publish_manifest_sync_to_devices(app, None).await
}

/// Publish the current manifest snapshot to a single paired device.
pub async fn publish_manifest_sync_for_device(
    app: &AppHandle,
    device_did: &str,
) -> Result<usize, String> {
    publish_manifest_sync_to_devices(app, Some(device_did.trim())).await
}

/// Non-blocking manifest-sync trigger for profile-mutation hooks. No-ops
/// while locked (the next unlocked mutation or manual sync will publish).
pub fn spawn_manifest_sync(app: AppHandle) {
    if crate::enclave_is_locked(&app) {
        return;
    }
    tauri::async_runtime::spawn(async move {
        match publish_manifest_sync_for_all_devices(&app).await {
            Ok(n) if n > 0 => {
                eprintln!("[iyou_home] Manifest sync published to {} device(s)", n)
            }
            Ok(_) => {}
            Err(e) => eprintln!("[iyou_home] Manifest sync publish failed: {}", e),
        }
    });
}

/// Helper to broadcast compromise revocation advisories across contacts and relay mesh.
pub async fn publish_compromise_broadcast(
    app: &AppHandle,
    compromised_device_did: &str,
) -> Result<usize, String> {
    let did = compromised_device_did.trim();
    if did.is_empty() {
        return Err("compromised_device_did must not be empty".to_string());
    }

    // Revoke the device locally first
    let _ = pairing::revoke_device(app, did);

    let contact_count = if let Ok(store) = crate::contacts::load_contact_store(app) {
        store.contacts.len()
    } else {
        0
    };

    let relay_url = "wss://relay.iyou.me";
    if let Ok((mut ws_stream, _)) =
        crate::network::connect_outbound_ws(relay_url, &crate::load_preferences(app)).await
    {
        let ephemeral_signing_key = SecpSigningKey::random(&mut OsRng);
        let tags = vec![
            vec!["t".to_string(), "iyou-compromise-advisory".to_string()],
            vec!["d".to_string(), did.to_string()],
        ];
        let content = serde_json::json!({
            "action": "break_glass_revocation",
            "compromised_device_did": did,
            "timestamp": pairing::unix_now(),
        }).to_string();

        if let Ok(signed_event) = build_signed_nostr_event(
            &ephemeral_signing_key,
            NOSTR_KIND_PAIRING,
            tags,
            &content,
        ) {
            let out_msg = serde_json::json!(["EVENT", signed_event]);
            let _ = ws_stream.send(Message::Text(out_msg.to_string())).await;
        }
    }

    let _ = app.emit("pair://compromise-broadcast", serde_json::json!({
        "compromised_device_did": did,
        "contacts_notified": contact_count,
        "timestamp": pairing::unix_now(),
    }));

    Ok(contact_count)
}

/// Parse user-submitted offline response string into constituent parameters.
/// Accepts either an `iyouhome://pair-ack?...` deep link URI or a JSON object.
pub fn parse_offline_response_input(
    input: &str,
) -> Result<(String, String, String, String, String), String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Offline pairing response input must not be empty".to_string());
    }

    // JSON payload detection
    if trimmed.starts_with('{') {
        let val: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("Invalid JSON response format: {}", e))?;
        let frame_id = val
            .get("frame_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let x25519 = val
            .get("mobile_x25519_pub_hex")
            .or_else(|| val.get("x25519"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let did = val
            .get("device_did")
            .or_else(|| val.get("did"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let name = val
            .get("device_name")
            .or_else(|| val.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("Mobile Companion")
            .trim()
            .to_string();
        let code = pairing::normalize_verification_code(
            val.get("verification_code")
                .or_else(|| val.get("code"))
                .and_then(|v| v.as_str())
                .unwrap_or(""),
        );

        if frame_id.is_empty() {
            return Err("JSON payload missing 'frame_id'".to_string());
        }
        if x25519.is_empty() {
            return Err("JSON payload missing 'x25519' (mobile public key)".to_string());
        }
        if did.is_empty() {
            return Err("JSON payload missing 'device_did'".to_string());
        }
        if code.is_empty() {
            return Err("JSON payload missing 'verification_code'".to_string());
        }

        return Ok((frame_id, x25519, did, name, code));
    }

    // URI query string parser
    let query_part = if let Some((_, q)) = trimmed.split_once('?') {
        q
    } else {
        trimmed
    };

    let mut frame_id = String::new();
    let mut x25519 = String::new();
    let mut did = String::new();
    let mut name = "Mobile Companion".to_string();
    let mut code = String::new();

    for pair in query_part.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let val = pairing::percent_decode(v).unwrap_or_else(|_| v.to_string());
            match k.trim().to_lowercase().as_str() {
                "frame_id" => frame_id = val.trim().to_string(),
                "x25519" | "mobile_x25519" | "mobile_x25519_pub_hex" => {
                    x25519 = val.trim().to_string()
                }
                "did" | "device_did" => did = val.trim().to_string(),
                "name" | "device_name" => name = val.trim().to_string(),
                "code" | "verification_code" => code = pairing::normalize_verification_code(&val),
                _ => {}
            }
        }
    }

    if frame_id.is_empty() {
        return Err("URI query missing 'frame_id'".to_string());
    }
    if x25519.is_empty() {
        return Err("URI query missing 'x25519' parameter".to_string());
    }
    if did.is_empty() {
        return Err("URI query missing 'did' parameter".to_string());
    }
    if code.is_empty() {
        return Err("URI query missing 'code' parameter".to_string());
    }

    Ok((frame_id, x25519, did, name, code))
}

/// Sign a Nostr event using an ephemeral secp256k1 keypair.
fn build_signed_nostr_event(
    signing_key: &SecpSigningKey,
    kind: u64,
    tags: Vec<Vec<String>>,
    content: &str,
) -> Result<serde_json::Value, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let serialized_prehash = serde_json::to_string(&serde_json::json!([
        0,
        pubkey_hex,
        now,
        kind,
        tags,
        content
    ]))
    .map_err(|e| format!("Failed to serialize prehash: {}", e))?;

    let hash: [u8; 32] = Sha256::digest(serialized_prehash.as_bytes()).into();
    let id_hex = hex::encode(hash);

    let schnorr_sig = signing_key
        .sign_raw(&hash, &Default::default())
        .map_err(|_| "Schnorr signing failed".to_string())?;
    let sig_hex = hex::encode(schnorr_sig.to_bytes());

    Ok(serde_json::json!({
        "id": id_hex,
        "pubkey": pubkey_hex,
        "created_at": now,
        "kind": kind,
        "tags": tags,
        "content": content,
        "sig": sig_hex,
    }))
}

/// Ephemeral background listener connected to `wss://relay.iyou.me`.
/// Subscribes to kind 24133 handshake events targeted for `frame_id`.
pub async fn start_pairing_relay_listener(
    app: AppHandle,
    frame_id: String,
    relay_url: String,
    mut cancel_rx: tokio::sync::oneshot::Receiver<()>,
) {
    let emit_status = |status: &str, message: Option<String>| {
        let _ = app.emit(
            "pair://relay-status",
            RelayStatusPayload {
                frame_id: frame_id.clone(),
                status: status.to_string(),
                relay: relay_url.clone(),
                message,
            },
        );
    };

    emit_status("connecting", Some("Connecting to relay...".to_string()));

    let ws_stream = match tokio::time::timeout(
        Duration::from_secs(10),
        crate::network::connect_outbound_ws(&relay_url, &crate::load_preferences(&app)),
    )
    .await
    {
        Ok(Ok((ws, _))) => ws,
        Ok(Err(e)) => {
            eprintln!(
                "[iyou_home] Pairing relay connection failed ({}) — fallback to offline QR mode",
                e
            );
            emit_status(
                "offline",
                Some("Relay unreachable — use Air-Gapped QR Response".to_string()),
            );
            return;
        }
        Err(_) => {
            eprintln!(
                "[iyou_home] Pairing relay connection timed out — fallback to offline QR mode"
            );
            emit_status(
                "offline",
                Some("Relay unreachable — use Air-Gapped QR Response".to_string()),
            );
            return;
        }
    };

    emit_status(
        "connected",
        Some("Listening on relay.iyou.me for companion handshake".to_string()),
    );

    let (mut ws_sender, mut ws_receiver) = ws_stream.split();

    // Subscribe to events: ["REQ", "pair_<frame_id>", {"kinds": [24133], "#d": [frame_id]}, {"kinds": [9113], "since": now-3600}]
    // The 9113 revocation filter is scoped with `since` (last hour) so the
    // ephemeral listener does not replay the relay's full revocation history;
    // `start_persistent_pairing_mesh_listener` handles ongoing revocations.
    let sub_id = format!("pair_{}", frame_id);
    let now_secs = pairing::unix_now();
    let req_msg = serde_json::json!([
        "REQ",
        sub_id,
        {
            "kinds": [NOSTR_KIND_PAIRING],
            "#d": [frame_id]
        },
        {
            "kinds": [9113],
            "since": now_secs.saturating_sub(3600)
        }
    ]);

    if let Err(e) = ws_sender
        .send(Message::Text(req_msg.to_string()))
        .await
    {
        eprintln!("[iyou_home] Failed to subscribe to pairing relay: {}", e);
        emit_status("offline", Some("Relay subscription error".to_string()));
        return;
    }

    let timeout_duration = Duration::from_secs(pairing::PAIR_FRAME_TTL_SECS);
    tokio::pin! {
        let timeout_sleep = tokio::time::sleep(timeout_duration);
    }

    loop {
        tokio::select! {
            _ = &mut cancel_rx => {
                // Cancelled by user closing modal or completing offline
                let close_msg = serde_json::json!(["CLOSE", sub_id]);
                let _ = ws_sender.send(Message::Text(close_msg.to_string())).await;
                break;
            }
            _ = &mut timeout_sleep => {
                emit_status("offline", Some("Pairing frame expired".to_string()));
                break;
            }
            msg = ws_receiver.next() => {
                let msg = match msg {
                    Some(Ok(m)) => m,
                    _ => {
                        // Stream closed unexpectedly mid-TTL: surface offline
                        // so the UI falls back to the air-gapped QR flow.
                        emit_status(
                            "offline",
                            Some("Relay connection closed — use Air-Gapped QR Response".to_string()),
                        );
                        break;
                    }
                };
                if matches!(msg, Message::Close(_)) {
                    emit_status(
                        "offline",
                        Some("Relay connection closed — use Air-Gapped QR Response".to_string()),
                    );
                    break;
                }

                if let Message::Text(text) = msg {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                        if val.get(0).and_then(|v| v.as_str()) == Some("EVENT")
                            && val.get(1).and_then(|v| v.as_str()) == Some(&sub_id)
                        {
                            if let Some(event) = val.get(2) {
                                if event.get("kind").and_then(|k| k.as_u64()) == Some(9113) {
                                    if let Ok(mut store) = crate::contacts::load_contact_store(&app) {
                                        if let Ok(Some(revoked_contact)) = crate::contacts::ingest_kind_9113_revocation(&mut store, event) {
                                            let _ = crate::contacts::save_contact_store(&app, &store);
                                            let _ = app.emit("contact://revoked", &revoked_contact);
                                        }
                                    }
                                    continue;
                                }

                                if event.get("kind").and_then(|k| k.as_u64()) == Some(NOSTR_KIND_PAIRING) {
                                    if let Some(content_str) = event.get("content").and_then(|c| c.as_str()) {
                                        // Ignore self-echoed sealed envelopes: our own
                                        // outbound kind 24133 event (containing
                                        // `ciphertext_b64`) echoes back on this
                                        // subscription and is not a mobile handshake.
                                        if content_str.contains("ciphertext_b64") {
                                            continue;
                                        }
                                        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(content_str) {
                                            // 1. Inbound Mobile Sync Delta
                                            if parsed.get("item_id").is_some()
                                                || parsed.get("type").and_then(|t| t.as_str()) == Some("sync_delta")
                                            {
                                                if let Ok(sync_item) = serde_json::from_value::<PendingSyncItem>(parsed.clone()) {
                                                    // Fail-closed lock parity with the persistent mesh path.
                                                    if enclave_locked_for_sync_delta(&app) {
                                                        let rejection = sync_delta_locked_result(&sync_item.item_id);
                                                        let _ = app.emit("pair://sync-delta", &rejection);
                                                        continue;
                                                    }
                                                    let ev_pk = event.get("pubkey").and_then(|p| p.as_str());
                                                    match import_mobile_delta(&app, &sync_item, ev_pk) {
                                                        Ok(res) => {
                                                            let ephemeral_signing_key = SecpSigningKey::random(&mut OsRng);
                                                            let res_json = serde_json::to_string(&serde_json::json!({
                                                                "type": "sync_delta_ack",
                                                                "result": res,
                                                            })).unwrap_or_default();
                                                            let mobile_pubkey = event.get("pubkey").and_then(|p| p.as_str()).unwrap_or("");
                                                            let tags = vec![
                                                                vec!["d".to_string(), frame_id.clone()],
                                                                vec!["p".to_string(), mobile_pubkey.to_string()],
                                                            ];
                                                            if let Ok(signed_ack) = build_signed_nostr_event(
                                                                &ephemeral_signing_key,
                                                                NOSTR_KIND_PAIRING,
                                                                tags,
                                                                &res_json,
                                                            ) {
                                                                let out_msg = serde_json::json!(["EVENT", signed_ack]);
                                                                let _ = ws_sender.send(Message::Text(out_msg.to_string())).await;
                                                            }
                                                        }
                                                        Err(e) => {
                                                            eprintln!("[iyou_home] Inbound mobile delta rejected: {}", e);
                                                            let failure = SyncDeltaResult {
                                                                item_id: sync_item.item_id.clone(),
                                                                personas_imported: 0,
                                                                contacts_imported: 0,
                                                                success: false,
                                                                reindexed: Vec::new(),
                                                                error: Some(e),
                                                            };
                                                            let _ = app.emit("pair://sync-delta", &failure);
                                                        }
                                                    }
                                                }
                                                continue;
                                            }

                                            // 2. Initial Mobile Handshake
                                            let mobile_x25519 = parsed.get("mobile_x25519_pub_hex")
                                                .or_else(|| parsed.get("x25519"))
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("");
                                            let device_did = parsed.get("device_did")
                                                .or_else(|| parsed.get("did"))
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("");
                                            let device_name = parsed.get("device_name")
                                                .or_else(|| parsed.get("name"))
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("Mobile Companion");
                                            let verification_code = parsed.get("verification_code")
                                                .or_else(|| parsed.get("code"))
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("");
                                            let mobile_pubkey = event.get("pubkey").and_then(|p| p.as_str()).unwrap_or("");

                                            // Fail closed unless the outer Nostr
                                            // Schnorr signature on the handshake verifies.
                                            if let Err(sig_err) = verify_nostr_event_signature(event) {
                                                eprintln!("[iyou_home] Mobile handshake signature rejected: {}", sig_err);
                                                emit_status("error", Some(format!("Handshake signature verification failed: {}", sig_err)));
                                                continue;
                                            }

                                            let state = app.state::<pairing::PairFrameState>();
                                            match handle_incoming_mobile_handshake(
                                                &app,
                                                &state,
                                                &frame_id,
                                                mobile_x25519,
                                                device_did,
                                                device_name,
                                                verification_code,
                                                Some(mobile_pubkey),
                                                false,
                                            ) {
                                                Ok(SealOutcome::Sealed { envelope, pending_mobile_pubkey }) => {
                                                    let target_pubkey = pending_mobile_pubkey.as_deref().unwrap_or(mobile_pubkey);
                                                    let ephemeral_signing_key = SecpSigningKey::random(&mut OsRng);
                                                    let envelope_json = serde_json::to_string(&envelope).unwrap_or_default();
                                                    let tags = vec![
                                                        vec!["d".to_string(), frame_id.clone()],
                                                        vec!["p".to_string(), target_pubkey.to_string()],
                                                    ];

                                                    let mut relay_acked = false;
                                                    let mut relay_reject: Option<String> = None;
                                                    if let Ok(signed_event) = build_signed_nostr_event(
                                                        &ephemeral_signing_key,
                                                        NOSTR_KIND_PAIRING,
                                                        tags,
                                                        &envelope_json,
                                                    ) {
                                                        let sealed_event_id = signed_event
                                                            .get("id")
                                                            .and_then(|v| v.as_str())
                                                            .unwrap_or("")
                                                            .to_string();
                                                        let out_msg = serde_json::json!(["EVENT", signed_event]);
                                                        if ws_sender.send(Message::Text(out_msg.to_string())).await.is_ok() {
                                                            // Await the relay's matching
                                                            // ["OK", event_id, true] frame
                                                            // (bounded 5s, mirroring
                                                            // publish_manifest_sync_to_devices)
                                                            // before closing the socket.
                                                            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                                                            loop {
                                                                match tokio::time::timeout_at(deadline, ws_receiver.next()).await {
                                                                    Ok(Some(Ok(Message::Text(text)))) => {
                                                                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                                                                            if val.get(0).and_then(|v| v.as_str()) == Some("OK")
                                                                                && val.get(1).and_then(|v| v.as_str()) == Some(sealed_event_id.as_str())
                                                                            {
                                                                                if val.get(2).and_then(|v| v.as_bool()) == Some(true) {
                                                                                    relay_acked = true;
                                                                                } else {
                                                                                    relay_reject = Some(text.clone());
                                                                                }
                                                                                break;
                                                                            }
                                                                        }
                                                                    }
                                                                    Ok(_) => break,
                                                                    Err(_) => break,
                                                                }
                                                            }
                                                        }
                                                    }
                                                    let _ = ws_sender.send(Message::Close(None)).await;

                                                    if relay_acked {
                                                        emit_status(
                                                            "completed",
                                                            Some("Mobile companion paired successfully via relay".to_string()),
                                                        );
                                                    } else if let Some(reason) = relay_reject {
                                                        emit_status(
                                                            "error",
                                                            Some(format!("Relay rejected sealed envelope: {}", reason)),
                                                        );
                                                    } else {
                                                        emit_status(
                                                            "error",
                                                            Some("Relay OK acknowledgement timed out for sealed envelope".to_string()),
                                                        );
                                                    }
                                                    break;
                                                }
                                                Ok(SealOutcome::ReauthRequired(payload)) => {
                                                    let _ = app.emit("pair://reauth-prompt", &payload);
                                                    emit_status(
                                                        "awaiting_reauth",
                                                        Some("Device was previously revoked. Physical re-authorization confirmation required.".to_string()),
                                                    );
                                                }
                                                Err(e) => {
                                                    eprintln!("[iyou_home] Mobile handshake rejected: {}", e);
                                                    emit_status("error", Some(format!("Handshake failed: {}", e)));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Core §5.5.4 self-unpair ingestion, path-based so it can be unit tested
/// without a live Tauri app. Returns `Some(device_did)` only when a matching,
/// cryptographically authenticated kind:24133 `["t", "iyou-device-unpair"]`
/// event freshly stamps `revoked_at` on a registered paired device. Unsigned,
/// mis-signed, spoofed, unknown-device and already-revoked frames are rejected
/// with `Ok(None)` — they never mutate `pairing.json`.
pub fn ingest_unpair_event_at_path(
    pairing_path: &Path,
    event: &serde_json::Value,
) -> Result<Option<String>, String> {
    if event.get("kind").and_then(|k| k.as_u64()) != Some(NOSTR_KIND_PAIRING) {
        return Ok(None);
    }
    let tags = match event.get("tags").and_then(|t| t.as_array()) {
        Some(t) => t,
        None => return Ok(None),
    };

    let has_unpair_tag = tags.iter().any(|tag| {
        tag.get(0).and_then(|v| v.as_str()) == Some("t")
            && tag.get(1).and_then(|v| v.as_str()) == Some("iyou-device-unpair")
    });
    if !has_unpair_tag {
        return Ok(None);
    }

    let target_did = tags
        .iter()
        .find_map(|tag| {
            if tag.get(0).and_then(|v| v.as_str()) == Some("d") {
                tag.get(1).and_then(|v| v.as_str())
            } else {
                None
            }
        })
        .map(str::trim)
        .unwrap_or("");
    if target_did.is_empty() {
        return Ok(None);
    }

    // 1. Fail closed unless the BIP-340 Schnorr signature verifies.
    if verify_nostr_event_signature(event).is_err() {
        return Ok(None);
    }

    // 2. Only a registered, not-yet-revoked device may be stamped.
    let mut store = pairing::load_pairing_store_from_path(pairing_path)?;
    let device = match store.devices.iter().find(|d| d.device_did == target_did) {
        Some(d) if d.revoked_at.is_none() => d,
        _ => return Ok(None),
    };

    // 3. Authenticate that the frame was authored by this very device.
    let event_pubkey = event.get("pubkey").and_then(|p| p.as_str()).unwrap_or("");
    let mut authorized = device
        .device_nostr_pubkey_hex
        .as_ref()
        .map(|pk| pk.eq_ignore_ascii_case(event_pubkey))
        .unwrap_or(false);

    let device_did = device.device_did.clone();
    if !authorized {
        // Fallback: ["device_sig", "<sig>"] signed with the device Ed25519 DID key.
        if let Some(device_sig_str) = tags.iter().find_map(|tag| {
            if tag.get(0).and_then(|v| v.as_str()) == Some("device_sig") {
                tag.get(1).and_then(|v| v.as_str())
            } else {
                None
            }
        }) {
            if let Ok(verifying_key) = crate::invites::did_to_verifying_key(&device_did) {
                if let Ok(sig_bytes) = decode_signature_bytes(device_sig_str) {
                    let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
                    let created_at = event.get("created_at").and_then(|c| c.as_u64()).unwrap_or(0);
                    let challenge = format!("iyou-device-unpair:{}:{}", target_did, created_at);
                    let digest: [u8; 32] = Sha256::digest(challenge.as_bytes()).into();
                    if verifying_key.verify(&digest, &signature).is_ok()
                        || verifying_key.verify(challenge.as_bytes(), &signature).is_ok()
                    {
                        authorized = true;
                    }
                }
            }
        }
    }

    if !authorized {
        return Ok(None);
    }

    // 4. Stamp revoked_at once, atomically.
    let now = pairing::unix_now();
    let mut stamped = false;
    for d in store.devices.iter_mut() {
        if d.device_did == target_did && d.revoked_at.is_none() {
            d.revoked_at = Some(now);
            stamped = true;
        }
    }
    if !stamped {
        return Ok(None);
    }
    pairing::save_pairing_store_to_path(pairing_path, &store)?;
    Ok(Some(target_did.to_string()))
}

/// Publish the canonical signed kind-24133 sync-delta acknowledgment back
/// to the mobile author: signed by the desktop L1 secp256k1 key, tagged
/// `[["t","iyou-sync-delta-ack"],["e",event.id],["p",event.pubkey]]`, with
/// JSON content `{type,item_id,success,personas_imported,reindexed[,error]}`.
/// Awaits the relay `["OK", ack_id, true]` (bounded 5s) before closing.
/// No-ops while locked or when the source event id/pubkey are invalid —
/// never falls back to an ephemeral signer.
async fn publish_sync_delta_ack(
    app: &AppHandle,
    source_event: &serde_json::Value,
    result: &SyncDeltaResult,
) {
    if enclave_locked_for_sync_delta(app) {
        return;
    }
    let event_id = source_event
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let pubkey = source_event
        .get("pubkey")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if event_id.is_empty() || pubkey.is_empty() {
        return;
    }
    let vault = match crate::vault::load_vault(app) {
        Ok(v) => v,
        Err(_) => return,
    };
    let seed = match root_seed_array(&vault) {
        Ok(s) => s,
        Err(_) => return,
    };
    let signer = match SecpSigningKey::from_bytes(&crate::vault::derive_secp256k1_secret_key(&seed, 1)) {
        Ok(k) => k,
        Err(_) => return,
    };
    debug_assert_eq!(
        hex::encode(signer.verifying_key().to_bytes()),
        crate::vault::derive_secp256k1_pubkey_hex(&seed, 1)
    );
    let tags = vec![
        vec!["t".to_string(), "iyou-sync-delta-ack".to_string()],
        vec!["e".to_string(), event_id],
        vec!["p".to_string(), pubkey],
    ];
    let mut content_obj = serde_json::json!({
        "type": "iyou-sync-delta-ack",
        "item_id": result.item_id,
        "success": result.success,
        "personas_imported": result.personas_imported,
        "contacts_imported": result.contacts_imported,
        "reindexed": result.reindexed,
    });
    if let Some(error) = &result.error {
        content_obj["error"] = serde_json::Value::String(error.clone());
    }
    let content = content_obj.to_string();
    let signed = match build_signed_nostr_event(&signer, NOSTR_KIND_PAIRING, tags, &content) {
        Ok(s) => s,
        Err(_) => return,
    };
    let ack_id = signed
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let ws_stream = match tokio::time::timeout(
        Duration::from_secs(10),
        crate::network::connect_outbound_ws("wss://relay.iyou.me", &crate::load_preferences(app)),
    )
    .await
    {
        Ok(Ok((ws, _))) => ws,
        _ => return,
    };
    let (mut ws_sender, mut ws_receiver) = ws_stream.split();
    let out_msg = serde_json::json!(["EVENT", signed]);
    if ws_sender
        .send(Message::Text(out_msg.to_string()))
        .await
        .is_err()
    {
        return;
    }
    // Await the relay OK for this ack event id (bounded 5s wait).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match tokio::time::timeout_at(deadline, ws_receiver.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                    if val.get(0).and_then(|v| v.as_str()) == Some("OK")
                        && val.get(1).and_then(|v| v.as_str()) == Some(ack_id.as_str())
                    {
                        break;
                    }
                }
            }
            Ok(_) => break,
            Err(_) => break,
        }
    }
    let _ = ws_sender.send(Message::Close(None)).await;
}

/// Handle one authenticated `iyou-sync-delta` relay event: BIP-340 verified
/// extraction, registered-author check, serialized vault import, signed ack,
/// and manifest pushback when personas changed or were re-indexed.
pub fn handle_sync_delta_event(app: &AppHandle, event: &serde_json::Value) {
    // Fail-closed lock gate (SEC-005 parity with the IPC import commands):
    // while locked, do not read/write `vault.json`, do not sign with disk
    // keys, and do not ack — mobile retains its outbox item until an
    // unlocked ack arrives. The desktop UI is notified to unlock.
    let locked = app
        .try_state::<crate::ServiceState>()
        .map(|state| state.enclave_locked.load(std::sync::atomic::Ordering::SeqCst))
        .unwrap_or(true);
    if let Some(rejection) =
        sync_delta_lock_rejection(locked, &sync_delta_item_id_hint(event))
    {
        eprintln!("[iyou_home] Sync delta event rejected while enclave locked (ERR_ENCLAVE_LOCKED)");
        let _ = app.emit("pair://sync-delta", &rejection);
        return;
    }

    let item = match extract_sync_delta_item(event) {
        Ok(Some(item)) => item,
        Ok(None) => return,
        Err(e) => {
            eprintln!("[iyou_home] Sync delta event rejected: {}", e);
            let failure = SyncDeltaResult {
                item_id: sync_delta_item_id_hint(event),
                personas_imported: 0,
                contacts_imported: 0,
                success: false,
                reindexed: Vec::new(),
                error: Some(e),
            };
            let _ = app.emit("pair://sync-delta", &failure);
            let ack_app = app.clone();
            let ack_event = event.clone();
            tauri::async_runtime::spawn(async move {
                publish_sync_delta_ack(&ack_app, &ack_event, &failure).await;
            });
            return;
        }
    };

    // Single unified authorization gate inside `import_mobile_delta`
    // (Path R registered device / Path S shared-seed L1), keyed by the
    // outer Nostr author of this relay event. On success,
    // `import_mobile_delta` already emits the full typed
    // `pair://sync-delta` result for the desktop UI.
    let event_pubkey = event.get("pubkey").and_then(|v| v.as_str());
    match import_mobile_delta(app, &item, event_pubkey) {
        Ok(result) => {
            let needs_manifest_pushback =
                result.personas_imported > 0 || !result.reindexed.is_empty();
            let ack_app = app.clone();
            let ack_event = event.clone();
            let ack_result = result.clone();
            tauri::async_runtime::spawn(async move {
                publish_sync_delta_ack(&ack_app, &ack_event, &ack_result).await;
            });
            if needs_manifest_pushback {
                spawn_manifest_sync(app.clone());
            }
        }
        Err(e) => {
            eprintln!("[iyou_home] Persistent mesh sync delta rejected: {}", e);
            // Observable failure: typed UI event + signed failure ack so
            // mobile can surface the exact reason instead of timing out.
            let failure = SyncDeltaResult {
                item_id: item.item_id.clone(),
                personas_imported: 0,
                contacts_imported: 0,
                success: false,
                reindexed: Vec::new(),
                error: Some(e),
            };
            let _ = app.emit("pair://sync-delta", &failure);
            let ack_app = app.clone();
            let ack_event = event.clone();
            tauri::async_runtime::spawn(async move {
                publish_sync_delta_ack(&ack_app, &ack_event, &failure).await;
            });
        }
    }
}

/// Process incoming events on the persistent pairing mesh.
pub fn process_persistent_mesh_event(app: &AppHandle, event: &serde_json::Value) {
    let kind = event.get("kind").and_then(|k| k.as_u64()).unwrap_or(0);
    if kind == 9113 {
        if let Ok(mut store) = crate::contacts::load_contact_store(app) {
            if let Ok(Some(revoked_contact)) = crate::contacts::ingest_kind_9113_revocation(&mut store, event) {
                let _ = crate::contacts::save_contact_store(app, &store);
                let _ = app.emit("contact://revoked", &revoked_contact);
            }
        }
        return;
    }

    if kind != NOSTR_KIND_PAIRING {
        return;
    }

    // Post-pairing mobile sync deltas take priority over unpair ingestion.
    if is_sync_delta_event(event) {
        handle_sync_delta_event(app, event);
        return;
    }

    match ingest_unpair_event_at_path(&pairing::get_pairing_path(app), event) {
        Ok(Some(device_did)) => {
            eprintln!(
                "[iyou_home] Inbound authenticated mobile self-revocation received for DID: {}",
                device_did
            );
            let _ = app.emit("pair://status", serde_json::json!({ "revoked": &device_did }));
            let _ = app.emit("pair://device-revoked", serde_json::json!({
                "device_did": device_did,
                "source": "remote_mobile_unpair"
            }));
        }
        Ok(None) => {}
        Err(e) => eprintln!("[iyou_home] Persistent mesh unpair ingestion failed: {}", e),
    }
}

/// Long-running persistent mesh listener connected to `wss://relay.iyou.me`.
/// Receives Kind 24133 self-unpair frames and Kind 9113 contact revocations continuously.
pub async fn start_persistent_pairing_mesh_listener(
    app: AppHandle,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    let relay_url = "wss://relay.iyou.me";
    eprintln!("[iyou_home] Starting persistent pairing mesh listener on {}", relay_url);

    // Bounded cross-reconnect dedup of processed relay event ids.
    let mut seen_order: VecDeque<String> = VecDeque::new();
    let mut seen_set: HashSet<String> = HashSet::new();
    let mut ever_connected = false;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        emit_pairing_mesh_status(
            &app,
            if ever_connected { "reconnecting" } else { "connecting" },
            None,
        );
        let ws_stream = match tokio::time::timeout(
            Duration::from_secs(10),
            crate::network::connect_outbound_ws(relay_url, &crate::load_preferences(&app)),
        )
        .await
        {
            Ok(Ok((ws, _))) => ws,
            Ok(Err(e)) => {
                eprintln!("[iyou_home] Persistent mesh connect error: {} — retrying in 10s", e);
                emit_pairing_mesh_status(&app, "offline", Some(e.to_string()));
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(10)) => continue,
                    _ = shutdown_rx.changed() => break,
                }
            }
            Err(_) => {
                eprintln!("[iyou_home] Persistent mesh connect timed out — retrying in 10s");
                emit_pairing_mesh_status(&app, "offline", Some("connect timed out".to_string()));
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(10)) => continue,
                    _ = shutdown_rx.changed() => break,
                }
            }
        };
        ever_connected = true;

        let (mut ws_sender, mut ws_receiver) = ws_stream.split();
        let sub_id = "iyou_mesh_pairing";
        let now_secs = pairing::unix_now();
        let req_msg = serde_json::json!([
            "REQ",
            sub_id,
            {
                "kinds": [NOSTR_KIND_PAIRING],
                "#t": ["iyou-device-unpair"]
            },
            {
                "kinds": [NOSTR_KIND_PAIRING],
                "#t": ["iyou-sync-delta"]
            },
            {
                "kinds": [9113],
                "since": now_secs.saturating_sub(3600)
            }
        ]);

        if let Err(e) = ws_sender.send(Message::Text(req_msg.to_string())).await {
            eprintln!("[iyou_home] Failed to subscribe to persistent mesh: {}", e);
            emit_pairing_mesh_status(&app, "offline", Some(e.to_string()));
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => continue,
                _ = shutdown_rx.changed() => break,
            }
        }
        // Subscription issued; EOSE (below) re-confirms this state.
        emit_pairing_mesh_status(&app, "subscribed", None);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    let _ = ws_sender.send(Message::Text(serde_json::json!(["CLOSE", sub_id]).to_string())).await;
                    emit_pairing_mesh_status(&app, "offline", None);
                    return;
                }
                msg = ws_receiver.next() => {
                    let msg = match msg {
                        Some(Ok(m)) => m,
                        _ => break,
                    };

                    if let Message::Text(text) = msg {
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                            let frame_type = val.get(0).and_then(|v| v.as_str()).unwrap_or("");
                            if frame_type == "EOSE"
                                && val.get(1).and_then(|v| v.as_str()) == Some(sub_id)
                            {
                                emit_pairing_mesh_status(&app, "subscribed", None);
                            } else if frame_type == "EVENT"
                                && val.get(1).and_then(|v| v.as_str()) == Some(sub_id)
                            {
                                if let Some(event) = val.get(2) {
                                    let event_id = event
                                        .get("id")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    if remember_event_id(&mut seen_order, &mut seen_set, event_id) {
                                        continue;
                                    }
                                    process_persistent_mesh_event(&app, event);
                                }
                            }
                        }
                    }
                }
            }
        }

        // The receive loop only exits via break on disconnect (shutdown returns above).
        emit_pairing_mesh_status(&app, "offline", Some("connection closed".to_string()));
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(3)) => {},
            _ = shutdown_rx.changed() => break,
        }
    }
    emit_pairing_mesh_status(&app, "offline", None);
}

// ---------- tests ----------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_offline_response_from_uri() {
        let uri = "iyouhome://pair-ack?frame_id=abc-123&x25519=deadbeef01020304deadbeef01020304deadbeef01020304deadbeef01020304&did=did%3Akey%3Az6MkuTest123&name=My%20iPhone&code=7K9X2M";
        let (frame_id, x25519, did, name, code) = parse_offline_response_input(uri).expect("URI must parse");
        assert_eq!(frame_id, "abc-123");
        assert_eq!(x25519, "deadbeef01020304deadbeef01020304deadbeef01020304deadbeef01020304");
        assert_eq!(did, "did:key:z6MkuTest123");
        assert_eq!(name, "My iPhone");
        assert_eq!(code, "7K9X2M");
    }

    #[test]
    fn test_parse_offline_response_from_json() {
        let json = r#"{
            "frame_id": "frame-xyz-456",
            "mobile_x25519_pub_hex": "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
            "device_did": "did:key:z6MkuSmash123",
            "device_name": "Smashphone Pro",
            "verification_code": "234567"
        }"#;
        let (frame_id, x25519, did, name, code) = parse_offline_response_input(json).expect("JSON must parse");
        assert_eq!(frame_id, "frame-xyz-456");
        assert_eq!(x25519, "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899");
        assert_eq!(did, "did:key:z6MkuSmash123");
        assert_eq!(name, "Smashphone Pro");
        assert_eq!(code, "234567");
    }

    #[test]
    fn test_normalize_verification_code_and_offline_parsing() {
        // Lowercase and hyphen/space-padded codes normalize to the canonical form.
        assert_eq!(pairing::normalize_verification_code("geck3b"), "GECK3B");
        assert_eq!(pairing::normalize_verification_code("gec-k3b"), "GECK3B");
        assert_eq!(pairing::normalize_verification_code(" gec k3b "), "GECK3B");

        // URI path normalizes the code parameter.
        let uri = "iyouhome://pair-ack?frame_id=abc-123&x25519=deadbeef&did=did%3Akey%3Az6Mk&code=gec-k3b";
        let (_, _, _, _, code) = parse_offline_response_input(uri).expect("URI must parse");
        assert_eq!(code, "GECK3B");

        // JSON path normalizes the code, including internal spaces.
        let json = r#"{"frame_id":"f1","x25519":"aabb","did":"did:key:z6Mk","name":"Phone","code":"gec k3b"}"#;
        let (_, _, _, _, code) = parse_offline_response_input(json).expect("JSON must parse");
        assert_eq!(code, "GECK3B");

        // Lowercase JSON code also normalizes.
        let json = r#"{"frame_id":"f1","x25519":"aabb","did":"did:key:z6Mk","verification_code":"geck3b"}"#;
        let (_, _, _, _, code) = parse_offline_response_input(json).expect("JSON must parse");
        assert_eq!(code, "GECK3B");
    }

    #[test]
    fn test_parse_offline_response_rejects_missing_fields() {
        assert!(parse_offline_response_input("").is_err());
        assert!(parse_offline_response_input("iyouhome://pair-ack?frame_id=abc").is_err());
        assert!(parse_offline_response_input(r#"{"frame_id":"abc"}"#).is_err());
    }

    #[test]
    fn test_build_signed_nostr_event() {
        let key = SecpSigningKey::random(&mut OsRng);
        let tags = vec![
            vec!["d".to_string(), "test-frame-777".to_string()],
            vec!["p".to_string(), "recipient-pubkey".to_string()],
        ];
        let content = r#"{"test":"payload"}"#;
        let event = build_signed_nostr_event(&key, NOSTR_KIND_PAIRING, tags, content)
            .expect("signing must succeed");

        assert_eq!(event["kind"], NOSTR_KIND_PAIRING);
        assert_eq!(event["content"], content);
        assert_eq!(event["tags"][0][1], "test-frame-777");
        assert!(event["id"].as_str().unwrap().len() == 64);
        assert!(event["sig"].as_str().unwrap().len() == 128);
    }

    #[test]
    fn test_decode_signature_bytes_formats() {
        let raw = [7u8; 64];
        let hex_sig = hex::encode(raw);
        let b58_sig = bs58::encode(raw).into_string();
        let b64_sig = base64.encode(raw);

        assert_eq!(decode_signature_bytes(&hex_sig).unwrap(), raw);
        assert_eq!(decode_signature_bytes(&b58_sig).unwrap(), raw);
        assert_eq!(decode_signature_bytes(&format!("z{}", b58_sig)).unwrap(), raw);
        assert_eq!(decode_signature_bytes(&b64_sig).unwrap(), raw);
        assert!(decode_signature_bytes("invalid!").is_err());
    }

    #[test]
    fn test_extract_personas_and_contacts() {
        let payload = serde_json::json!({
            "personas": [
                {
                    "profile_id": "burner_l2_mobile",
                    "name": "Mobile Burner",
                    "level": 2,
                    "derivation_index": 7,
                    "active": false
                }
            ],
            "contacts": [
                {
                    "peer_id": "did:key:z6MkuBob",
                    "display_name": "Bob",
                    "trust_level": "Level1"
                }
            ]
        });

        let personas = extract_personas_from_payload(&payload).unwrap();
        assert_eq!(personas.len(), 1);
        assert_eq!(personas[0].profile_id, "burner_l2_mobile");
        assert_eq!(personas[0].derivation_index, 7);

        let contacts = extract_contacts_from_payload(&payload);
        assert_eq!(contacts.len(), 1);
        assert_eq!(contacts[0].peer_id, "did:key:z6MkuBob");
        assert_eq!(contacts[0].display_name, "Bob");
    }

    #[test]
    fn test_verify_sync_item_signature_ed25519() {
        use ed25519_dalek::Signer as _;
        let signing_key = ed25519_dalek::SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();

        // Build a multicodec Ed25519 did:key
        let mut did_bytes = vec![0xed, 0x01];
        did_bytes.extend_from_slice(verifying_key.as_bytes());
        let device_did = format!("did:key:z{}", bs58::encode(did_bytes).into_string());

        let payload = serde_json::json!({
            "personas": [{
                "profile_id": "mobile_burner_9",
                "name": "Mobile Burner 9",
                "level": 2,
                "derivation_index": 9,
                "active": false
            }]
        });

        let item_id = "sync-item-123".to_string();
        let item_payload_bytes = format!("{}\0{}", item_id, payload);
        let digest: [u8; 32] = Sha256::digest(item_payload_bytes.as_bytes()).into();
        let sig = signing_key.sign(&digest);
        let sig_b58 = bs58::encode(sig.to_bytes()).into_string();

        let item = PendingSyncItem {
            item_id,
            device_did,
            item_type: "batch".to_string(),
            payload,
            signature: sig_b58,
            timestamp: 12345678,
        };

        assert!(verify_sync_item_signature(&item).is_ok());

        // Tampered item must fail
        let mut tampered = item.clone();
        tampered.item_id = "sync-item-456".to_string();
        assert!(verify_sync_item_signature(&tampered).is_err());
    }

    #[test]
    fn test_verify_nostr_event_signature_bip340() {
        let key = SecpSigningKey::random(&mut OsRng);
        let tags = vec![
            vec!["t".to_string(), "iyou-device-unpair".to_string()],
            vec!["d".to_string(), "did:key:z6MkuTest123".to_string()],
        ];
        let content = "unpair";
        let event = build_signed_nostr_event(&key, NOSTR_KIND_PAIRING, tags, content)
            .expect("signing must succeed");

        assert!(verify_nostr_event_signature(&event).is_ok());

        // Tampered content must fail
        let mut tampered = event.clone();
        tampered["content"] = serde_json::Value::String("tampered".to_string());
        assert!(verify_nostr_event_signature(&tampered).is_err());
    }

    // ---------- OMNI-ENCLAVE-SPEC-V1 §5.5.4 invariant 5 ----------

    fn temp_pairing_path(label: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "iyou_mesh_unpair_test_{}_{}",
            label,
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir must be creatable");
        (dir.clone(), dir.join("pairing.json"))
    }

    fn unpair_tags(did: &str) -> Vec<Vec<String>> {
        vec![
            vec!["t".to_string(), "iyou-device-unpair".to_string()],
            vec!["d".to_string(), did.to_string()],
        ]
    }

    fn device_with_nostr_key(id: &str, did: &str, nostr_pub_hex: &str) -> pairing::PairedDeviceRecord {
        pairing::PairedDeviceRecord {
            device_id: id.to_string(),
            device_did: did.to_string(),
            device_name: "iyou companion".to_string(),
            paired_at: 1_763_712_000,
            last_seen_at: 1_763_715_600,
            revoked_at: None,
            reauthorized_at: None,
            device_nostr_pubkey_hex: Some(nostr_pub_hex.to_string()),
        }
    }

    /// §5.5.4: a signed kind:24133 `["t","iyou-device-unpair"]` event authored
    /// by the registered device is verified and stamps revoked_at.
    #[test]
    fn test_persistent_mesh_ingests_authenticated_unpair_event() {
        let (dir, path) = temp_pairing_path("authenticated");
        let signing_key = SecpSigningKey::random(&mut OsRng);
        let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let did = "did:key:z6MkUnpairCompanion";

        let store = pairing::PairingStore {
            devices: vec![device_with_nostr_key("dev-unpair", did, &pub_hex)],
        };
        pairing::save_pairing_store_to_path(&path, &store).expect("store must persist");

        let event = build_signed_nostr_event(
            &signing_key,
            NOSTR_KIND_PAIRING,
            unpair_tags(did),
            "unpair",
        )
        .expect("event must be signed");

        let ingested = ingest_unpair_event_at_path(&path, &event)
            .expect("ingestion must not error")
            .expect("authenticated unpair must stamp the device");
        assert_eq!(ingested, did);

        let reloaded = pairing::load_pairing_store_from_path(&path).expect("store must reload");
        assert_eq!(reloaded.devices.len(), 1);
        let revoked_at = reloaded.devices[0]
            .revoked_at
            .expect("device must be stamped revoked");
        assert!(revoked_at > 0);
        assert_eq!(reloaded.devices[0].reauthorized_at, None);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// §5.5.4: unsigned / mis-signed and wrong-author spoof events must be
    /// rejected without mutating pairing.json.
    #[test]
    fn test_persistent_mesh_rejects_spoofed_and_unsigned_unpair_events() {
        let (dir, path) = temp_pairing_path("spoofed");
        let right_key = SecpSigningKey::random(&mut OsRng);
        let right_pub_hex = hex::encode(right_key.verifying_key().to_bytes());
        let attacker_key = SecpSigningKey::random(&mut OsRng);
        let did = "did:key:z6MkSpoofTarget";

        let store = pairing::PairingStore {
            devices: vec![device_with_nostr_key("dev-spoof", did, &right_pub_hex)],
        };
        pairing::save_pairing_store_to_path(&path, &store).expect("store must persist");

        // Wrong author: valid Schnorr signature from a key that does not match
        // the registered device_nostr_pubkey_hex.
        let spoof = build_signed_nostr_event(
            &attacker_key,
            NOSTR_KIND_PAIRING,
            unpair_tags(did),
            "unpair",
        )
        .expect("spoof event must be signed");
        assert!(ingest_unpair_event_at_path(&path, &spoof)
            .expect("ingestion must not error")
            .is_none());

        // Tampered signature: signature no longer matches the event id/hash.
        let mut unsigned = build_signed_nostr_event(
            &right_key,
            NOSTR_KIND_PAIRING,
            unpair_tags(did),
            "unpair",
        )
        .expect("event must be signed");
        unsigned["sig"] = serde_json::Value::String("00".repeat(64));
        assert!(ingest_unpair_event_at_path(&path, &unsigned)
            .expect("ingestion must not error")
            .is_none());

        let reloaded = pairing::load_pairing_store_from_path(&path).expect("store must reload");
        assert!(reloaded.devices[0].revoked_at.is_none(), "no spoof may revoke a device");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_apply_mobile_persona_delta_normalizes_handle_and_derives_nip05() {
        let root_seed = [0x42u8; 32];
        let mut vault = crate::vault::VaultStore {
            root_seed_base58: bs58::encode(root_seed).into_string(),
            profiles: vec![
                crate::vault::Profile {
                    profile_id: "primary".to_string(),
                    profile_name: "Primary Persona".to_string(),
                    derivation_index: 1,
                    did: "did:key:z6Mkprimary1".to_string(),
                    credentials: vec![],
                    nostr_pubkey_hex: "11".repeat(32),
                    level: 1,
                    is_system_reserved: false,
                    active: true,
                    imported_seed_b58: None,
                    imported_nostr_sk_hex: None,
                    handle: Some("dcbyers13".to_string()),
                    display_name: Some("Dan Byers".to_string()),
                    avatar_url: None,
                    banner_url: None,
                    bio: None,
                    nip05: Some("dcbyers13@iyou.me".to_string()),
                    linked_credential_ids: vec![],
                },
            ],
            sovereign_identities: vec![],
            dependents: vec![],
            roles: vec![],
            businesses: vec![],
            child_pods: vec![],
        };

        let payload = serde_json::json!({
            "personas": [
                {
                    "profile_id": "primary",
                    "name": "Spoofed L1",
                    "level": 1,
                    "derivation_index": 1,
                    "active": true,
                    "handle": "@spoofed_l1"
                },
                {
                    "profile_id": "mobile_burner_7",
                    "name": "Field Reporter",
                    "level": 2,
                    "derivation_index": 7,
                    "active": false,
                    "handle": "  @field_ops7  ",
                    "nip05": "evil@spoof.example"
                }
            ]
        });

        let incoming = extract_personas_from_payload(&payload).unwrap();
        let (count, synced, reindexed) = apply_mobile_persona_delta(&mut vault, &incoming).unwrap();
        assert!(reindexed.is_empty());

        // L1 spoof ignored; L2 imported with normalized handle + canonical @iyou.me nip05
        assert_eq!(count, 1);
        assert_eq!(synced.len(), 1);
        assert_eq!(vault.profiles[0].handle.as_deref(), Some("dcbyers13"));
        let imported = vault
            .profiles
            .iter()
            .find(|p| p.profile_id == "mobile_burner_7")
            .expect("mobile L2 persona must be persisted");
        assert_eq!(imported.handle.as_deref(), Some("field_ops7"));
        assert_eq!(imported.nip05.as_deref(), Some("field_ops7@iyou.me"));

        // Follow-up delta updating the handle on the existing L2 persona succeeds
        let update_payload = serde_json::json!({
            "personas": [{
                "profile_id": "mobile_burner_7",
                "name": "Field Reporter",
                "level": 2,
                "derivation_index": 7,
                "active": false,
                "handle": "@field_ops_v2"
            }]
        });
        let update_incoming = extract_personas_from_payload(&update_payload).unwrap();
        let (upd_count, upd_synced, upd_reindexed) =
            apply_mobile_persona_delta(&mut vault, &update_incoming).unwrap();
        assert!(upd_reindexed.is_empty());
        assert_eq!(upd_synced[0].derivation_index, 7);
        assert_eq!(upd_count, 1);
        assert_eq!(upd_synced[0].handle.as_deref(), Some("field_ops_v2"));
        assert_eq!(upd_synced[0].nip05.as_deref(), Some("field_ops_v2@iyou.me"));

        // Invalid handle fails closed without mutating vault
        let bad_payload = serde_json::json!({
            "personas": [{
                "profile_id": "mobile_burner_8",
                "name": "Bad Handle",
                "level": 2,
                "derivation_index": 8,
                "active": false,
                "handle": "bad handle!"
            }]
        });
        let bad_incoming = extract_personas_from_payload(&bad_payload).unwrap();
        assert!(apply_mobile_persona_delta(&mut vault, &bad_incoming).is_err());
        assert!(vault.profiles.iter().all(|p| p.profile_id != "mobile_burner_8"));
    }

    fn delta_test_profile(
        profile_id: &str,
        name: &str,
        derivation_index: u32,
        level: u8,
        handle: Option<&str>,
    ) -> crate::vault::Profile {
        crate::vault::Profile {
            profile_id: profile_id.to_string(),
            profile_name: name.to_string(),
            derivation_index,
            did: format!("did:key:z6Mk{}", profile_id),
            credentials: vec![],
            nostr_pubkey_hex: "ab".repeat(32),
            level,
            is_system_reserved: derivation_index == 0,
            active: derivation_index == 1,
            imported_seed_b58: None,
            imported_nostr_sk_hex: None,
            handle: handle.map(str::to_string),
            display_name: Some(name.to_string()),
            avatar_url: None,
            banner_url: None,
            bio: None,
            nip05: handle.map(|h| format!("{}@iyou.me", h.trim_start_matches('@'))),
            linked_credential_ids: vec![],
        }
    }

    /// Concurrent creation collision: 2 desktop burners (idx 2, 3) + 1 mobile
    /// burner allocated at idx 2 offline must merge into 3 distinct burners,
    /// with the mobile burner re-indexed to 4 and desktop burners untouched.
    #[test]
    fn test_apply_mobile_persona_delta_reindexes_colliding_burner() {
        let root_seed = [0x42u8; 32];
        let mut vault = crate::vault::VaultStore {
            root_seed_base58: bs58::encode(root_seed).into_string(),
            profiles: vec![
                delta_test_profile("anchor", "Anchor", 0, 0, None),
                delta_test_profile("primary", "Primary", 1, 1, Some("dcbyers13")),
                delta_test_profile("desktop_a", "Desktop A", 2, 2, Some("desktop_a")),
                delta_test_profile("desktop_b", "Desktop B", 3, 2, Some("desktop_b")),
            ],
            sovereign_identities: vec![],
            dependents: vec![],
            roles: vec![],
            businesses: vec![],
            child_pods: vec![],
        };
        let desktop_a_before = vault.profiles[2].clone();
        let desktop_b_before = vault.profiles[3].clone();

        let payload = serde_json::json!({
            "personas": [{
                "profile_id": "mobile_burner",
                "name": "Mobile Field",
                "level": 2,
                "derivation_index": 2,
                "active": true,
                "handle": "@mobilefield",
                "display_name": "Mobile Field Display"
            }]
        });
        let incoming = extract_personas_from_payload(&payload).unwrap();
        let (count, synced, reindexed) = apply_mobile_persona_delta(&mut vault, &incoming).unwrap();

        assert_eq!(count, 1);
        assert_eq!(
            reindexed,
            vec![ReindexedPersona {
                profile_id: "mobile_burner".to_string(),
                from_index: 2,
                to_index: 4,
            }]
        );
        assert_eq!(synced.len(), 1);
        assert_eq!(vault.profiles.len(), 5);
        assert_eq!(vault.profiles.iter().filter(|p| p.level >= 2).count(), 3);

        // Desktop burners untouched.
        let desktop_a = vault.profiles.iter().find(|p| p.profile_id == "desktop_a").unwrap();
        let desktop_b = vault.profiles.iter().find(|p| p.profile_id == "desktop_b").unwrap();
        assert_eq!(desktop_a.did, desktop_a_before.did);
        assert_eq!(desktop_a.handle, desktop_a_before.handle);
        assert_eq!(desktop_a.profile_name, desktop_a_before.profile_name);
        assert_eq!(desktop_a.derivation_index, 2);
        assert_eq!(desktop_b.did, desktop_b_before.did);
        assert_eq!(desktop_b.handle, desktop_b_before.handle);
        assert_eq!(desktop_b.derivation_index, 3);

        // Mobile burner preserved at the re-allocated index with fresh keys.
        let mobile = vault.profiles.iter().find(|p| p.profile_id == "mobile_burner").unwrap();
        assert_eq!(mobile.derivation_index, 4);
        assert!(!mobile.active);
        assert_eq!(mobile.profile_name, "Mobile Field");
        assert_eq!(mobile.display_name.as_deref(), Some("Mobile Field Display"));
        assert_eq!(mobile.handle.as_deref(), Some("mobilefield"));
        assert_eq!(mobile.nip05.as_deref(), Some("mobilefield@iyou.me"));
        assert_eq!(
            mobile.did,
            crate::vault::derive_deterministic_keypair(&root_seed, 4).did
        );
        assert_eq!(
            mobile.nostr_pubkey_hex,
            crate::vault::derive_secp256k1_pubkey_hex(&root_seed, 4)
        );
    }

    #[test]
    fn test_apply_mobile_persona_delta_same_profile_id_updates_in_place() {
        let root_seed = [0x42u8; 32];
        let mut vault = crate::vault::VaultStore {
            root_seed_base58: bs58::encode(root_seed).into_string(),
            profiles: vec![
                delta_test_profile("anchor", "Anchor", 0, 0, None),
                delta_test_profile("primary", "Primary", 1, 1, None),
                delta_test_profile("desktop_a", "Desktop A", 2, 2, Some("oldhandle")),
            ],
            sovereign_identities: vec![],
            dependents: vec![],
            roles: vec![],
            businesses: vec![],
            child_pods: vec![],
        };
        // Same profile_id, bogus mobile index 9: must update in place, no re-index.
        let payload = serde_json::json!({
            "personas": [{
                "profile_id": "desktop_a",
                "name": "Renamed A",
                "level": 2,
                "derivation_index": 9,
                "active": false,
                "handle": "newhandle"
            }]
        });
        let incoming = extract_personas_from_payload(&payload).unwrap();
        let (count, _synced, reindexed) = apply_mobile_persona_delta(&mut vault, &incoming).unwrap();
        assert_eq!(count, 1);
        assert!(reindexed.is_empty());
        assert_eq!(vault.profiles.len(), 3);
        let updated = vault.profiles.iter().find(|p| p.profile_id == "desktop_a").unwrap();
        assert_eq!(updated.derivation_index, 2);
        assert_eq!(updated.profile_name, "Renamed A");
        assert_eq!(updated.handle.as_deref(), Some("newhandle"));
        assert_eq!(updated.nip05.as_deref(), Some("newhandle@iyou.me"));
    }

    #[test]
    fn test_apply_mobile_persona_delta_duplicate_handle_imports_without_handle() {
        let root_seed = [0x42u8; 32];
        let mut vault = crate::vault::VaultStore {
            root_seed_base58: bs58::encode(root_seed).into_string(),
            profiles: vec![
                delta_test_profile("anchor", "Anchor", 0, 0, None),
                delta_test_profile("primary", "Primary", 1, 1, None),
                delta_test_profile("desktop_a", "Desktop A", 2, 2, Some("taken_handle")),
            ],
            sovereign_identities: vec![],
            dependents: vec![],
            roles: vec![],
            businesses: vec![],
            child_pods: vec![],
        };
        let payload = serde_json::json!({
            "personas": [{
                "profile_id": "mobile_burner",
                "name": "Mobile Burner",
                "level": 2,
                "derivation_index": 7,
                "active": false,
                "handle": "taken_handle"
            }]
        });
        let incoming = extract_personas_from_payload(&payload).unwrap();
        let (count, _synced, reindexed) = apply_mobile_persona_delta(&mut vault, &incoming).unwrap();
        assert_eq!(count, 1);
        assert!(reindexed.is_empty());
        let mobile = vault.profiles.iter().find(|p| p.profile_id == "mobile_burner").unwrap();
        assert_eq!(mobile.derivation_index, 7);
        assert_eq!(mobile.handle, None);
        assert_eq!(mobile.nip05, None);
    }

    #[test]
    fn test_verify_sync_item_signature_fails_closed() {
        // Empty signature must fail.
        let empty_sig = PendingSyncItem {
            item_id: "item-1".to_string(),
            device_did: "did:key:z6MkuTest123".to_string(),
            item_type: "batch".to_string(),
            payload: serde_json::json!({ "personas": [] }),
            signature: String::new(),
            timestamp: 1,
        };
        assert!(verify_sync_item_signature(&empty_sig).is_err());

        // Unparseable device DID must fail closed (previously returned Ok).
        let bad_did = PendingSyncItem {
            signature: base64.encode([7u8; 64]),
            device_did: "not-a-did".to_string(),
            ..empty_sig.clone()
        };
        assert!(verify_sync_item_signature(&bad_did).is_err());
    }

    #[test]
    fn test_extract_sync_delta_item_dispatches_signed_event() {
        let key = SecpSigningKey::random(&mut OsRng);
        let item = serde_json::json!({
            "item_id": "delta-1",
            "type": "sync_delta",
            "device_did": "did:key:z6MkuTest123",
            "item_type": "batch",
            "payload": { "personas": [] },
            "signature": "abc",
            "timestamp": 42
        });
        let tags = vec![
            vec!["t".to_string(), "iyou-sync-delta".to_string()],
            vec!["p".to_string(), "desktop-pubkey".to_string()],
        ];
        let event = build_signed_nostr_event(&key, NOSTR_KIND_PAIRING, tags, &item.to_string()).unwrap();
        assert!(is_sync_delta_event(&event));
        let extracted = extract_sync_delta_item(&event).unwrap().expect("signed delta must extract");
        assert_eq!(extracted.item_id, "delta-1");
        assert_eq!(extracted.device_did, "did:key:z6MkuTest123");

        // Tampered content breaks the BIP-340 signature → Err.
        let mut tampered = event.clone();
        tampered["content"] = serde_json::Value::String(r#"{"item_id":"evil"}"#.to_string());
        assert!(extract_sync_delta_item(&tampered).is_err());

        // Non-delta tags → Ok(None), not an error.
        let other = build_signed_nostr_event(
            &key,
            NOSTR_KIND_PAIRING,
            vec![vec!["t".to_string(), "something-else".to_string()]],
            "x",
        )
        .unwrap();
        assert!(!is_sync_delta_event(&other));
        assert!(extract_sync_delta_item(&other).unwrap().is_none());
    }

    #[test]
    fn test_parse_mobile_delta_uri_or_json() {
        let item = PendingSyncItem {
            item_id: "uri-item-1".to_string(),
            device_did: "did:key:z6MkuTest123".to_string(),
            item_type: "batch".to_string(),
            payload: serde_json::json!({ "personas": [] }),
            signature: "sig".to_string(),
            timestamp: 7,
        };
        let json = serde_json::to_string(&item).unwrap();

        // Raw JSON.
        let parsed = parse_mobile_delta_uri_or_json(&json).unwrap();
        assert_eq!(parsed.item_id, "uri-item-1");

        // Standard base64, percent-encoded, in a full URI.
        let b64_std = base64.encode(json.as_bytes());
        let uri_std = format!(
            "iyouhome://sync?delta={}",
            pairing::percent_encode(&b64_std)
        );
        assert_eq!(parse_mobile_delta_uri_or_json(&uri_std).unwrap().item_id, "uri-item-1");

        // URL-safe unpadded base64.
        let b64_url = URL_SAFE_NO_PAD.encode(json.as_bytes());
        let uri_url = format!("iyouhome://sync?delta={}", b64_url);
        assert_eq!(parse_mobile_delta_uri_or_json(&uri_url).unwrap().item_id, "uri-item-1");

        assert!(parse_mobile_delta_uri_or_json("iyouhome://sync?other=1").is_err());
        assert!(parse_mobile_delta_uri_or_json("").is_err());
    }

    // ---------- dual-path sync authorization (Path R / Path S) ----------

    fn signed_sync_item(root_seed: &[u8], derivation_index: u32, payload: serde_json::Value) -> PendingSyncItem {
        use ed25519_dalek::Signer as _;
        let kp = crate::vault::derive_deterministic_keypair(root_seed, derivation_index);
        let item_id = "auth-item-1".to_string();
        let item_payload_bytes = format!("{}\0{}", item_id, payload);
        let digest: [u8; 32] = Sha256::digest(item_payload_bytes.as_bytes()).into();
        let sig = kp.signing_key.sign(&digest);
        PendingSyncItem {
            item_id,
            device_did: kp.did.clone(),
            item_type: "batch".to_string(),
            payload,
            signature: bs58::encode(sig.to_bytes()).into_string(),
            timestamp: 42,
        }
    }

    fn auth_store(root_seed: &[u8], revoked: bool) -> pairing::PairingStore {
        pairing::PairingStore {
            devices: vec![pairing::PairedDeviceRecord {
                device_id: "dev-1".to_string(),
                // Pre-pairing identity of the test companion (deliberately
                // NOT the L1 DID derived from the shared seed).
                device_did: "did:key:z6MkPrePairingCompanion".to_string(),
                device_name: "test companion".to_string(),
                paired_at: 100,
                last_seen_at: 111,
                revoked_at: if revoked { Some(222) } else { None },
                reauthorized_at: None,
                device_nostr_pubkey_hex: Some(crate::vault::derive_secp256k1_pubkey_hex(root_seed, 9)),
            }],
        }
    }

    #[test]
    fn test_authorize_path_s_shared_seed_l1_and_collision_merge() {
        let seed = [0x42u8; 32];
        let l1_nostr = crate::vault::derive_secp256k1_pubkey_hex(&seed, 1);
        let payload = serde_json::json!({
            "personas": [{
                "profile_id": "mobile_burner",
                "name": "Mobile Field",
                "level": 2,
                "derivation_index": 2,
                "active": false,
                "handle": "mobilefield"
            }]
        });
        let item = signed_sync_item(&seed, 1, payload);
        assert_eq!(item.device_did, crate::vault::derive_deterministic_keypair(&seed, 1).did);

        let mut store = auth_store(&seed, false);
        let source = authorize_sync_delta_with_store(&mut store, &seed, &item, Some(&l1_nostr)).unwrap();
        assert_eq!(source, AuthorizedSyncSource::SharedSeedL1);
        assert!(store.devices[0].last_seen_at > 111, "active companion last_seen_at must be stamped");

        // The authorized delta then merges with collision re-indexing:
        // 2 desktop burners (2, 3) + colliding mobile burner (2) → 3 at (2, 3, 4).
        let mut vault = crate::vault::VaultStore {
            root_seed_base58: bs58::encode(seed).into_string(),
            profiles: vec![
                delta_test_profile("anchor", "Anchor", 0, 0, None),
                delta_test_profile("primary", "Primary", 1, 1, None),
                delta_test_profile("desktop_a", "Desktop A", 2, 2, Some("desktop_a")),
                delta_test_profile("desktop_b", "Desktop B", 3, 2, Some("desktop_b")),
            ],
            sovereign_identities: vec![],
            dependents: vec![],
            roles: vec![],
            businesses: vec![],
            child_pods: vec![],
        };
        let incoming = extract_personas_from_payload(&item.payload).unwrap();
        let (count, _synced, reindexed) = apply_mobile_persona_delta(&mut vault, &incoming).unwrap();
        assert_eq!(count, 1);
        assert_eq!(reindexed, vec![ReindexedPersona {
            profile_id: "mobile_burner".to_string(),
            from_index: 2,
            to_index: 4,
        }]);
        assert_eq!(vault.profiles.iter().filter(|p| p.level >= 2).count(), 3);
        let mobile = vault.profiles.iter().find(|p| p.profile_id == "mobile_burner").unwrap();
        assert_eq!(mobile.derivation_index, 4);
        assert_eq!(mobile.handle.as_deref(), Some("mobilefield"));
    }

    #[test]
    fn test_authorize_path_s_revoked_guard_and_wrong_author_and_index() {
        let seed = [0x42u8; 32];
        let l1_nostr = crate::vault::derive_secp256k1_pubkey_hex(&seed, 1);
        let payload = serde_json::json!({ "personas": [] });

        // All companions revoked → Path S fails closed.
        let item = signed_sync_item(&seed, 1, payload.clone());
        let mut revoked_store = auth_store(&seed, true);
        let err = authorize_sync_delta_with_store(&mut revoked_store, &seed, &item, Some(&l1_nostr)).unwrap_err();
        assert!(err.contains("no non-revoked paired companion"), "unexpected: {}", err);

        // Wrong outer author (index-2 nostr key instead of L1) → fail closed.
        let mut store = auth_store(&seed, false);
        let wrong_nostr = crate::vault::derive_secp256k1_pubkey_hex(&seed, 2);
        let err = authorize_sync_delta_with_store(&mut store, &seed, &item, Some(&wrong_nostr)).unwrap_err();
        assert!(err.contains("shared-seed L1 nostr pubkey"), "unexpected: {}", err);

        // Index-2 DID (a burner identity, not L1) → fail closed even with
        // its matching author and an active companion present.
        let l2_item = signed_sync_item(&seed, 2, payload.clone());
        let l2_nostr = crate::vault::derive_secp256k1_pubkey_hex(&seed, 2);
        let mut store2 = auth_store(&seed, false);
        assert!(authorize_sync_delta_with_store(&mut store2, &seed, &l2_item, Some(&l2_nostr)).is_err());

        // Unknown DID → fail closed.
        let unknown_item = signed_sync_item(&seed, 9, payload);
        let mut store3 = auth_store(&seed, false);
        assert!(authorize_sync_delta_with_store(&mut store3, &seed, &unknown_item, None).is_err());
    }

    #[test]
    fn test_authorize_path_r_registered_device() {
        let seed = [0x42u8; 32];
        // Registered "pre-pairing" identity: index-2 keypair stands in for the
        // companion's own pre-pairing Ed25519/nostr pair.
        let reg_did = crate::vault::derive_deterministic_keypair(&seed, 2).did;
        let reg_nostr = crate::vault::derive_secp256k1_pubkey_hex(&seed, 2);
        let payload = serde_json::json!({ "personas": [] });
        let item = signed_sync_item(&seed, 2, payload);

        let mut store = pairing::PairingStore {
            devices: vec![pairing::PairedDeviceRecord {
                device_id: "dev-reg".to_string(),
                device_did: reg_did.clone(),
                device_name: "registered companion".to_string(),
                paired_at: 100,
                last_seen_at: 111,
                revoked_at: None,
                reauthorized_at: None,
                device_nostr_pubkey_hex: Some(reg_nostr.clone()),
            }],
        };
        let source = authorize_sync_delta_with_store(&mut store, &seed, &item, Some(&reg_nostr)).unwrap();
        assert_eq!(source, AuthorizedSyncSource::RegisteredDevice(reg_did.clone()));
        assert!(store.devices[0].last_seen_at > 111);

        // Author mismatch against the registered pubkey → fail closed.
        let wrong_nostr = crate::vault::derive_secp256k1_pubkey_hex(&seed, 3);
        let err = authorize_sync_delta_with_store(&mut store, &seed, &item, Some(&wrong_nostr)).unwrap_err();
        assert!(err.contains("registered device pubkey"), "unexpected: {}", err);

        // Revoked registered device → fail closed.
        store.devices[0].revoked_at = Some(999);
        assert!(authorize_sync_delta_with_store(&mut store, &seed, &item, Some(&reg_nostr)).is_err());
    }

    #[test]
    fn test_canonical_l1_manifest_envelope_roundtrip() {
        let root_seed = [0x5au8; 32];
        let l1_did = crate::vault::derive_deterministic_keypair(&root_seed, 1).did;
        let payload = pairing::ManifestSyncPayload {
            ver: 1,
            exported_at: 1_763_720_000,
            personas: vec![],
            removed_profile_ids: vec![],
            home_device_did: Some(l1_did.clone()),
        };
        let envelope = pairing::seal_manifest_sync_envelope(&root_seed, &l1_did, &payload).unwrap();
        assert_eq!(envelope.device_did, l1_did);
        let opened = pairing::open_manifest_sync_envelope(&root_seed, &envelope).unwrap();
        assert_eq!(opened.exported_at, payload.exported_at);
        assert_eq!(opened.home_device_did.as_deref(), Some(l1_did.as_str()));

        // AAD binding: re-targeting the envelope at another DID must fail.
        let mut retargeted = envelope.clone();
        retargeted.device_did = "did:key:z6MkSomethingElse".to_string();
        assert!(pairing::open_manifest_sync_envelope(&root_seed, &retargeted).is_err());
    }

    #[test]
    fn test_sync_delta_result_error_ack_serialization() {
        let failure = SyncDeltaResult {
            item_id: "auth-item-1".to_string(),
            personas_imported: 0,
            contacts_imported: 0,
            success: false,
            reindexed: vec![],
            error: Some("rejected reason".to_string()),
        };
        let json = serde_json::to_string(&failure).unwrap();
        assert!(json.contains("\"success\":false"));
        assert!(json.contains("\"error\":\"rejected reason\""));

        let ok = SyncDeltaResult { error: None, success: true, ..failure };
        let ok_json = serde_json::to_string(&ok).unwrap();
        assert!(!ok_json.contains("\"error\""), "ok results must omit the error field");
    }

    #[test]
    fn test_handle_sync_delta_event_locked_gate_fails_closed() {
        // The lock gate decision used at the entry of
        // `handle_sync_delta_event`: locked => ERR_ENCLAVE_LOCKED result
        // with zero imports and no vault access; unlocked => proceed.
        let rejection = sync_delta_lock_rejection(true, "locked-item-1")
            .expect("locked enclave must reject relay sync deltas");
        assert!(!rejection.success);
        assert_eq!(rejection.item_id, "locked-item-1");
        assert_eq!(rejection.personas_imported, 0);
        assert_eq!(rejection.contacts_imported, 0);
        assert!(rejection.reindexed.is_empty());
        assert_eq!(rejection.error.as_deref(), Some("ERR_ENCLAVE_LOCKED"));

        assert!(sync_delta_lock_rejection(false, "locked-item-1").is_none());

        // Serialized UI payload carries the exact locked reason.
        let json = serde_json::to_string(&rejection).unwrap();
        assert!(json.contains("\"error\":\"ERR_ENCLAVE_LOCKED\""));
        assert!(json.contains("\"success\":false"));
    }

    #[test]
    fn test_parse_mobile_delta_items_single_and_multi() {
        let make_item = |item_id: &str| {
            serde_json::json!({
                "item_id": item_id,
                "device_did": "did:key:z6MkuTest123",
                "item_type": "batch",
                "payload": { "personas": [] },
                "signature": "sig",
                "timestamp": 7
            })
        };

        // Single object: raw JSON and URI forms yield one item.
        let single = make_item("single-1");
        let single_json = serde_json::to_string(&single).unwrap();
        let raw_single = parse_mobile_delta_items_uri_or_json(&single_json).unwrap();
        assert_eq!(raw_single.len(), 1);
        assert_eq!(raw_single[0].item_id, "single-1");
        let single_uri = format!(
            "iyouhome://sync?delta={}",
            URL_SAFE_NO_PAD.encode(single_json.as_bytes())
        );
        assert_eq!(parse_mobile_delta_items_uri_or_json(&single_uri).unwrap().len(), 1);
        assert_eq!(parse_mobile_delta_uri_or_json(&single_uri).unwrap().item_id, "single-1");

        // Multi-item array: raw JSON array and URI forms yield all items
        // in order (mobile's iyouhome://sync?delta=... QR export).
        let multi = serde_json::json!([make_item("multi-1"), make_item("multi-2")]);
        let multi_json = serde_json::to_string(&multi).unwrap();
        let raw_multi = parse_mobile_delta_items_uri_or_json(&multi_json).unwrap();
        assert_eq!(raw_multi.len(), 2);
        assert_eq!(raw_multi[0].item_id, "multi-1");
        assert_eq!(raw_multi[1].item_id, "multi-2");

        let multi_uri = format!(
            "iyouhome://sync?delta={}",
            URL_SAFE_NO_PAD.encode(multi_json.as_bytes())
        );
        let uri_multi = parse_mobile_delta_items_uri_or_json(&multi_uri).unwrap();
        assert_eq!(uri_multi.len(), 2);
        assert_eq!(uri_multi[1].item_id, "multi-2");

        // Empty array is rejected rather than treated as a no-op success.
        assert!(parse_mobile_delta_items_uri_or_json("[]").is_err());

        // Aggregation across items sums counts and concatenates reindexes.
        let aggregated = aggregate_sync_delta_results(&[
            SyncDeltaResult {
                item_id: "multi-1".to_string(),
                personas_imported: 1,
                contacts_imported: 0,
                success: true,
                reindexed: vec![ReindexedPersona {
                    profile_id: "burner_a".to_string(),
                    from_index: 2,
                    to_index: 4,
                }],
                error: None,
            },
            SyncDeltaResult {
                item_id: "multi-2".to_string(),
                personas_imported: 2,
                contacts_imported: 3,
                success: true,
                reindexed: vec![],
                error: None,
            },
        ]);
        assert!(aggregated.success);
        assert_eq!(aggregated.personas_imported, 3);
        assert_eq!(aggregated.contacts_imported, 3);
        assert_eq!(aggregated.reindexed.len(), 1);
        assert_eq!(aggregated.item_id, "multi-1,multi-2");
    }

    #[test]
    fn test_pair_import_mobile_delta_uri_target_param_parsing_and_validation() {
        // Mirrors the `pair_import_mobile_delta_uri` ingress contract:
        // a trailing `&target=<percent_encoded_did>` after the base64url
        // array delta must not corrupt decoding, and the target must
        // validate against the canonical L1 DID or a registered device.
        let seed = [0x42u8; 32];
        let l1_did = crate::vault::derive_deterministic_keypair(&seed, 1).did;
        let registered_did = "did:key:z6MkRegisteredCompanion9";
        let registered = vec![registered_did.to_string()];

        let multi = serde_json::json!([
            {
                "item_id": "target-1",
                "device_did": "did:key:z6MkuTest123",
                "item_type": "batch",
                "payload": { "personas": [] },
                "signature": "sig",
                "timestamp": 7
            },
            {
                "item_id": "target-2",
                "device_did": "did:key:z6MkuTest123",
                "item_type": "batch",
                "payload": { "personas": [] },
                "signature": "sig",
                "timestamp": 7
            }
        ]);
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_string(&multi).unwrap().as_bytes());

        // Trailing target (iyou_mobile_swift / iyou_mobile_kotlin shape):
        // delta still decodes to both items, target extracts percent-decoded.
        let uri = format!(
            "iyouhome://sync?delta={}&target={}",
            encoded,
            pairing::percent_encode(&l1_did)
        );
        let items = parse_mobile_delta_items_uri_or_json(&uri).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].item_id, "target-1");
        assert_eq!(items[1].item_id, "target-2");
        assert_eq!(extract_sync_delta_target(&uri).as_deref(), Some(l1_did.as_str()));

        // Target-first ordering parses identically.
        let uri_reversed = format!(
            "iyouhome://sync?target={}&delta={}",
            pairing::percent_encode(&registered_did),
            encoded
        );
        assert_eq!(parse_mobile_delta_items_uri_or_json(&uri_reversed).unwrap().len(), 2);
        assert_eq!(
            extract_sync_delta_target(&uri_reversed).as_deref(),
            Some(registered_did)
        );

        // Canonical L1 DID and registered device DID both validate;
        // absent/empty targets remain accepted for legacy exports.
        assert!(validate_sync_delta_target(Some(&l1_did), &l1_did, &registered).is_ok());
        assert!(validate_sync_delta_target(Some(registered_did), &l1_did, &registered).is_ok());
        assert!(validate_sync_delta_target(None, &l1_did, &registered).is_ok());
        assert!(validate_sync_delta_target(Some(""), &l1_did, &registered).is_ok());
        assert_eq!(extract_sync_delta_target("iyouhome://sync?delta=abc&target="), None);

        // A target for a different vault is rejected with a clear error.
        let foreign_did = crate::vault::derive_deterministic_keypair(&[0x99u8; 32], 1).did;
        let err = validate_sync_delta_target(Some(&foreign_did), &l1_did, &registered).unwrap_err();
        assert!(err.contains("does not match this vault"), "unexpected: {}", err);
        assert!(err.contains(&foreign_did), "unexpected: {}", err);
    }

    #[test]
    fn test_extract_personas_label_alias_default_active_and_fail_closed() {
        // `label` alias for `name` + `active` defaulting to false.
        let payload = serde_json::json!({
            "personas": [{
                "profile_id": "burner_label",
                "label": "Label Burner",
                "level": 2,
                "derivation_index": 5
            }]
        });
        let personas = extract_personas_from_payload(&payload).unwrap();
        assert_eq!(personas.len(), 1);
        assert_eq!(personas[0].name, "Label Burner");
        assert!(!personas[0].active);

        // `display_name` alias for `name` when `name` is absent.
        let payload = serde_json::json!({
            "personas": [{
                "profile_id": "burner_display",
                "display_name": "Display Burner",
                "level": 2,
                "derivation_index": 6,
                "active": true
            }]
        });
        let personas = extract_personas_from_payload(&payload).unwrap();
        assert_eq!(personas[0].name, "Display Burner");
        assert!(personas[0].active);

        // Both `name` and `display_name` present (desktop wire shape):
        // neither is lost to the alias collision.
        let payload = serde_json::json!({
            "personas": [{
                "profile_id": "burner_both",
                "name": "Wire Name",
                "display_name": "Pretty Name",
                "level": 2,
                "derivation_index": 7,
                "active": false
            }]
        });
        let personas = extract_personas_from_payload(&payload).unwrap();
        assert_eq!(personas[0].name, "Wire Name");
        assert_eq!(personas[0].display_name.as_deref(), Some("Pretty Name"));

        // Non-empty personas array yielding zero valid personas fails closed.
        let bad = serde_json::json!({ "personas": [{ "profile_id": "broken" }] });
        let err = extract_personas_from_payload(&bad).unwrap_err();
        assert!(err.contains("none parsed"), "unexpected: {}", err);
    }

    #[test]
    fn test_remember_event_id_dedupes_and_bounds() {
        let mut order: VecDeque<String> = VecDeque::new();
        let mut set: HashSet<String> = HashSet::new();
        assert!(!remember_event_id(&mut order, &mut set, "evt-1"));
        assert!(remember_event_id(&mut order, &mut set, "evt-1"));
        assert!(!remember_event_id(&mut order, &mut set, ""));
        assert!(!remember_event_id(&mut order, &mut set, "evt-2"));

        // Ring stays bounded at MAX_SEEN_SYNC_EVENT_IDS; evicted ids are
        // forgotten while recent ones still dedupe.
        for i in 0..(MAX_SEEN_SYNC_EVENT_IDS + 4) {
            assert!(!remember_event_id(&mut order, &mut set, &format!("evt-fill-{}", i)));
        }
        assert_eq!(order.len(), MAX_SEEN_SYNC_EVENT_IDS);
        assert!(!remember_event_id(&mut order, &mut set, "evt-1"), "evicted id must be forgotten");
        let recent = format!("evt-fill-{}", MAX_SEEN_SYNC_EVENT_IDS + 3);
        assert!(remember_event_id(&mut order, &mut set, &recent), "recent id must dedupe");
    }
}
