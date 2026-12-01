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

use base64::{engine::general_purpose::STANDARD as base64, Engine as _};
use ed25519_dalek::Verifier as _;
use futures_util::{SinkExt, StreamExt};
use k256::schnorr::{Signature as SecpSignature, SigningKey as SecpSigningKey, VerifyingKey as SecpVerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncDeltaResult {
    pub item_id: String,
    pub personas_imported: usize,
    pub contacts_imported: usize,
    pub success: bool,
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

    Ok(())
}

fn extract_personas_from_payload(payload: &serde_json::Value) -> Vec<PairingManifestPersona> {
    let mut result = Vec::new();

    if let Some(arr) = payload.get("personas").and_then(|v| v.as_array()) {
        for item in arr {
            if let Ok(p) = serde_json::from_value::<PairingManifestPersona>(item.clone()) {
                result.push(p);
            }
        }
    } else if let Some(arr) = payload.as_array() {
        for item in arr {
            if let Ok(p) = serde_json::from_value::<PairingManifestPersona>(item.clone()) {
                result.push(p);
            }
        }
    } else if let Ok(p) = serde_json::from_value::<PairingManifestPersona>(payload.clone()) {
        result.push(p);
    }

    result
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
/// Returns `(personas_imported, updated_profiles_for_sync)`.
pub(crate) fn apply_mobile_persona_delta(
    vault: &mut crate::vault::VaultStore,
    incoming_personas: &[PairingManifestPersona],
) -> Result<(usize, Vec<crate::vault::Profile>), String> {
    if incoming_personas.is_empty() {
        return Ok((0, vec![]));
    }

    let seed = bs58::decode(&vault.root_seed_base58)
        .into_vec()
        .map_err(|_| "Invalid root seed base58".to_string())?;

    let mut personas_imported = 0;
    let mut synced_profiles: Vec<crate::vault::Profile> = Vec::new();

    for p in incoming_personas {
        // Level 2+ check: L0 (Anchor) and L1 (Primary) are desktop-authoritative
        if p.level < 2 || p.derivation_index < 2 {
            continue;
        }

        let (validated_handle, derived_nip05) = resolve_delta_handle_and_nip05(p)?;

        // Existing record: update handle/nip05 metadata on L2+ if changed, otherwise idempotent skip
        if let Some(existing) = vault.profiles.iter_mut().find(|existing| {
            existing.profile_id == p.profile_id || existing.derivation_index == p.derivation_index
        }) {
            if existing.level < 2 || existing.derivation_index < 2 || existing.is_system_reserved {
                continue;
            }
            if validated_handle.is_some()
                && (existing.handle != validated_handle || existing.nip05 != derived_nip05)
            {
                existing.handle = validated_handle;
                existing.nip05 = derived_nip05;
                synced_profiles.push(existing.clone());
                personas_imported += 1;
            }
            continue;
        }

        let kp = crate::vault::derive_deterministic_keypair(&seed, p.derivation_index);
        let nostr_pk = crate::vault::derive_secp256k1_pubkey_hex(&seed, p.derivation_index);
        let profile_name = if p.name.trim().is_empty() {
            format!("Persona {}", p.derivation_index)
        } else {
            p.name.trim().to_string()
        };

        let new_profile = crate::vault::Profile {
            profile_id: p.profile_id.clone(),
            profile_name: profile_name.clone(),
            derivation_index: p.derivation_index,
            did: kp.did,
            credentials: vec![],
            nostr_pubkey_hex: nostr_pk,
            level: p.level,
            is_system_reserved: false,
            active: p.active,
            imported_seed_b58: None,
            imported_nostr_sk_hex: None,
            handle: validated_handle,
            display_name: Some(profile_name),
            avatar_url: None,
            banner_url: None,
            bio: None,
            nip05: derived_nip05,
            linked_credential_ids: vec![],
        };

        synced_profiles.push(new_profile.clone());
        vault.profiles.push(new_profile);
        personas_imported += 1;
    }

    Ok((personas_imported, synced_profiles))
}

/// Import an inbound mobile sync delta (newly created or updated L2+ personas or new contacts)
/// idempotently without overwriting desktop-authoritative L0/L1 records.
pub fn import_mobile_delta(
    app: &AppHandle,
    item: &PendingSyncItem,
) -> Result<SyncDeltaResult, String> {
    let did = item.device_did.trim();
    if did.is_empty() {
        return Err("device_did must not be empty".to_string());
    }

    let store = pairing::load_pairing_store(app)?;
    let device = store
        .devices
        .iter()
        .find(|d| d.device_did == did)
        .ok_or_else(|| format!("Device '{}' is not registered in paired devices", did))?;

    if device.revoked_at.is_some() {
        return Err(format!("Device '{}' is revoked and cannot sync data", did));
    }

    if !item.signature.trim().is_empty() {
        verify_sync_item_signature(item)?;
    }

    let mut personas_imported = 0;
    let mut contacts_imported = 0;

    // 1. Ingest new or updated L2+ Personas (with RFC-006 handle/nip05 validation)
    let incoming_personas = extract_personas_from_payload(&item.payload);
    if !incoming_personas.is_empty() {
        let mut vault = crate::vault::load_vault(app).map_err(|e| e.to_string())?;
        let (imported_count, synced_profiles) =
            apply_mobile_persona_delta(&mut vault, &incoming_personas)?;
        personas_imported = imported_count;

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
    };

    let _ = app.emit("pair://sync-delta", &result);
    Ok(result)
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
    let verification_code = verification_code.trim().to_uppercase();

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

    pairing::seal_seed_for_device(
        app,
        state,
        frame_id,
        mobile_x25519_pub_hex,
        device_did,
        device_name,
        &verification_code,
        mobile_pubkey,
        reauthorize_confirmed,
    )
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
pub async fn publish_sealed_envelope_to_relay(
    relay_url: &str,
    frame_id: &str,
    mobile_pubkey: &str,
    envelope: &SealedSeedEnvelope,
) -> Result<(), String> {
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(relay_url)
        .await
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
    let out_msg = serde_json::json!(["EVENT", signed_event]);
    ws_stream
        .send(Message::Text(out_msg.to_string()))
        .await
        .map_err(|e| format!("Failed to send event to relay: {}", e))?;
    Ok(())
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
    if let Ok((mut ws_stream, _)) = tokio_tungstenite::connect_async(relay_url).await {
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
        let code = val
            .get("verification_code")
            .or_else(|| val.get("code"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_uppercase();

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
                "code" | "verification_code" => code = val.trim().to_uppercase(),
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

    let ws_stream = match tokio_tungstenite::connect_async(&relay_url).await {
        Ok((ws, _)) => ws,
        Err(e) => {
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
    };

    emit_status(
        "connected",
        Some("Listening on relay.iyou.me for companion handshake".to_string()),
    );

    let (mut ws_sender, mut ws_receiver) = ws_stream.split();

    // Subscribe to events: ["REQ", "pair_<frame_id>", {"kinds": [24133], "#d": [frame_id]}, {"kinds": [9113]}]
    let sub_id = format!("pair_{}", frame_id);
    let req_msg = serde_json::json!([
        "REQ",
        sub_id,
        {
            "kinds": [NOSTR_KIND_PAIRING],
            "#d": [frame_id]
        },
        {
            "kinds": [9113]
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
                    _ => break,
                };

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
                                        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(content_str) {
                                            // 1. Inbound Mobile Sync Delta
                                            if parsed.get("item_id").is_some()
                                                || parsed.get("type").and_then(|t| t.as_str()) == Some("sync_delta")
                                            {
                                                if let Ok(sync_item) = serde_json::from_value::<PendingSyncItem>(parsed.clone()) {
                                                    match import_mobile_delta(&app, &sync_item) {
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

                                                    if let Ok(signed_event) = build_signed_nostr_event(
                                                        &ephemeral_signing_key,
                                                        NOSTR_KIND_PAIRING,
                                                        tags,
                                                        &envelope_json,
                                                    ) {
                                                        let out_msg = serde_json::json!(["EVENT", signed_event]);
                                                        let _ = ws_sender.send(Message::Text(out_msg.to_string())).await;
                                                    }

                                                    emit_status(
                                                        "completed",
                                                        Some("Mobile companion paired successfully via relay".to_string()),
                                                    );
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

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let ws_stream = match tokio_tungstenite::connect_async(relay_url).await {
            Ok((ws, _)) => ws,
            Err(e) => {
                eprintln!("[iyou_home] Persistent mesh connect error: {} — retrying in 10s", e);
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(10)) => continue,
                    _ = shutdown_rx.changed() => break,
                }
            }
        };

        let (mut ws_sender, mut ws_receiver) = ws_stream.split();
        let sub_id = "iyou_mesh_pairing";
        let req_msg = serde_json::json!([
            "REQ",
            sub_id,
            {
                "kinds": [NOSTR_KIND_PAIRING],
                "#t": ["iyou-device-unpair"]
            },
            {
                "kinds": [9113]
            }
        ]);

        if let Err(e) = ws_sender.send(Message::Text(req_msg.to_string())).await {
            eprintln!("[iyou_home] Failed to subscribe to persistent mesh: {}", e);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => continue,
                _ = shutdown_rx.changed() => break,
            }
        }

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    let _ = ws_sender.send(Message::Text(serde_json::json!(["CLOSE", sub_id]).to_string())).await;
                    return;
                }
                msg = ws_receiver.next() => {
                    let msg = match msg {
                        Some(Ok(m)) => m,
                        _ => break,
                    };

                    if let Message::Text(text) = msg {
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                            if val.get(0).and_then(|v| v.as_str()) == Some("EVENT")
                                && val.get(1).and_then(|v| v.as_str()) == Some(sub_id)
                            {
                                if let Some(event) = val.get(2) {
                                    process_persistent_mesh_event(&app, event);
                                }
                            }
                        }
                    }
                }
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(3)) => {},
            _ = shutdown_rx.changed() => break,
        }
    }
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

        let personas = extract_personas_from_payload(&payload);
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

        let incoming = extract_personas_from_payload(&payload);
        let (count, synced) = apply_mobile_persona_delta(&mut vault, &incoming).unwrap();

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
        let update_incoming = extract_personas_from_payload(&update_payload);
        let (upd_count, upd_synced) =
            apply_mobile_persona_delta(&mut vault, &update_incoming).unwrap();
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
        let bad_incoming = extract_personas_from_payload(&bad_payload);
        assert!(apply_mobile_persona_delta(&mut vault, &bad_incoming).is_err());
        assert!(vault.profiles.iter().all(|p| p.profile_id != "mobile_burner_8"));
    }
}
