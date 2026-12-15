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

//! Offline device-pairing handshake for mobile vault companions.
//!
//! Flow: the desktop displays an offline QR deep link carrying an ephemeral
//! X25519 public key, a 12-byte nonce and a 6-character verification code
//! (5-minute TTL). The mobile companion opens the link, derives a shared
//! secret via ECDH, and the desktop seals the raw root seed under
//! AES-256-GCM with the code as a liveness proof. The raw seed never crosses
//! the frontend — only the sealed ciphertext envelope is returned.

use aes_gcm::aead::{Aead, AeadCore as _};
use aes_gcm::{Aes256Gcm, KeyInit as _};
use base64::{engine::general_purpose::STANDARD as base64, Engine as _};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter as _, Manager};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::vault;

/// Domain-separation label bound into every HKDF key expansion for pairing.
pub const PAIRING_HKDF_INFO: &[u8] = b"iyou-home/pair/v1";

/// Domain-separation label for post-pairing manifest sync envelopes. The
/// encryption key is derived from the shared 32-byte root seed (mobile already
/// holds it after full companion pairing), so no X25519 frame is needed.
pub const MANIFEST_SYNC_HKDF_INFO: &[u8] = b"iyou-home/manifest-sync/v1";

/// Lifetime of an un-completed pairing frame in seconds.
pub const PAIR_FRAME_TTL_SECS: u64 = 300;

// ---------- Schema ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedDeviceRecord {
    pub device_id: String,
    pub device_did: String,
    pub device_name: String,
    pub paired_at: u64,
    pub last_seen_at: u64,
    pub revoked_at: Option<u64>,
    #[serde(default)]
    pub reauthorized_at: Option<u64>,
    #[serde(default)]
    pub device_nostr_pubkey_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PairingStore {
    pub devices: Vec<PairedDeviceRecord>,
}

/// A single in-progress handshake. Held in memory only; never persisted.
/// `ephemeral_secret` is zeroized on drop.
pub struct ActivePairFrame {
    pub frame_id: String,
    pub ephemeral_secret: Zeroizing<[u8; 32]>,
    #[allow(dead_code)] // surfaced to the mobile companion via the deep link
    pub ephemeral_pub_hex: String,
    pub nonce: [u8; 12],
    pub verification_code: String,
    pub expires_at: u64,
    pub pending_mobile_pubkey: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReauthRequiredPayload {
    pub frame_id: String,
    pub device_did: String,
    pub device_name: String,
    pub revoked_at: u64,
    pub verification_code: String,
    pub mobile_x25519_pub_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SealOutcome {
    Sealed {
        envelope: SealedSeedEnvelope,
        pending_mobile_pubkey: Option<String>,
    },
    ReauthRequired(ReauthRequiredPayload),
}

pub struct PairFrameState {
    pub frames: Mutex<HashMap<String, ActivePairFrame>>,
    pub cancel_senders: Mutex<HashMap<String, tokio::sync::oneshot::Sender<()>>>,
}

impl Default for PairFrameState {
    fn default() -> Self {
        Self {
            frames: Mutex::new(HashMap::new()),
            cancel_senders: Mutex::new(HashMap::new()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairFrameResponse {
    pub frame_id: String,
    pub verification_code: String,
    pub qr_png_b64: String,
    pub expires_at: u64,
}

/// Wire envelope handed to the mobile companion. Only ciphertext crosses the
/// frontend; decryption happens exclusively on the remote device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedSeedEnvelope {
    pub frame_id: String,
    pub device_did: String,
    pub iv_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairingManifestPersona {
    pub profile_id: String,
    #[serde(alias = "label", alias = "display_name")]
    pub name: String,
    pub level: u8,
    pub derivation_index: u32,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub is_dependent_leaf: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nip05: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bio: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nostr_pubkey_hex: Option<String>,
}

/// Manual `Deserialize` for `PairingManifestPersona`.
/// `name` accepts the wire aliases `label` and `display_name` (first
/// present wins), while `display_name` remains its own field — a derived
/// impl cannot express that, because a payload carrying both `name` and
/// `display_name` would fail as a duplicate `name` field. `active`
/// defaults to `false` when absent (mobile payloads may omit it).
impl<'de> Deserialize<'de> for PairingManifestPersona {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct PersonaVisitor;
        impl<'de> serde::de::Visitor<'de> for PersonaVisitor {
            type Value = PairingManifestPersona;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a pairing manifest persona object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut profile_id: Option<String> = None;
                let mut name: Option<String> = None;
                let mut level: Option<u8> = None;
                let mut derivation_index: Option<u32> = None;
                let mut active = false;
                let mut is_dependent_leaf = false;
                let mut handle: Option<String> = None;
                let mut nip05: Option<String> = None;
                let mut display_name: Option<String> = None;
                let mut avatar_url: Option<String> = None;
                let mut banner_url: Option<String> = None;
                let mut bio: Option<String> = None;
                let mut did_key: Option<String> = None;
                let mut nostr_pubkey_hex: Option<String> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "profile_id" => profile_id = Some(map.next_value()?),
                        "name" | "label" | "display_name" => {
                            let value: Option<String> = map.next_value()?;
                            if let Some(text) = value {
                                if name.is_none() {
                                    name = Some(text.clone());
                                }
                                if key == "display_name" && display_name.is_none() {
                                    display_name = Some(text);
                                }
                            }
                        }
                        "level" => level = Some(map.next_value()?),
                        "derivation_index" => derivation_index = Some(map.next_value()?),
                        "active" => active = map.next_value()?,
                        "is_dependent_leaf" => is_dependent_leaf = map.next_value()?,
                        "handle" => handle = map.next_value()?,
                        "nip05" => nip05 = map.next_value()?,
                        "avatar_url" => avatar_url = map.next_value()?,
                        "banner_url" => banner_url = map.next_value()?,
                        "bio" => bio = map.next_value()?,
                        "did_key" => did_key = map.next_value()?,
                        "nostr_pubkey_hex" => nostr_pubkey_hex = map.next_value()?,
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }

                Ok(PairingManifestPersona {
                    profile_id: profile_id
                        .ok_or_else(|| serde::de::Error::missing_field("profile_id"))?,
                    name: name.ok_or_else(|| serde::de::Error::missing_field("name"))?,
                    level: level.ok_or_else(|| serde::de::Error::missing_field("level"))?,
                    derivation_index: derivation_index
                        .ok_or_else(|| serde::de::Error::missing_field("derivation_index"))?,
                    active,
                    is_dependent_leaf,
                    handle,
                    nip05,
                    display_name,
                    avatar_url,
                    banner_url,
                    bio,
                    did_key,
                    nostr_pubkey_hex,
                })
            }
        }
        deserializer.deserialize_map(PersonaVisitor)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingManifestV2 {
    pub ver: u8, // 2
    pub root_seed_hex: String,
    pub personas: Vec<PairingManifestPersona>,
    pub contacts: Vec<serde_json::Value>,
}

/// Project vault personas to wire personas (strictly excluding the Level 0
/// Master Root Anchor). Shared by the initial pairing manifest and the
/// post-pairing manifest-sync payload so both carry identical metadata.
pub fn personas_from_vault(
    vault_store: &crate::vault::VaultStore,
) -> Vec<PairingManifestPersona> {
    vault_store
        .profiles
        .iter()
        .filter(|p| p.level >= 1 && p.derivation_index >= 1 && !p.is_system_reserved)
        .map(|p| {
            let normalized_handle = p
                .handle
                .as_deref()
                .and_then(|raw| crate::vault::normalize_profile_handle(raw).ok());
            let derived_nip05 = normalized_handle
                .as_deref()
                .map(crate::vault::derive_nip05)
                .or_else(|| p.nip05.clone());
            PairingManifestPersona {
                profile_id: p.profile_id.clone(),
                name: p.profile_name.clone(),
                level: p.level,
                derivation_index: p.derivation_index,
                active: p.active,
                is_dependent_leaf: false,
                handle: normalized_handle,
                nip05: derived_nip05,
                display_name: p.display_name.clone(),
                avatar_url: p.avatar_url.clone(),
                banner_url: p.banner_url.clone(),
                bio: p.bio.clone(),
                did_key: Some(p.did.clone()),
                nostr_pubkey_hex: Some(p.nostr_pubkey_hex.clone()),
            }
        })
        .collect()
}

/// Construct the v2 pairing manifest carrying the root seed, persona profiles
/// (strictly excluding Level 0 Master Root Anchor), and local contact graph.
pub fn build_pairing_manifest_v2(
    vault_store: &crate::vault::VaultStore,
    contact_store: &crate::contacts::ContactStore,
) -> Result<PairingManifestV2, String> {
    let seed = crate::vault::decode_root_seed(vault_store)?;
    let personas = personas_from_vault(vault_store);
    let contacts = contact_store
        .contacts
        .iter()
        .filter_map(|c| serde_json::to_value(c).ok())
        .collect();

    Ok(PairingManifestV2 {
        ver: 2,
        root_seed_hex: hex::encode(seed),
        personas,
        contacts,
    })
}

/// Post-pairing manifest-sync plaintext. Carries the full non-L0 persona
/// snapshot (keyed by `profile_id` on the receiver) but **never** the root
/// seed: the paired mobile already holds it from the initial pairing.
/// `removed_profile_ids` propagates desktop deletions to the companion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestSyncPayload {
    pub ver: u8, // 1
    pub exported_at: u64,
    pub personas: Vec<PairingManifestPersona>,
    #[serde(default)]
    pub removed_profile_ids: Vec<String>,
    /// Desktop's canonical L1 DID (shared-seed derivation index 1), so a
    /// reinstalled mobile companion can automatically restore
    /// `pairedHomeDeviceDid` on `Sync Now` pull. Absent on legacy payloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_device_did: Option<String>,
}

/// Normalize a user/mobiled-supplied verification code: trim whitespace,
/// strip internal spaces and hyphens, and ASCII-uppercase the remainder.
/// Accepts e.g. `"geck3b"`, `"gec-k3b"`, and `" GEC K3B "` all as `"GECK3B"`.
pub fn normalize_verification_code(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase()
}

/// Build a manifest-sync payload from the current vault snapshot.
pub fn build_manifest_sync_payload(
    vault_store: &crate::vault::VaultStore,
    removed_profile_ids: &[String],
) -> ManifestSyncPayload {
    // Canonical home DID: the shared-seed L1 derivation (index 1) — the same
    // DID mobile companions target for `kind: 30078` manifest sync after a
    // reinstall. Fall back to the vault's public (Level 1) persona DID when
    // the root seed cannot be decoded (e.g. synthetic test vaults).
    let home_device_did = crate::vault::decode_root_seed(vault_store)
        .ok()
        .filter(|seed| seed.len() == 32)
        .map(|seed| crate::vault::derive_deterministic_keypair(&seed, 1).did)
        .or_else(|| vault_store.public_persona().map(|p| p.did.clone()));
    ManifestSyncPayload {
        ver: 1,
        exported_at: unix_now(),
        personas: personas_from_vault(vault_store),
        removed_profile_ids: removed_profile_ids.to_vec(),
        home_device_did,
    }
}

/// Authenticated-encryption envelope for one paired device. Keyed from the
/// shared root seed, so only that device's enclave can open it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestSyncEnvelope {
    pub ver: u8, // 1
    pub device_did: String,
    pub exported_at: u64,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

fn manifest_sync_aad(device_did: &str, exported_at: u64) -> String {
    format!("{}\0iyou-home-manifest-sync\0{}", device_did, exported_at)
}

fn derive_manifest_sync_key(root_seed: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, String> {
    let hk = Hkdf::<Sha256>::new(None, root_seed.as_slice());
    let mut key = [0u8; 32];
    hk.expand(MANIFEST_SYNC_HKDF_INFO, &mut key)
        .map_err(|e| format!("HKDF expand failed: {}", e))?;
    Ok(Zeroizing::new(key))
}

/// Seal a manifest-sync payload for `device_did` under a key derived from the
/// shared root seed (HKDF-SHA256, `iyou-home/manifest-sync/v1`) with a fresh
/// random 12-byte AES-256-GCM nonce.
pub fn seal_manifest_sync_envelope(
    root_seed: &[u8; 32],
    device_did: &str,
    payload: &ManifestSyncPayload,
) -> Result<ManifestSyncEnvelope, String> {
    let did = device_did.trim();
    if did.is_empty() {
        return Err("device_did must not be empty".to_string());
    }
    let plaintext = serde_json::to_vec(payload)
        .map_err(|e| format!("Manifest sync serialization failed: {}", e))?;
    let key = derive_manifest_sync_key(root_seed)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_slice())
        .map_err(|_| "AES-256-GCM key init failed".to_string())?;
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let aad = manifest_sync_aad(did, payload.exported_at);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            aes_gcm::aead::Payload {
                msg: &plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "Manifest sync seal failed".to_string())?;
    Ok(ManifestSyncEnvelope {
        ver: 1,
        device_did: did.to_string(),
        exported_at: payload.exported_at,
        nonce_b64: base64.encode(nonce.as_slice()),
        ciphertext_b64: base64.encode(&ciphertext),
    })
}

/// Open a manifest-sync envelope with the shared root seed. Fails closed on
/// wrong seed, wrong device (AAD binding), or tampered ciphertext.
/// Exercised by unit tests and cross-platform vector verification; desktop
/// itself only seals outbound envelopes.
#[allow(dead_code)]
pub fn open_manifest_sync_envelope(
    root_seed: &[u8; 32],
    envelope: &ManifestSyncEnvelope,
) -> Result<ManifestSyncPayload, String> {
    if envelope.ver != 1 {
        return Err(format!("Unsupported manifest sync envelope ver: {}", envelope.ver));
    }
    let nonce_bytes = base64
        .decode(envelope.nonce_b64.trim())
        .map_err(|_| "Invalid manifest sync nonce encoding".to_string())?;
    if nonce_bytes.len() != 12 {
        return Err("Manifest sync nonce must be exactly 12 bytes".to_string());
    }
    let ciphertext = base64
        .decode(envelope.ciphertext_b64.trim())
        .map_err(|_| "Invalid manifest sync ciphertext encoding".to_string())?;
    let key = derive_manifest_sync_key(root_seed)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_slice())
        .map_err(|_| "AES-256-GCM key init failed".to_string())?;
    let aad = manifest_sync_aad(envelope.device_did.trim(), envelope.exported_at);
    let plaintext = cipher
        .decrypt(
            aes_gcm::Nonce::from_slice(&nonce_bytes),
            aes_gcm::aead::Payload {
                msg: &ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "Manifest sync open failed — wrong seed, device, or tampered envelope".to_string())?;
    let payload: ManifestSyncPayload = serde_json::from_slice(&plaintext)
        .map_err(|e| format!("Manifest sync payload parse failed: {}", e))?;
    if payload.exported_at != envelope.exported_at {
        return Err("Manifest sync exported_at mismatch between envelope and payload".to_string());
    }
    Ok(payload)
}

/// Offline QR URI for a sealed manifest-sync envelope (personas-only payload
/// keeps QR density scannable). Mirrors `export_sealed_envelope_uri`.
pub fn export_manifest_sync_uri(envelope: &ManifestSyncEnvelope) -> Result<String, String> {
    let json = serde_json::to_string(envelope)
        .map_err(|e| format!("Manifest sync envelope serialization failed: {}", e))?;
    Ok(format!(
        "iyouhome://manifest-sync?payload={}",
        percent_encode(&base64.encode(json.as_bytes()))
    ))
}

// ---------- Helpers ----------

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_x25519_pub(hex_str: &str) -> Result<PublicKey, String> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|_| "Invalid x25519 public key encoding".to_string())?;
    if bytes.len() != 32 {
        return Err("x25519 public key must be exactly 32 bytes".to_string());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(PublicKey::from(arr))
}

/// 6-character code from an unambiguous alphabet (no 0/O/1/I).
fn generate_verification_code() -> String {
    const ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";
    let mut rng = OsRng;
    let mut code = String::with_capacity(6);
    for _ in 0..6 {
        let idx = rand::Rng::gen_range(&mut rng, 0..ALPHABET.len());
        code.push(ALPHABET[idx] as char);
    }
    code
}

// ---------- QR / PNG rendering ----------

/// Render an offline deep-link URI as a base64-encoded PNG data URL.
/// Dense URIs (>256 bytes, e.g. sealed-seed / manifest-sync envelopes) use
/// `EcLevel::L` to cut module count ~20–25% for camera scannability; short
/// URIs keep the default `EcLevel::M` robustness.
pub fn render_qr_png_b64(uri: &str) -> Result<String, String> {
    let code = if uri.len() > 256 {
        qrcode::QrCode::with_error_correction_level(uri.as_bytes(), qrcode::EcLevel::L)
    } else {
        qrcode::QrCode::new(uri.as_bytes())
    }
    .map_err(|e| format!("QR encode failed: {}", e))?;
    let modules = code.to_colors();
    let n = code.width();

    const QUIET_ZONE: usize = 4;
    const MODULE_PX: u32 = 8;
    let dim = u32::try_from(n + 2 * QUIET_ZONE)
        .unwrap_or(0)
        .saturating_mul(MODULE_PX);
    let dimu = dim as usize;

    let mut raw = vec![255u8; dimu * dimu];
    for my in 0..n {
        for mx in 0..n {
            if modules[my * n + mx] == qrcode::types::Color::Dark {
                let ox = (mx + QUIET_ZONE) * MODULE_PX as usize;
                let oy = (my + QUIET_ZONE) * MODULE_PX as usize;
                for y in 0..MODULE_PX as usize {
                    for x in 0..MODULE_PX as usize {
                        raw[(oy + y) * dimu + ox + x] = 0;
                    }
                }
            }
        }
    }

    let png = encode_png_grayscale(&raw, dim, dim)?;
    Ok(format!("data:image/png;base64,{}", base64.encode(&png)))
}

/// Minimal standalone PNG encoder for 8-bit grayscale buffers (no codec deps).
fn encode_png_grayscale(pixels: &[u8], width: u32, height: u32) -> Result<Vec<u8>, String> {
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;

    let w = width as usize;
    let h = height as usize;
    if pixels.len() != w * h {
        return Err("Pixel buffer length does not match dimensions".to_string());
    }

    let mut scanlines = Vec::with_capacity(pixels.len() + h);
    for y in 0..h {
        scanlines.push(0u8);
        scanlines.extend_from_slice(&pixels[y * w..(y + 1) * w]);
    }

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&scanlines)
        .map_err(|e| format!("PNG deflate failed: {}", e))?;
    let compressed = enc.finish().map_err(|e| format!("PNG deflate failed: {}", e))?;

    let mut out = Vec::with_capacity(compressed.len() + 64);
    out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    // bit depth 8, color type 0 (grayscale), compression 0, filter 0, interlace 0
    ihdr.extend_from_slice(&[8, 0, 0, 0, 0]);
    write_png_chunk(&mut out, b"IHDR", &ihdr);
    write_png_chunk(&mut out, b"IDAT", &compressed);
    write_png_chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

fn write_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(kind);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32fast::hash(&crc_input).to_be_bytes());
}

// ---------- Persistence ----------

pub fn get_pairing_path(app: &AppHandle) -> PathBuf {
    let mut path = app
        .path()
        .app_local_data_dir()
        .unwrap_or_else(|_| PathBuf::from("."));
    path.push("pairing.json");
    path
}

/// Missing file is a normal first-run state (empty store). A corrupt file is
/// quarantined to `pairing.json.corrupt_<ts>.bak` and surfaced as an error —
/// never silently regenerated, matching contacts.json semantics.
pub fn load_pairing_store(app: &AppHandle) -> Result<PairingStore, String> {
    load_pairing_store_from_path(&get_pairing_path(app))
}

pub fn load_pairing_store_from_path(path: &Path) -> Result<PairingStore, String> {
    if !path.exists() {
        return Ok(PairingStore::default());
    }
    let raw = fs::read(path).map_err(|e| format!("Failed to read pairing store: {}", e))?;
    let parse_err = |detail: String| -> String {
        match vault::quarantine_corrupt_vault(path) {
            Ok(backup) => format!(
                "Pairing store corrupt (quarantined to {}): {}",
                backup.display(),
                detail
            ),
            Err(q) => format!("Pairing store corrupt (quarantine failed: {}): {}", q, detail),
        }
    };
    serde_json::from_slice::<PairingStore>(&raw)
        .map_err(|e| parse_err(format!("Failed to parse pairing store: {}", e)))
}

pub fn save_pairing_store_to_path(path: &Path, store: &PairingStore) -> Result<(), String> {
    let json = serde_json::to_string(store)
        .map_err(|e| format!("Pairing store serialization error: {}", e))?;
    vault::atomic_write_bytes(path, json.as_bytes())
}

pub fn save_pairing_store(app: &AppHandle, store: &PairingStore) -> Result<(), String> {
    save_pairing_store_to_path(&get_pairing_path(app), store)
}

// ---------- Pairing lifecycle ----------

pub fn percent_encode(s: &str) -> String {
    let mut res = String::with_capacity(s.len());
    for byte in s.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                res.push(byte as char);
            }
            _ => {
                res.push_str(&format!("%{:02X}", byte));
            }
        }
    }
    res
}

pub fn percent_decode(s: &str) -> Result<String, String> {
    let mut bytes = Vec::with_capacity(s.len());
    let mut chars = s.bytes();
    while let Some(b) = chars.next() {
        if b == b'%' {
            let h1 = chars.next().ok_or_else(|| "Invalid percent encoding".to_string())?;
            let h2 = chars.next().ok_or_else(|| "Invalid percent encoding".to_string())?;
            let hex_bytes = [h1, h2];
            let hex_str = std::str::from_utf8(&hex_bytes)
                .map_err(|_| "Invalid UTF-8 in hex".to_string())?;
            let val = u8::from_str_radix(hex_str, 16)
                .map_err(|_| "Invalid hex in percent encoding".to_string())?;
            bytes.push(val);
        } else if b == b'+' {
            bytes.push(b' ');
        } else {
            bytes.push(b);
        }
    }
    String::from_utf8(bytes).map_err(|e| format!("Invalid UTF-8: {}", e))
}

pub fn export_sealed_envelope_uri(envelope: &SealedSeedEnvelope) -> String {
    format!(
        "iyouhome://pair-sealed?frame_id={}&did={}&iv={}&ct={}&ver=1",
        envelope.frame_id,
        percent_encode(&envelope.device_did),
        percent_encode(&envelope.iv_b64),
        percent_encode(&envelope.ciphertext_b64),
    )
}

pub fn export_sealed_envelope_qr(envelope: &SealedSeedEnvelope) -> Result<String, String> {
    let uri = export_sealed_envelope_uri(envelope);
    render_qr_png_b64(&uri)
}

/// Begin a new pairing frame: ephemeral X25519 keypair, 12-byte nonce,
/// 6-character code, 5-minute expiry, and an offline PNG QR deep link.
pub fn begin_pairing(state: &PairFrameState) -> Result<PairFrameResponse, String> {
    let now = unix_now();
    {
        let mut guard = state
            .frames
            .lock()
            .map_err(|_| "Pairing state poisoned".to_string())?;
        guard.retain(|_, f| f.expires_at > now);
    }

    let frame_id = uuid::Uuid::new_v4().to_string();

    let mut secret_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut secret_bytes);
    let secret = StaticSecret::from(secret_bytes);
    let pub_hex = hex::encode(PublicKey::from(&secret).as_bytes());

    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let verification_code = generate_verification_code();
    let expires_at = now + PAIR_FRAME_TTL_SECS;

    let deep_link = format!(
        "iyouhome://pair?frame_id={}&x25519={}&nonce={}&relay=wss://relay.iyou.me&ver=1",
        frame_id,
        pub_hex,
        hex::encode(&nonce)
    );
    let qr_png_b64 = render_qr_png_b64(&deep_link)?;

    {
        let mut guard = state
            .frames
            .lock()
            .map_err(|_| "Pairing state poisoned".to_string())?;
        guard.insert(
            frame_id.clone(),
            ActivePairFrame {
                frame_id: frame_id.clone(),
                ephemeral_secret: Zeroizing::new(secret_bytes),
                ephemeral_pub_hex: pub_hex,
                nonce,
                verification_code: verification_code.clone(),
                expires_at,
                pending_mobile_pubkey: None,
            },
        );
    }

    Ok(PairFrameResponse {
        frame_id,
        verification_code,
        qr_png_b64,
        expires_at,
    })
}

/// Immediately cancel an active pairing frame and its background relay listener.
pub fn cancel_pairing(state: &PairFrameState, frame_id: &str) -> Result<(), String> {
    if let Ok(mut guard) = state.frames.lock() {
        guard.remove(frame_id);
    }
    if let Ok(mut senders) = state.cancel_senders.lock() {
        if let Some(tx) = senders.remove(frame_id) {
            let _ = tx.send(());
        }
    }
    Ok(())
}

/// Sealing core, independent of app/vault wiring so it is unit-testable.
/// `device_did` is bound as AAD and cross-checked by the receiver.
pub fn seal_seed_frame(
    frame: &ActivePairFrame,
    mobile_x25519_pub_hex: &str,
    device_did: &str,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let did = device_did.trim();
    if did.is_empty() {
        return Err("device_did must not be empty".to_string());
    }
    let mobile_pub = parse_x25519_pub(mobile_x25519_pub_hex)?;

    let secret = StaticSecret::from(*frame.ephemeral_secret);
    let shared = secret.diffie_hellman(&mobile_pub);

    let hk = Hkdf::<Sha256>::new(Some(&frame.nonce[..]), shared.as_bytes());
    let mut key = [0u8; 32];
    hk.expand(PAIRING_HKDF_INFO, &mut key)
        .map_err(|e| format!("HKDF expand failed: {}", e))?;
    let key = Zeroizing::new(key);

    let cipher = Aes256Gcm::new_from_slice(key.as_slice())
        .map_err(|_| "AES-256-GCM key init failed".to_string())?;
    let gcm_nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let aad = format!("{}\0{}", did, frame.frame_id);
    let ciphertext = cipher
        .encrypt(
            &gcm_nonce,
            aes_gcm::aead::Payload {
                msg: payload,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "Seal failed — abandoning seed transit".to_string())?;

    let envelope = SealedSeedEnvelope {
        frame_id: frame.frame_id.clone(),
        device_did: did.to_string(),
        iv_b64: base64.encode(gcm_nonce.as_slice()),
        ciphertext_b64: base64.encode(&ciphertext),
    };
    serde_json::to_vec(&envelope).map_err(|e| format!("Envelope serialization failed: {}", e))
}

/// Consume a live frame, verify freshness + verification code, load the vault
/// root seed, personas, and contacts, and seal the v2 manifest for the mobile
/// device's X25519 key.
///
/// If `device_did` was previously revoked and `reauthorize_confirmed` is false,
/// the frame is preserved in memory and `SealOutcome::ReauthRequired` is returned.
pub fn seal_seed_for_device(
    app: &AppHandle,
    state: &PairFrameState,
    frame_id: &str,
    mobile_x25519_pub_hex: &str,
    device_did: &str,
    device_name: &str,
    verification_code: &str,
    mobile_pubkey: Option<&str>,
    reauthorize_confirmed: bool,
) -> Result<SealOutcome, String> {
    let now = unix_now();
    let did = device_did.trim();
    if did.is_empty() {
        return Err("device_did must not be empty".to_string());
    }

    // Step A: Inspect the live frame under lock without removing it yet.
    {
        let mut guard = state
            .frames
            .lock()
            .map_err(|_| "Pairing state poisoned".to_string())?;
        let frame = guard
            .get_mut(frame_id)
            .ok_or_else(|| "Pairing frame not found — expired or already used".to_string())?;

        if now >= frame.expires_at {
            return Err("Pairing frame expired — refresh the QR code".to_string());
        }
        if frame.verification_code != normalize_verification_code(verification_code) {
            return Err("Verification code mismatch".to_string());
        }

        if let Some(mpk) = mobile_pubkey {
            frame.pending_mobile_pubkey = Some(mpk.to_string());
        }
    }

    // Step B: Check pairing store for revoked status. The fail-closed gate is
    // factored out so its frame-preserving behavior is unit-testable (§5.5.3).
    let store = load_pairing_store(app)?;
    if let Some(payload) = reauth_required_for_device(
        state,
        &store,
        frame_id,
        did,
        device_name,
        mobile_x25519_pub_hex,
        verification_code,
        reauthorize_confirmed,
    )? {
        // Return ReauthRequired WITHOUT burning frame_id.
        return Ok(SealOutcome::ReauthRequired(payload));
    }

    // Step C: Re-authorization is confirmed (or greenfield/unrevoked device). Consume frame and seal!
    let (frame, pending_pubkey) = {
        let mut guard = state
            .frames
            .lock()
            .map_err(|_| "Pairing state poisoned".to_string())?;
        let frame = guard
            .remove(frame_id)
            .ok_or_else(|| "Pairing frame not found — expired or already used".to_string())?;
        let pending = frame.pending_mobile_pubkey.clone();
        (frame, pending)
    };

    let vault_store = vault::load_vault(app).map_err(|e| e.to_string())?;
    let contact_store = crate::contacts::load_contact_store(app).unwrap_or_default();
    let manifest = build_pairing_manifest_v2(&vault_store, &contact_store)?;
    let manifest_bytes = serde_json::to_vec(&manifest)
        .map_err(|e| format!("Manifest serialization failed: {}", e))?;
    let payload = Zeroizing::new(manifest_bytes);
    let envelope_bytes = seal_seed_frame(&frame, mobile_x25519_pub_hex, did, &payload)?;
    let envelope: SealedSeedEnvelope = serde_json::from_slice(&envelope_bytes)
        .map_err(|e| format!("Failed to parse sealed seed envelope: {}", e))?;

    // Step D: Confirm pairing in store (with allow_reauthorize = true)
    let nostr_pk = mobile_pubkey
        .map(|s| s.to_string())
        .or_else(|| pending_pubkey.clone());
    let _ = confirm_pairing(
        app,
        state,
        frame_id,
        did,
        device_name,
        nostr_pk,
        true,
    )?;

    Ok(SealOutcome::Sealed {
        envelope,
        pending_mobile_pubkey: pending_pubkey,
    })
}

/// Bind a mobile device DID to this vault and persist it.
/// If `allow_reauthorize` is false, attempting to re-pair a revoked device fails with
/// `ERR_REVOKED_REAUTH_REQUIRED`. When true, resurrects the device and stamps `reauthorized_at`.
pub fn confirm_pairing(
    app: &AppHandle,
    state: &PairFrameState,
    frame_id: &str,
    device_did: &str,
    device_name: &str,
    device_nostr_pubkey_hex: Option<String>,
    allow_reauthorize: bool,
) -> Result<PairedDeviceRecord, String> {
    if let Ok(mut guard) = state.frames.lock() {
        guard.remove(frame_id);
    }
    if let Ok(mut senders) = state.cancel_senders.lock() {
        if let Some(tx) = senders.remove(frame_id) {
            let _ = tx.send(());
        }
    }

    let did = device_did.trim().to_string();
    if did.is_empty() {
        return Err("device_did must not be empty".to_string());
    }
    let name = device_name.trim().to_string();
    if name.is_empty() {
        return Err("device_name must not be empty".to_string());
    }

    let now = unix_now();
    let mut store = load_pairing_store(app)?;

    let record = if let Some(existing) = store.devices.iter_mut().find(|d| d.device_did == did) {
        if existing.revoked_at.is_some() && !allow_reauthorize {
            return Err("ERR_REVOKED_REAUTH_REQUIRED".to_string());
        }
        existing.device_name = name;
        if existing.revoked_at.is_some() && allow_reauthorize {
            reauthorize_device_record(existing, now);
        }
        if device_nostr_pubkey_hex.is_some() {
            existing.device_nostr_pubkey_hex = device_nostr_pubkey_hex;
        }
        existing.last_seen_at = now;
        existing.clone()
    } else {
        let record = PairedDeviceRecord {
            device_id: uuid::Uuid::new_v4().to_string(),
            device_did: did,
            device_name: name,
            paired_at: now,
            last_seen_at: now,
            revoked_at: None,
            reauthorized_at: None,
            device_nostr_pubkey_hex,
        };
        store.devices.push(record.clone());
        record
    };

    save_pairing_store(app, &store)?;
    let _ = app.emit("pair://status", &record);
    Ok(record)
}

pub fn list_devices(app: &AppHandle) -> Result<Vec<PairedDeviceRecord>, String> {
    let mut devices = load_pairing_store(app)?.devices;
    devices.sort_by(|a, b| b.paired_at.cmp(&a.paired_at));
    Ok(devices)
}

pub fn revoke_device(app: &AppHandle, device_id: &str) -> Result<bool, String> {
    let now = unix_now();
    let mut store = load_pairing_store(app)?;
    let mut found = false;
    for d in store.devices.iter_mut() {
        if d.device_id == device_id || d.device_did == device_id {
            if d.revoked_at.is_none() {
                d.revoked_at = Some(now);
            }
            found = true;
        }
    }
    if !found {
        return Err("No such paired device".to_string());
    }
    save_pairing_store(app, &store)?;
    let _ = app.emit("pair://status", serde_json::json!({ "revoked": device_id }));
    Ok(true)
}

pub fn remove_device(app: &AppHandle, device_id_or_did: &str) -> Result<bool, String> {
    let target = device_id_or_did.trim();
    if target.is_empty() {
        return Err("device identifier must not be empty".to_string());
    }
    let mut store = load_pairing_store(app)?;
    if !prune_device_record(&mut store, target) {
        return Err(format!("No paired device matching '{}'", target));
    }
    save_pairing_store(app, &store)?;
    let _ = app.emit("pair://status", serde_json::json!({ "removed": target }));
    Ok(true)
}

// ---------- §5.5 trust-boundary primitives (unit-testable, no AppHandle) ----------

/// §5.5.3 fail-closed physical re-authorization gate.
///
/// Returns `Some(payload)` when a previously revoked device tries to seal a
/// manifest without an explicit re-authorization confirmation. The live frame
/// is deliberately only *read* here — it is never removed — so the same
/// `frame_id` survives the re-authorization round trip. A post-re-auth seal
/// consumes the frame later in `seal_seed_for_device`.
pub fn reauth_required_for_device(
    state: &PairFrameState,
    store: &PairingStore,
    frame_id: &str,
    device_did: &str,
    device_name: &str,
    mobile_x25519_pub_hex: &str,
    verification_code: &str,
    reauthorize_confirmed: bool,
) -> Result<Option<ReauthRequiredPayload>, String> {
    let did = device_did.trim();
    let device = match store.devices.iter().find(|d| d.device_did == did) {
        Some(d) => d,
        None => return Ok(None),
    };
    let revoked_at = match device.revoked_at {
        Some(ts) => ts,
        None => return Ok(None),
    };
    if reauthorize_confirmed {
        return Ok(None);
    }

    // Peek at the frame; do NOT remove it. The 300s TTL and 6-char code were
    // already validated by the caller and remain intact for the resumed flow.
    let code = {
        let guard = state
            .frames
            .lock()
            .map_err(|_| "Pairing state poisoned".to_string())?;
        guard
            .get(frame_id)
            .map(|f| f.verification_code.clone())
            .unwrap_or_else(|| normalize_verification_code(verification_code))
    };

    Ok(Some(ReauthRequiredPayload {
        frame_id: frame_id.to_string(),
        device_did: did.to_string(),
        device_name: if device_name.trim().is_empty() {
            device.device_name.clone()
        } else {
            device_name.trim().to_string()
        },
        revoked_at,
        verification_code: code,
        mobile_x25519_pub_hex: mobile_x25519_pub_hex.to_string(),
    }))
}

/// §5.5.3 physical re-authorization: clear `revoked_at` and stamp a fresh
/// `reauthorized_at`. A revoked device can never be quietly un-revoked by a
/// plain UI toggle — the caller only reaches this after a fresh handshake.
pub fn reauthorize_device_record(record: &mut PairedDeviceRecord, now: u64) {
    record.revoked_at = None;
    record.reauthorized_at = Some(now);
    record.last_seen_at = now;
}

/// Prune a paired record by `device_id` or `device_did`. Used by the §5.5.5
/// break-glass workflow to permanently remove a revoked/compromised record
/// from `pairing.json` rather than leaving a lingering tombstone.
pub fn prune_device_record(store: &mut PairingStore, target: &str) -> bool {
    let initial_len = store.devices.len();
    store
        .devices
        .retain(|d| d.device_id != target && d.device_did != target);
    store.devices.len() != initial_len
}

// ---------- tests ----------

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::Payload;
    use aes_gcm::Nonce;

    fn pub_from_hex(s: &str) -> PublicKey {
        let bytes = hex::decode(s).unwrap();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        PublicKey::from(arr)
    }

    #[cfg(test)]
    impl ActivePairFrame {
        fn clone_for_test(&self) -> ActivePairFrame {
            ActivePairFrame {
                frame_id: self.frame_id.clone(),
                ephemeral_secret: Zeroizing::new(*self.ephemeral_secret),
                ephemeral_pub_hex: self.ephemeral_pub_hex.clone(),
                nonce: self.nonce,
                verification_code: self.verification_code.clone(),
                expires_at: self.expires_at,
                pending_mobile_pubkey: self.pending_mobile_pubkey.clone(),
            }
        }
    }

    #[test]
    fn test_begin_pairing_fields() {
        let state = PairFrameState::default();
        let resp = begin_pairing(&state).expect("begin_pairing should succeed");

        assert_eq!(resp.verification_code.len(), 6);
        assert!(resp.verification_code.chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(resp.expires_at > unix_now());
        assert!(resp.expires_at <= unix_now() + PAIR_FRAME_TTL_SECS);

        let png = base64
            .decode(resp.qr_png_b64.strip_prefix("data:image/png;base64,").unwrap())
            .expect("qr_png_b64 must decode");
        assert!(png.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));

        // Frame must be live in the state map with matching public key.
        let guard = state.frames.lock().unwrap();
        let frame = guard.get(&resp.frame_id).expect("frame must be stored");
        assert_eq!(frame.verification_code, resp.verification_code);
        assert_eq!(frame.expires_at, resp.expires_at);
        assert_eq!(frame.ephemeral_pub_hex.len(), 64);
    }

    #[test]
    fn test_deep_link_format() {
        let state = PairFrameState::default();
        let resp = begin_pairing(&state).unwrap();
        let guard = state.frames.lock().unwrap();
        let frame = guard.get(&resp.frame_id).unwrap();
        let uri = format!(
            "iyouhome://pair?frame_id={}&x25519={}&nonce={}&relay=wss://relay.iyou.me&ver=1",
            frame.frame_id,
            frame.ephemeral_pub_hex,
            hex::encode(frame.nonce)
        );
        // The stored public key must match a X25519 public derived from the secret.
        let secret = StaticSecret::from(*frame.ephemeral_secret);
        let derived = hex::encode(PublicKey::from(&secret).as_bytes());
        assert_eq!(uri.contains(&derived), true);
        assert!(uri.contains("relay=wss://relay.iyou.me"));
    }

    #[test]
    fn test_export_sealed_envelope_qr() {
        let envelope = SealedSeedEnvelope {
            frame_id: "test-frame-123".to_string(),
            device_did: "did:key:z6MkuTest123".to_string(),
            iv_b64: "dGVzdC1pdi0xMjM=".to_string(),
            ciphertext_b64: "c2VhbGVkLWNpcGhlcnRleHQ=".to_string(),
        };
        let uri = export_sealed_envelope_uri(&envelope);
        assert!(uri.starts_with("iyouhome://pair-sealed?frame_id=test-frame-123"));
        assert!(uri.contains("did=did%3Akey%3Az6MkuTest123"));
        assert!(uri.contains("iv=dGVzdC1pdi0xMjM%3D"));
        assert!(uri.contains("ct=c2VhbGVkLWNpcGhlcnRleHQ%3D"));
        assert!(uri.ends_with("&ver=1"));

        let qr_b64 = export_sealed_envelope_qr(&envelope).expect("QR encoding must succeed");
        assert!(qr_b64.starts_with("data:image/png;base64,"));
    }

    #[test]
    fn test_cancel_pairing() {
        let state = PairFrameState::default();
        let resp = begin_pairing(&state).unwrap();
        assert!(state.frames.lock().unwrap().contains_key(&resp.frame_id));

        cancel_pairing(&state, &resp.frame_id).expect("cancel_pairing should succeed");
        assert!(!state.frames.lock().unwrap().contains_key(&resp.frame_id));
    }

    #[test]
    fn test_percent_encode_decode() {
        let orig = "did:key:z6Mktest+value/with=symbols";
        let enc = percent_encode(orig);
        assert!(!enc.contains(':'));
        assert!(!enc.contains('+'));
        assert!(!enc.contains('/'));
        assert!(!enc.contains('='));

        let dec = percent_decode(&enc).expect("decode should succeed");
        assert_eq!(dec, orig);
    }

    #[test]
    fn test_seal_roundtrip() {
        let state = PairFrameState::default();
        let resp = begin_pairing(&state).unwrap();
        let guard = state.frames.lock().unwrap();
        let frame = guard.get(&resp.frame_id).unwrap().clone_for_test();

        let mut mobile_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut mobile_bytes);
        let mobile_secret = StaticSecret::from(mobile_bytes);
        let mobile_pub_hex = hex::encode(PublicKey::from(&mobile_secret).as_bytes());

        let envelope_bytes =
            seal_seed_frame(&frame, &mobile_pub_hex, "did:key:testmobile", b"root-seed-32b!!").unwrap();
        let envelope: SealedSeedEnvelope = serde_json::from_slice(&envelope_bytes).unwrap();
        assert_eq!(envelope.device_did, "did:key:testmobile");

        // Decrypt on the mobile side.
        let shared = mobile_secret.diffie_hellman(&pub_from_hex(&frame.ephemeral_pub_hex));
        let hk = Hkdf::<Sha256>::new(Some(&frame.nonce[..]), shared.as_bytes());
        let mut key = [0u8; 32];
        hk.expand(PAIRING_HKDF_INFO, &mut key).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let iv = base64.decode(&envelope.iv_b64).unwrap();
        let ct = base64.decode(&envelope.ciphertext_b64).unwrap();
        let aad = format!("{}\0{}", "did:key:testmobile", frame.frame_id);
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .expect("decryption must succeed");
        assert_eq!(plaintext, b"root-seed-32b!!");
    }

    #[test]
    fn test_seal_binds_aad() {
        let state = PairFrameState::default();
        let resp = begin_pairing(&state).unwrap();
        let guard = state.frames.lock().unwrap();
        let frame = guard.get(&resp.frame_id).unwrap().clone_for_test();

        let mut mobile_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut mobile_bytes);
        let mobile_secret = StaticSecret::from(mobile_bytes);
        let mobile_pub_hex = hex::encode(PublicKey::from(&mobile_secret).as_bytes());

        let envelope_bytes =
            seal_seed_frame(&frame, &mobile_pub_hex, "did:key:attacker", b"seed").unwrap();
        let envelope: SealedSeedEnvelope = serde_json::from_slice(&envelope_bytes).unwrap();

        let shared = mobile_secret.diffie_hellman(&pub_from_hex(&frame.ephemeral_pub_hex));
        let hk = Hkdf::<Sha256>::new(Some(&frame.nonce[..]), shared.as_bytes());
        let mut key = [0u8; 32];
        hk.expand(PAIRING_HKDF_INFO, &mut key).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();

        // Attempting to unwrap with a different DID (AAD mismatch) must fail.
        let iv = base64.decode(&envelope.iv_b64).unwrap();
        let ct = base64.decode(&envelope.ciphertext_b64).unwrap();
        let wrong_aad = format!("{}\0{}", "did:key:someoneelse", frame.frame_id);
        let result = cipher.decrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: &ct,
                aad: wrong_aad.as_bytes(),
            },
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_seal_rejects_bad_inputs() {
        let state = PairFrameState::default();
        let resp = begin_pairing(&state).unwrap();
        let guard = state.frames.lock().unwrap();
        let frame = guard.get(&resp.frame_id).unwrap().clone_for_test();

        assert!(seal_seed_frame(&frame, "zzzz", "did:key:test", b"seed").is_err());
        assert!(seal_seed_frame(&frame, "abcd", "did:key:test", b"seed").is_err());
        assert!(seal_seed_frame(&frame, "abc", "   ", b"seed").is_err());
    }

    #[test]
    fn test_each_begin_pairing_is_unique() {
        let state = PairFrameState::default();
        let a = begin_pairing(&state).unwrap();
        let b = begin_pairing(&state).unwrap();
        assert_ne!(a.frame_id, b.frame_id);
        // Pruning should leave exactly two live frames.
        let guard = state.frames.lock().unwrap();
        assert_eq!(guard.len(), 2);
    }

    #[test]
    fn test_pairing_manifest_v2_sealing_roundtrip() {
        let state = PairFrameState::default();
        let resp = begin_pairing(&state).unwrap();
        let guard = state.frames.lock().unwrap();
        let frame = guard.get(&resp.frame_id).unwrap().clone_for_test();

        let root_seed = [42u8; 32];
        let root_seed_b58 = bs58::encode(root_seed).into_string();
        let mock_vault = crate::vault::VaultStore {
            root_seed_base58: root_seed_b58,
            profiles: vec![
                crate::vault::Profile {
                    profile_id: "primary".to_string(),
                    profile_name: "Primary Persona".to_string(),
                    derivation_index: 1,
                    did: "did:key:z6Mkprimary".to_string(),
                    credentials: vec![],
                    nostr_pubkey_hex: "010203".to_string(),
                    level: 1,
                    is_system_reserved: false,
                    active: true,
                    imported_seed_b58: None,
                    imported_nostr_sk_hex: None,
                    handle: Some("prime".to_string()),
                    display_name: Some("Primary Persona".to_string()),
                    avatar_url: None,
                    banner_url: None,
                    bio: None,
                    nip05: None,
                    linked_credential_ids: vec![],
                },
                crate::vault::Profile {
                    profile_id: "burner_custom_5".to_string(),
                    profile_name: "Custom Burner 5".to_string(),
                    derivation_index: 5,
                    did: "did:key:z6Mkburner5".to_string(),
                    credentials: vec![],
                    nostr_pubkey_hex: "050505".to_string(),
                    level: 2,
                    is_system_reserved: false,
                    active: false,
                    imported_seed_b58: None,
                    imported_nostr_sk_hex: None,
                    handle: None,
                    display_name: Some("Custom Burner 5".to_string()),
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

        let mock_contacts = crate::contacts::ContactStore {
            contacts: vec![
                crate::contacts::PeerContact {
                    peer_id: "did:key:z6Mkpeer1".to_string(),
                    display_name: "Alice Peer".to_string(),
                    trust_level: crate::contacts::TrustLevel::Level1,
                    disclosed_aliases: vec!["alice_sock".to_string()],
                    attestation_receipt: None,
                    badge: None,
                    is_mutual: true,
                    is_blocked: false,
                    revoked_at: None,
                    created_at: 1000,
                    updated_at: 1000,
                },
            ],
        };

        let manifest = build_pairing_manifest_v2(&mock_vault, &mock_contacts).unwrap();
        assert_eq!(manifest.ver, 2);
        assert_eq!(manifest.root_seed_hex, hex::encode(root_seed));
        assert_eq!(manifest.personas.len(), 2);
        assert_eq!(manifest.personas[1].derivation_index, 5);
        assert_eq!(manifest.personas[1].name, "Custom Burner 5");
        assert_eq!(manifest.contacts.len(), 1);

        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();

        let mut mobile_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut mobile_bytes);
        let mobile_secret = StaticSecret::from(mobile_bytes);
        let mobile_pub_hex = hex::encode(PublicKey::from(&mobile_secret).as_bytes());

        let envelope_bytes =
            seal_seed_frame(&frame, &mobile_pub_hex, "did:key:testcompanion", &manifest_bytes).unwrap();
        let envelope: SealedSeedEnvelope = serde_json::from_slice(&envelope_bytes).unwrap();

        // Decrypt on mobile side
        let shared = mobile_secret.diffie_hellman(&pub_from_hex(&frame.ephemeral_pub_hex));
        let hk = Hkdf::<Sha256>::new(Some(&frame.nonce[..]), shared.as_bytes());
        let mut key = [0u8; 32];
        hk.expand(PAIRING_HKDF_INFO, &mut key).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let iv = base64.decode(&envelope.iv_b64).unwrap();
        let ct = base64.decode(&envelope.ciphertext_b64).unwrap();
        let aad = format!("{}\0{}", "did:key:testcompanion", frame.frame_id);
        let decrypted_bytes = cipher
            .decrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .expect("decryption of manifest v2 must succeed");

        let decrypted_manifest: PairingManifestV2 = serde_json::from_slice(&decrypted_bytes).unwrap();
        assert_eq!(decrypted_manifest.ver, 2);
        assert_eq!(decrypted_manifest.root_seed_hex, hex::encode(root_seed));
        assert_eq!(decrypted_manifest.personas.len(), 2);
        assert_eq!(decrypted_manifest.personas[0].handle.as_deref(), Some("prime"));
        assert_eq!(
            decrypted_manifest.personas[0].nip05.as_deref(),
            Some("prime@iyou.me")
        );
        assert_eq!(decrypted_manifest.personas[1].derivation_index, 5);
        assert_eq!(decrypted_manifest.contacts.len(), 1);
    }

    #[test]
    fn test_pairing_manifest_v2_excludes_level0_and_roundtrips_handle_and_nip05() {
        let root_seed = [0x99u8; 32];
        let mock_vault = crate::vault::VaultStore {
            root_seed_base58: bs58::encode(root_seed).into_string(),
            profiles: vec![
                crate::vault::Profile {
                    profile_id: "anchor".to_string(),
                    profile_name: "Master Root Anchor".to_string(),
                    derivation_index: 0,
                    did: "did:key:z6Mkanchor0".to_string(),
                    credentials: vec![],
                    nostr_pubkey_hex: "000000".to_string(),
                    level: 0,
                    is_system_reserved: true,
                    active: false,
                    imported_seed_b58: None,
                    imported_nostr_sk_hex: None,
                    handle: Some("should_never_leak".to_string()),
                    display_name: None,
                    avatar_url: None,
                    banner_url: None,
                    bio: None,
                    nip05: Some("should_never_leak@iyou.me".to_string()),
                    linked_credential_ids: vec![],
                },
                crate::vault::Profile {
                    profile_id: "primary".to_string(),
                    profile_name: "Primary Persona".to_string(),
                    derivation_index: 1,
                    did: "did:key:z6Mkprimary1".to_string(),
                    credentials: vec![],
                    nostr_pubkey_hex: "111111".to_string(),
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
                crate::vault::Profile {
                    profile_id: "burner_2".to_string(),
                    profile_name: "Research Alias".to_string(),
                    derivation_index: 2,
                    did: "did:key:z6Mkburner2".to_string(),
                    credentials: vec![],
                    nostr_pubkey_hex: "222222".to_string(),
                    level: 2,
                    is_system_reserved: false,
                    active: false,
                    imported_seed_b58: None,
                    imported_nostr_sk_hex: None,
                    handle: Some("@research_node".to_string()),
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

        let empty_contacts = crate::contacts::ContactStore { contacts: vec![] };
        let manifest = build_pairing_manifest_v2(&mock_vault, &empty_contacts).unwrap();

        // Level 0 Anchor MUST be excluded
        assert_eq!(manifest.personas.len(), 2);
        assert!(manifest.personas.iter().all(|p| p.level >= 1 && p.derivation_index >= 1));

        // JSON serde round-trip preserves normalized handle and derived nip05
        let json = serde_json::to_string(&manifest).unwrap();
        let decoded: PairingManifestV2 = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.personas[0].handle.as_deref(), Some("dcbyers13"));
        assert_eq!(decoded.personas[0].nip05.as_deref(), Some("dcbyers13@iyou.me"));
        assert_eq!(decoded.personas[1].handle.as_deref(), Some("research_node"));
        assert_eq!(decoded.personas[1].nip05.as_deref(), Some("research_node@iyou.me"));
    }

    // ---------- OMNI-ENCLAVE-SPEC-V1 §5.5 invariants ----------

    fn sample_device(device_id: &str, did: &str, revoked_at: Option<u64>) -> PairedDeviceRecord {
        PairedDeviceRecord {
            device_id: device_id.to_string(),
            device_did: did.to_string(),
            device_name: format!("iyou companion {}", device_id),
            paired_at: 1_763_712_000,
            last_seen_at: 1_763_715_600,
            revoked_at,
            reauthorized_at: None,
            device_nostr_pubkey_hex: None,
        }
    }

    /// §5.5.3 invariant 1: round-trip with and without the optional v0.3 fields.
    #[test]
    fn test_paired_device_record_serde_roundtrip_with_optional_fields() {
        let mut record = sample_device("dev-full", "did:key:z6MkFullCompanion", None);
        record.reauthorized_at = Some(1_763_720_000);
        record.device_nostr_pubkey_hex = Some("ab".repeat(32));

        let json = serde_json::to_string(&record).expect("serialization must succeed");
        let decoded: PairedDeviceRecord =
            serde_json::from_str(&json).expect("deserialization must succeed");

        assert_eq!(decoded.device_id, record.device_id);
        assert_eq!(decoded.device_did, record.device_did);
        assert_eq!(decoded.revoked_at, None);
        assert_eq!(decoded.reauthorized_at, Some(1_763_720_000));
        assert_eq!(decoded.device_nostr_pubkey_hex, Some("ab".repeat(32)));

        // Same record without either optional field also round-trips cleanly.
        let plain = sample_device("dev-plain", "did:key:z6MkPlainCompanion", None);
        let plain_json = serde_json::to_string(&plain).unwrap();
        let plain_decoded: PairedDeviceRecord = serde_json::from_str(&plain_json).unwrap();
        assert_eq!(plain_decoded.device_did, plain.device_did);
        assert_eq!(plain_decoded.reauthorized_at, None);
        assert_eq!(plain_decoded.device_nostr_pubkey_hex, None);
    }

    /// §5.5.3 invariant 1: legacy records pre-dating reauthorized_at /
    /// device_nostr_pubkey_hex must deserialize with both fields as None.
    #[test]
    fn test_paired_device_record_legacy_json_defaults_optional_fields() {
        let legacy = r#"{
            "device_id": "dev-legacy",
            "device_did": "did:key:z6MkLegacyCompanion",
            "device_name": "Legacy iyou companion",
            "paired_at": 1763712000,
            "last_seen_at": 1763715600,
            "revoked_at": null
        }"#;
        let decoded: PairedDeviceRecord =
            serde_json::from_str(legacy).expect("legacy record must deserialize");
        assert_eq!(decoded.revoked_at, None);
        assert_eq!(decoded.reauthorized_at, None);
        assert_eq!(decoded.device_nostr_pubkey_hex, None);

        let reserialized = serde_json::to_value(&decoded).unwrap();
        assert!(reserialized["reauthorized_at"].is_null());
        assert!(reserialized["device_nostr_pubkey_hex"].is_null());
    }

    /// §5.5.3 invariant 2: a revoked device gets ReauthRequired and the
    /// frame_id is NOT consumed, so the physical re-auth flow can resume.
    #[test]
    fn test_revoked_device_requires_reauth_without_burning_frame() {
        let state = PairFrameState::default();
        let resp = begin_pairing(&state).expect("frame must start");
        let did = "did:key:z6MkRevokedCompanion";
        let store = PairingStore {
            devices: vec![sample_device("dev-revoked", did, Some(1_763_719_900))],
        };

        let payload = reauth_required_for_device(
            &state,
            &store,
            &resp.frame_id,
            did,
            "",
            "deadbeef",
            &resp.verification_code,
            false,
        )
        .expect("gate must not error")
        .expect("revoked device must be forced through physical re-auth");

        assert_eq!(payload.frame_id, resp.frame_id);
        assert_eq!(payload.device_did, did);
        assert_eq!(payload.revoked_at, 1_763_719_900);
        assert_eq!(payload.verification_code, resp.verification_code);
        assert!(state
            .frames
            .lock()
            .unwrap()
            .contains_key(&resp.frame_id), "frame_id must survive the reauth gate");

        // Once the user physically confirms, the gate opens but the frame is
        // still intact until the caller seals and consumes it.
        let opened = reauth_required_for_device(
            &state,
            &store,
            &resp.frame_id,
            did,
            "",
            "deadbeef",
            &resp.verification_code,
            true,
        )
        .expect("gate must not error");
        assert!(opened.is_none());
        assert!(state
            .frames
            .lock()
            .unwrap()
            .contains_key(&resp.frame_id));
    }

    /// §5.5.3 invariant 3: re-authorization clears revoked_at and stamps
    /// reauthorized_at with the fresh handshake timestamp.
    #[test]
    fn test_reauthorization_clears_revocation_and_stamps_timestamp() {
        let mut record = sample_device("dev-reauth", "did:key:z6MkReauthCompanion", Some(500));
        let now = 1_763_720_000u64;

        reauthorize_device_record(&mut record, now);

        assert_eq!(record.revoked_at, None);
        assert_eq!(record.reauthorized_at, Some(now));
        assert_eq!(record.last_seen_at, now);
    }

    /// §5.5.5 invariant 4: pruning a revoked record from pairing.json is
    /// persisted atomically and never touches the still-paired device.
    #[test]
    fn test_remove_device_prunes_revoked_record_from_pairing_json() {
        let dir = std::env::temp_dir().join(format!(
            "iyou_pairing_prune_test_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir must be creatable");
        let path = dir.join("pairing.json");

        let revoked = sample_device("dev-revoked", "did:key:z6MkPruned", Some(1_763_719_900));
        let active = sample_device("dev-active", "did:key:z6MkStillPaired", None);
        let store = PairingStore {
            devices: vec![revoked.clone(), active.clone()],
        };
        save_pairing_store_to_path(&path, &store).expect("initial store must persist");

        let mut loaded = load_pairing_store_from_path(&path).expect("store must load");
        assert!(prune_device_record(&mut loaded, "dev-revoked"));
        assert!(!prune_device_record(&mut loaded, "no-such-device"));
        save_pairing_store_to_path(&path, &loaded).expect("pruned store must persist");

        let final_store = load_pairing_store_from_path(&path).expect("pruned store must reload");
        assert_eq!(final_store.devices.len(), 1);
        assert_eq!(final_store.devices[0].device_id, "dev-active");
        assert_eq!(final_store.devices[0].device_did, active.device_did);

        std::fs::remove_dir_all(&dir).ok();
    }

    fn sample_manifest_sync_payload() -> ManifestSyncPayload {
        ManifestSyncPayload {
            ver: 1,
            exported_at: 1_763_720_000,
            personas: vec![PairingManifestPersona {
                profile_id: "primary".to_string(),
                name: "Primary Persona".to_string(),
                level: 1,
                derivation_index: 1,
                active: true,
                is_dependent_leaf: false,
                handle: Some("dcbyers13".to_string()),
                nip05: Some("dcbyers13@iyou.me".to_string()),
                display_name: Some("Dan Byers".to_string()),
                avatar_url: None,
                banner_url: None,
                bio: Some("builder".to_string()),
                did_key: Some("did:key:z6Mkprimary".to_string()),
                nostr_pubkey_hex: Some("11".repeat(32)),
            }],
            removed_profile_ids: vec!["burner_gone".to_string()],
            home_device_did: Some("did:key:z6Mkprimary".to_string()),
        }
    }

    #[test]
    fn test_manifest_sync_seal_open_roundtrip() {
        let root_seed = [0x5au8; 32];
        let payload = sample_manifest_sync_payload();
        let envelope =
            seal_manifest_sync_envelope(&root_seed, "did:key:z6MkMobile", &payload).unwrap();
        assert_eq!(envelope.ver, 1);
        assert_eq!(envelope.device_did, "did:key:z6MkMobile");
        assert_eq!(envelope.exported_at, payload.exported_at);
        assert_eq!(base64.decode(&envelope.nonce_b64).unwrap().len(), 12);
        // Ciphertext must not leak plaintext handles.
        let ct_bytes = base64.decode(&envelope.ciphertext_b64).unwrap();
        assert!(!ct_bytes.windows(9).any(|w| w == b"dcbyers13"));

        let opened = open_manifest_sync_envelope(&root_seed, &envelope).unwrap();
        assert_eq!(opened.ver, 1);
        assert_eq!(opened.exported_at, payload.exported_at);
        assert_eq!(opened.personas.len(), 1);
        assert_eq!(opened.personas[0].handle.as_deref(), Some("dcbyers13"));
        assert_eq!(opened.personas[0].did_key.as_deref(), Some("did:key:z6Mkprimary"));
        assert_eq!(opened.removed_profile_ids, vec!["burner_gone".to_string()]);
    }

    #[test]
    fn test_manifest_sync_open_fails_on_wrong_seed_device_and_tamper() {
        let root_seed = [0x5au8; 32];
        let payload = sample_manifest_sync_payload();
        let envelope =
            seal_manifest_sync_envelope(&root_seed, "did:key:z6MkMobile", &payload).unwrap();

        // Wrong seed.
        assert!(open_manifest_sync_envelope(&[0x6bu8; 32], &envelope).is_err());

        // Wrong device (AAD binding).
        let mut wrong_device = envelope.clone();
        wrong_device.device_did = "did:key:z6MkAttacker".to_string();
        assert!(open_manifest_sync_envelope(&root_seed, &wrong_device).is_err());

        // Tampered ciphertext.
        let mut tampered = envelope.clone();
        let mut ct = base64.decode(&tampered.ciphertext_b64).unwrap();
        ct[0] ^= 0xff;
        tampered.ciphertext_b64 = base64.encode(&ct);
        assert!(open_manifest_sync_envelope(&root_seed, &tampered).is_err());

        // Empty device DID cannot seal.
        assert!(seal_manifest_sync_envelope(&root_seed, "  ", &payload).is_err());
    }

    #[test]
    fn test_export_manifest_sync_uri_roundtrips_envelope() {
        let root_seed = [0x5au8; 32];
        let envelope =
            seal_manifest_sync_envelope(&root_seed, "did:key:z6MkMobile", &sample_manifest_sync_payload())
                .unwrap();
        let uri = export_manifest_sync_uri(&envelope).unwrap();
        assert!(uri.starts_with("iyouhome://manifest-sync?payload="));
        let encoded = uri.strip_prefix("iyouhome://manifest-sync?payload=").unwrap();
        let decoded_b64 = percent_decode(encoded).unwrap();
        let json = String::from_utf8(base64.decode(&decoded_b64).unwrap()).unwrap();
        let decoded_envelope: ManifestSyncEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded_envelope.device_did, envelope.device_did);
        assert_eq!(decoded_envelope.ciphertext_b64, envelope.ciphertext_b64);
    }

    #[test]
    fn test_build_manifest_sync_payload_excludes_l0_and_root_seed() {
        let root_seed = [0x99u8; 32];
        let mock_vault = crate::vault::VaultStore {
            root_seed_base58: bs58::encode(root_seed).into_string(),
            profiles: vec![
                crate::vault::Profile {
                    profile_id: "anchor".to_string(),
                    profile_name: "Master Root Anchor".to_string(),
                    derivation_index: 0,
                    did: "did:key:z6Mkanchor0".to_string(),
                    credentials: vec![],
                    nostr_pubkey_hex: "00".repeat(32),
                    level: 0,
                    is_system_reserved: true,
                    active: false,
                    imported_seed_b58: None,
                    imported_nostr_sk_hex: None,
                    handle: Some("should_never_leak".to_string()),
                    display_name: None,
                    avatar_url: None,
                    banner_url: None,
                    bio: None,
                    nip05: Some("should_never_leak@iyou.me".to_string()),
                    linked_credential_ids: vec![],
                },
                crate::vault::Profile {
                    profile_id: "burner_2".to_string(),
                    profile_name: "Research Alias".to_string(),
                    derivation_index: 2,
                    did: "did:key:z6Mkburner2".to_string(),
                    credentials: vec![],
                    nostr_pubkey_hex: "22".repeat(32),
                    level: 2,
                    is_system_reserved: false,
                    active: false,
                    imported_seed_b58: None,
                    imported_nostr_sk_hex: None,
                    handle: Some("@Research_Node".to_string()),
                    display_name: Some("Researcher".to_string()),
                    avatar_url: Some("https://cdn.example/a.png".to_string()),
                    banner_url: None,
                    bio: Some("field notes".to_string()),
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

        let payload = build_manifest_sync_payload(&mock_vault, &[]);
        assert_eq!(payload.ver, 1);
        assert_eq!(payload.personas.len(), 1);
        let persona = &payload.personas[0];
        assert_eq!(persona.profile_id, "burner_2");
        assert_eq!(persona.handle.as_deref(), Some("research_node"));
        assert_eq!(persona.nip05.as_deref(), Some("research_node@iyou.me"));
        assert_eq!(persona.display_name.as_deref(), Some("Researcher"));
        assert_eq!(persona.avatar_url.as_deref(), Some("https://cdn.example/a.png"));
        assert_eq!(persona.bio.as_deref(), Some("field notes"));
        assert_eq!(persona.did_key.as_deref(), Some("did:key:z6Mkburner2"));
        assert_eq!(persona.nostr_pubkey_hex.as_deref(), Some("22".repeat(32).as_str()));

        // Serialized payload never carries root-seed material.
        let json = serde_json::to_string(&payload).unwrap();
        assert!(!json.contains("root_seed"));
        assert!(!json.contains(&hex::encode(root_seed)));
        // Canonical L1 home DID (shared-seed derivation index 1) is populated.
        let expected_home = crate::vault::derive_deterministic_keypair(&root_seed, 1).did;
        assert_eq!(payload.home_device_did.as_deref(), Some(expected_home.as_str()));
    }

    #[test]
    fn test_normalize_verification_code_accepts_lowercase_hyphen_and_space() {
        assert_eq!(normalize_verification_code("geck3b"), "GECK3B");
        assert_eq!(normalize_verification_code("gec-k3b"), "GECK3B");
        assert_eq!(normalize_verification_code(" GEC K3B "), "GECK3B");
        assert_eq!(normalize_verification_code("  gec-k 3b\t"), "GECK3B");
        assert_eq!(normalize_verification_code("GECK3B"), "GECK3B");
        assert_eq!(normalize_verification_code(""), "");
        assert_eq!(normalize_verification_code(" - "), "");
    }

    #[test]
    fn test_render_qr_png_b64_dense_uri_uses_eclevel_l() {
        // Dense (>256-byte) URI: must render cleanly at EcLevel::L (fewer
        // modules than the EcLevel::M rendering produced by `QrCode::new`).
        let dense_uri = format!(
            "iyouhome://manifest-sync?payload={}",
            "A".repeat(320)
        );
        assert!(dense_uri.len() > 256);
        let rendered = render_qr_png_b64(&dense_uri).expect("dense QR must render");
        let png = base64
            .decode(rendered.strip_prefix("data:image/png;base64,").unwrap())
            .expect("qr_png_b64 must decode");
        assert!(png.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));
        // PNG IHDR width (bytes 16..20, big-endian) must match the EcLevel::L
        // module count (+ 4-module quiet zone each side) at 8px/module.
        let l_code =
            qrcode::QrCode::with_error_correction_level(dense_uri.as_bytes(), qrcode::EcLevel::L)
                .unwrap();
        let m_code = qrcode::QrCode::new(dense_uri.as_bytes()).unwrap();
        assert!(l_code.width() <= m_code.width());
        let png_width = u32::from_be_bytes([png[16], png[17], png[18], png[19]]);
        assert_eq!(png_width, ((l_code.width() + 8) * 8) as u32);

        // Short URIs still render (default EcLevel::M path).
        let short = render_qr_png_b64("iyouhome://pair?frame_id=abc").unwrap();
        assert!(short.starts_with("data:image/png;base64,"));
    }

    #[test]
    fn test_manifest_sync_payload_home_device_did_backward_compat() {
        // Legacy payloads without `home_device_did` deserialize as `None`.
        let legacy = r#"{"ver":1,"exported_at":1763720000,"personas":[],"removed_profile_ids":[]}"#;
        let parsed: ManifestSyncPayload = serde_json::from_str(legacy).unwrap();
        assert_eq!(parsed.home_device_did, None);

        // `None` is omitted from serialization (skip_serializing_if).
        let json = serde_json::to_string(&parsed).unwrap();
        assert!(!json.contains("home_device_did"));

        // `Some(_)` round-trips.
        let with_home = ManifestSyncPayload {
            home_device_did: Some("did:key:z6MkHomeL1".to_string()),
            ..parsed.clone()
        };
        let json = serde_json::to_string(&with_home).unwrap();
        assert!(json.contains("\"home_device_did\":\"did:key:z6MkHomeL1\""));
        let roundtrip: ManifestSyncPayload = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip.home_device_did.as_deref(), Some("did:key:z6MkHomeL1"));

        // Sample payload carries the home DID through a sealed roundtrip.
        let root_seed = [0x5au8; 32];
        let envelope =
            seal_manifest_sync_envelope(&root_seed, "did:key:z6MkMobile", &sample_manifest_sync_payload())
                .unwrap();
        let opened = open_manifest_sync_envelope(&root_seed, &envelope).unwrap();
        assert_eq!(opened.home_device_did.as_deref(), Some("did:key:z6Mkprimary"));
    }
}