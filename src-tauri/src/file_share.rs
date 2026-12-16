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
// Native Desktop Enclave Encrypted File & Folder Drop (`file.iyou.me`)
//
// Implements byte-for-byte wire parity with `iyou_file` (`file.iyou.me`):
//   • `IYOUFILE` v1 4 MiB chunked AES-GCM-256 framing (32-byte BE header,
//     encrypted metadata block bound to header AAD, per-chunk 14-byte AAD).
//   • Optional secondary passphrase KEK wrapping:
//     PBKDF2-HMAC-SHA256 (600,000 iterations, 16-byte salt) + RFC 3394
//     AES-256-KW producing `#pw.<base64url_salt>.<base64url_wrapped_dek>`.
//   • Recursive directory bundler emitting uncompressed STORE ZIP archives
//     with root `_iyou_manifest.json` matching `folder_packer.js`.
//   • Local Blossom persistence (`{app_local_data_dir}/blobs/<sha256>`) and
//     signed Nostr `kind: 24242` BUD-02 upload to `https://cdn.iyou.me/upload`.
//   • Headless `iyou-file-enclave-v1` Ed25519 `did:key:z6Mk...` registration
//     with `POST https://file.iyou.me/api/v1/enclave/shares/register/`.
//
// Security Invariants:
//   • Level 0 Anchor air-gap: `derivation_index == 0` / `level == 0` personas
//     are strictly prohibited from creating or signing file shares.
//   • Zero-knowledge transport: plaintext DEKs, URL fragments, and optional
//     passphrases are NEVER logged, persisted in SQLite, or transmitted over
//     HTTP to any remote service.
// ---------------------------------------------------------------------------

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key as AesKey, Nonce as AesNonce};
use aes_kw::KekAes256;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use base64::Engine as _;
use chrono::Utc;
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, Verifier, VerifyingKey};
use pbkdf2::pbkdf2_hmac;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use crate::vault::{self, Profile, VaultStore};

/// 8-byte ASCII magic header (`"IYOUFILE"`).
pub const IYOUFILE_MAGIC: &[u8; 8] = b"IYOUFILE";
/// Wire format version 1.
pub const IYOUFILE_VERSION: u8 = 0x01;
/// Header flag for a single file payload.
pub const FLAG_FILE: u8 = 0x00;
/// Header flag for a directory ZIP bundle payload.
pub const FLAG_DIRECTORY: u8 = 0x01;
/// Fixed big-endian binary header length (bytes).
pub const HEADER_LEN: usize = 32;
/// Plaintext chunk size: 4 MiB (`4,194,304` bytes).
pub const CHUNK_SIZE: usize = 4 * 1024 * 1024;
/// AES-GCM 96-bit nonce length (bytes).
pub const IV_LEN: usize = 12;
/// AES-GCM 128-bit authentication tag length (bytes).
pub const GCM_TAG_LEN: usize = 16;

/// PBKDF2-HMAC-SHA256 iteration count matching `iyou_file` Web Crypto KEK derivation.
pub const PBKDF2_ITERATIONS: u32 = 600_000;
/// Random salt length (bytes) for passphrase KEK wrapping.
pub const PBKDF2_SALT_LEN: usize = 16;
/// URL fragment prefix for passphrase-wrapped DEKs.
pub const PW_FRAGMENT_PREFIX: &str = "pw.";

/// Headless enclave signing protocol identifier for `iyou_file`.
pub const ENCLAVE_PROTOCOL_VERSION: &str = "iyou-file-enclave-v1";
/// Default upstream Blossom BUD-02 upload endpoint.
pub const DEFAULT_REMOTE_BLOSSOM_UPLOAD_URL: &str = "https://cdn.iyou.me/upload";
/// Default `iyou_file` gateway origin.
pub const DEFAULT_FILE_GATEWAY_URL: &str = "https://file.iyou.me";
/// Default transfer expiration in hours (7 days).
pub const DEFAULT_EXPIRES_IN_HOURS: u32 = 168;
/// Manifest filename inside directory STORE ZIP bundles (matches `folder_packer.js`).
pub const DIRECTORY_MANIFEST_FILENAME: &str = "_iyou_manifest.json";

/// Single file entry in Directory Manifest JSON v1.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectoryManifestEntry {
    pub name: String,
    pub sha256: String,
    pub size: u64,
    pub mime: String,
    pub iv: String,
}

/// Directory Manifest JSON v1 embedded in directory bundles and encrypted header metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectoryManifest {
    pub schema_version: u32,
    #[serde(rename = "type")]
    pub manifest_type: String,
    pub name: String,
    pub created_at: String,
    pub entries: Vec<DirectoryManifestEntry>,
}

/// Encrypted metadata block stored inside the `IYOUFILE` v1 header envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedFileMeta {
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub payload_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<DirectoryManifest>,
}

/// Output of in-memory `IYOUFILE` v1 encryption.
pub struct EncryptedPayload {
    pub ciphertext: Vec<u8>,
    pub dek: Zeroizing<[u8; 32]>,
    pub fragment: Zeroizing<String>,
    pub blossom_sha256: String,
    pub payload_type: String,
    pub encrypted_size_bytes: u64,
    pub plaintext_size_bytes: u64,
    pub chunk_count: u32,
    pub passphrase_protected: bool,
}

/// Options accepted by `create_encrypted_file_share`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateEncryptedShareOptions {
    pub source_path: String,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub expires_in_hours: Option<u32>,
    #[serde(default)]
    pub max_downloads: Option<u32>,
    #[serde(default)]
    pub upload_remote: Option<bool>,
    #[serde(default)]
    pub remote_blossom_upload_url: Option<String>,
    #[serde(default)]
    pub file_gateway_url: Option<String>,
    #[serde(default)]
    pub profile_id: Option<String>,
}

/// Result returned to the `iyou_home` frontend (never logged or persisted with DEK).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnclaveShareResult {
    pub share_url: String,
    pub blossom_sha256: String,
    pub payload_type: String,
    pub encrypted_size_bytes: u64,
    pub chunk_count: u32,
    pub local_pinned: bool,
    pub remote_uploaded: bool,
    pub registered: bool,
    pub sender_did: String,
    pub passphrase_protected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_id: Option<String>,
}

/// Packaged source bytes + metadata prior to encryption.
pub struct PackagedSource {
    pub bytes: Vec<u8>,
    pub meta: EncryptedFileMeta,
}

/// Construct the 14-byte chunk AAD (`MAGIC || VERSION || uint32_be(idx) || is_final`).
pub fn build_chunk_aad(chunk_index: u32, is_final: bool) -> [u8; 14] {
    let mut aad = [0u8; 14];
    aad[0..8].copy_from_slice(IYOUFILE_MAGIC);
    aad[8] = IYOUFILE_VERSION;
    aad[9..13].copy_from_slice(&chunk_index.to_be_bytes());
    aad[13] = if is_final { 1 } else { 0 };
    aad
}

/// Wrap a raw 32-byte DEK using PBKDF2-HMAC-SHA256 (600,000 iters) + RFC 3394 AES-256-KW.
///
/// Formats the URL fragment as `pw.<base64url_nopad(salt)>.<base64url_nopad(wrapped_dek)>`.
pub fn wrap_dek_with_passphrase(dek: &[u8; 32], passphrase: &str) -> Result<Zeroizing<String>, String> {
    let pw = passphrase.trim();
    if pw.is_empty() {
        return Err("Passphrase cannot be empty".to_string());
    }

    let mut salt = [0u8; PBKDF2_SALT_LEN];
    OsRng.fill_bytes(&mut salt);

    let mut kek_bytes = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(pw.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut *kek_bytes);

    let kek = KekAes256::from(*kek_bytes);
    let mut wrapped = [0u8; 40];
    kek.wrap(dek, &mut wrapped)
        .map_err(|e| format!("AES-256-KW key wrap failed: {:?}", e))?;

    let fragment = format!(
        "{}{}.{}",
        PW_FRAGMENT_PREFIX,
        BASE64_URL.encode(salt),
        BASE64_URL.encode(wrapped)
    );
    Ok(Zeroizing::new(fragment))
}

/// Unwrap a `#pw.<salt>.<wrapped_dek>` fragment with a passphrase into the raw 32-byte DEK.
pub fn unwrap_dek_with_passphrase(
    fragment: &str,
    passphrase: &str,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let clean = fragment.trim().trim_start_matches('#');
    let rest = clean
        .strip_prefix(PW_FRAGMENT_PREFIX)
        .ok_or_else(|| "Fragment is not passphrase-wrapped (missing 'pw.' prefix)".to_string())?;
    let mut parts = rest.split('.');
    let salt_b64 = parts
        .next()
        .ok_or_else(|| "Malformed passphrase fragment: missing salt".to_string())?;
    let wrapped_b64 = parts
        .next()
        .ok_or_else(|| "Malformed passphrase fragment: missing wrapped DEK".to_string())?;
    if parts.next().is_some() {
        return Err("Malformed passphrase fragment: unexpected extra segments".to_string());
    }

    let salt = BASE64_URL
        .decode(salt_b64)
        .map_err(|_| "Malformed base64url PBKDF2 salt".to_string())?;
    if salt.len() != PBKDF2_SALT_LEN {
        return Err(format!(
            "Invalid PBKDF2 salt length: {} (expected {})",
            salt.len(),
            PBKDF2_SALT_LEN
        ));
    }

    let wrapped = BASE64_URL
        .decode(wrapped_b64)
        .map_err(|_| "Malformed base64url wrapped DEK".to_string())?;
    if wrapped.len() != 40 {
        return Err(format!(
            "Invalid wrapped DEK length: {} (expected 40)",
            wrapped.len()
        ));
    }

    let pw = passphrase.trim();
    if pw.is_empty() {
        return Err("Passphrase is required to unwrap DEK".to_string());
    }

    let mut kek_bytes = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(pw.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut *kek_bytes);

    let kek = KekAes256::from(*kek_bytes);
    let mut dek = Zeroizing::new([0u8; 32]);
    kek.unwrap(&wrapped, &mut *dek)
        .map_err(|_| "Incorrect passphrase or corrupted key fragment".to_string())?;

    Ok(dek)
}

/// Resolve a URL fragment (`#<dek>` or `#pw.<salt>.<wrapped_dek>`) into a 32-byte DEK.
pub fn resolve_dek_from_fragment(
    fragment: &str,
    passphrase: Option<&str>,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let clean = fragment.trim().trim_start_matches('#');
    if clean.is_empty() {
        return Err("Missing decryption key fragment".to_string());
    }
    if clean.starts_with(PW_FRAGMENT_PREFIX) {
        let pw = passphrase.ok_or_else(|| "Passphrase required for #pw. fragment".to_string())?;
        return unwrap_dek_with_passphrase(clean, pw);
    }
    let raw = BASE64_URL
        .decode(clean)
        .map_err(|_| "Malformed base64url DEK fragment".to_string())?;
    if raw.len() != 32 {
        return Err(format!("Invalid DEK length: {} (expected 32)", raw.len()));
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&raw);
    Ok(dek)
}

/// Encrypt raw bytes into the canonical `IYOUFILE` v1 4 MiB chunked `AES-GCM-256` wire format.
pub fn encrypt_iyoufile_v1(
    plaintext: &[u8],
    meta: &EncryptedFileMeta,
    passphrase: Option<&str>,
) -> Result<EncryptedPayload, String> {
    let mut dek = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *dek);

    let payload_type = if meta.payload_type == "DIRECTORY" {
        "DIRECTORY".to_string()
    } else {
        "FILE".to_string()
    };
    let flags = if payload_type == "DIRECTORY" {
        FLAG_DIRECTORY
    } else {
        FLAG_FILE
    };

    let plaintext_size = plaintext.len() as u64;
    let chunk_count_usize = if plaintext.is_empty() {
        1
    } else {
        plaintext.len().div_ceil(CHUNK_SIZE)
    };
    let chunk_count = u32::try_from(chunk_count_usize)
        .map_err(|_| "Payload exceeds maximum supported chunk count".to_string())?;

    let meta_json = serde_json::to_vec(meta)
        .map_err(|e| format!("Failed to serialize encrypted file metadata: {}", e))?;
    let meta_cipher_len = u32::try_from(meta_json.len() + GCM_TAG_LEN)
        .map_err(|_| "Encrypted metadata exceeds maximum header length".to_string())?;

    let mut header = [0u8; HEADER_LEN];
    header[0..8].copy_from_slice(IYOUFILE_MAGIC);
    header[8] = IYOUFILE_VERSION;
    header[9] = flags;
    header[10..12].copy_from_slice(&0u16.to_be_bytes());
    header[12..16].copy_from_slice(&(CHUNK_SIZE as u32).to_be_bytes());
    header[16..20].copy_from_slice(&chunk_count.to_be_bytes());
    header[20..24].copy_from_slice(&meta_cipher_len.to_be_bytes());
    header[24..32].copy_from_slice(&plaintext_size.to_be_bytes());

    let cipher = Aes256Gcm::new(AesKey::<Aes256Gcm>::from_slice(&*dek));

    let mut meta_iv = [0u8; IV_LEN];
    OsRng.fill_bytes(&mut meta_iv);
    let meta_ciphertext = cipher
        .encrypt(
            AesNonce::from_slice(&meta_iv),
            Payload {
                msg: &meta_json,
                aad: &header,
            },
        )
        .map_err(|_| "AES-GCM metadata encryption failed".to_string())?;

    let estimated_cap = HEADER_LEN
        + IV_LEN
        + meta_ciphertext.len()
        + plaintext.len()
        + chunk_count_usize * (4 + IV_LEN + GCM_TAG_LEN);
    let mut output = Vec::with_capacity(estimated_cap);
    output.extend_from_slice(&header);
    output.extend_from_slice(&meta_iv);
    output.extend_from_slice(&meta_ciphertext);

    for i in 0..chunk_count {
        let start = (i as usize) * CHUNK_SIZE;
        let end = std::cmp::min(start + CHUNK_SIZE, plaintext.len());
        let chunk_slice = if plaintext.is_empty() {
            &[][..]
        } else {
            &plaintext[start..end]
        };

        let mut chunk_iv = [0u8; IV_LEN];
        OsRng.fill_bytes(&mut chunk_iv);
        let chunk_aad = build_chunk_aad(i, i == chunk_count - 1);

        let chunk_ciphertext = cipher
            .encrypt(
                AesNonce::from_slice(&chunk_iv),
                Payload {
                    msg: chunk_slice,
                    aad: &chunk_aad,
                },
            )
            .map_err(|_| format!("AES-GCM encryption failed on chunk {}", i))?;

        let cipher_len = u32::try_from(chunk_ciphertext.len())
            .map_err(|_| "Chunk ciphertext exceeds u32 length".to_string())?;

        output.extend_from_slice(&cipher_len.to_be_bytes());
        output.extend_from_slice(&chunk_iv);
        output.extend_from_slice(&chunk_ciphertext);
    }

    let blossom_sha256 = hex::encode(Sha256::digest(&output));
    let encrypted_size_bytes = output.len() as u64;

    let trimmed_pw = passphrase.map(str::trim).filter(|s| !s.is_empty());
    let (fragment, passphrase_protected) = if let Some(pw) = trimmed_pw {
        (wrap_dek_with_passphrase(&dek, pw)?, true)
    } else {
        (Zeroizing::new(BASE64_URL.encode(&*dek)), false)
    };

    Ok(EncryptedPayload {
        ciphertext: output,
        dek,
        fragment,
        blossom_sha256,
        payload_type,
        encrypted_size_bytes,
        plaintext_size_bytes: plaintext_size,
        chunk_count,
        passphrase_protected,
    })
}

/// Decrypt an `IYOUFILE` v1 ciphertext buffer using a URL fragment (`#<dek>` or `#pw.<salt>.<wrapped>`).
pub fn decrypt_iyoufile_v1(
    ciphertext: &[u8],
    fragment: &str,
    passphrase: Option<&str>,
) -> Result<(Vec<u8>, EncryptedFileMeta), String> {
    if ciphertext.len() < HEADER_LEN + IV_LEN + GCM_TAG_LEN {
        return Err("Encrypted payload is truncated or malformed".to_string());
    }
    if &ciphertext[0..8] != IYOUFILE_MAGIC {
        return Err("Invalid wire format: missing IYOUFILE magic header".to_string());
    }
    let version = ciphertext[8];
    if version != IYOUFILE_VERSION {
        return Err(format!("Unsupported IYOUFILE wire version: {}", version));
    }

    let dek = resolve_dek_from_fragment(fragment, passphrase)?;
    let cipher = Aes256Gcm::new(AesKey::<Aes256Gcm>::from_slice(&*dek));

    let header = &ciphertext[0..HEADER_LEN];
    let chunk_count = u32::from_be_bytes(header[16..20].try_into().unwrap());
    let meta_cipher_len = u32::from_be_bytes(header[20..24].try_into().unwrap()) as usize;
    let expected_plaintext_size = u64::from_be_bytes(header[24..32].try_into().unwrap());

    if chunk_count == 0 {
        return Err("Invalid IYOUFILE header: chunk_count cannot be 0".to_string());
    }

    let mut cursor = HEADER_LEN;
    if cursor + IV_LEN + meta_cipher_len > ciphertext.len() {
        return Err("Encrypted metadata block is truncated".to_string());
    }
    let meta_iv = &ciphertext[cursor..cursor + IV_LEN];
    cursor += IV_LEN;
    let meta_cipher = &ciphertext[cursor..cursor + meta_cipher_len];
    cursor += meta_cipher_len;

    let meta_plain = cipher
        .decrypt(
            AesNonce::from_slice(meta_iv),
            Payload {
                msg: meta_cipher,
                aad: header,
            },
        )
        .map_err(|_| "Metadata AES-GCM authentication failed (wrong key or tampered header)".to_string())?;
    let meta: EncryptedFileMeta = serde_json::from_slice(&meta_plain)
        .map_err(|e| format!("Failed to parse decrypted metadata JSON: {}", e))?;

    let mut plaintext = Vec::with_capacity(expected_plaintext_size.min(64 * 1024 * 1024) as usize);
    for i in 0..chunk_count {
        if cursor + 4 + IV_LEN > ciphertext.len() {
            return Err(format!("Truncated frame prefix at chunk {}", i));
        }
        let cipher_len = u32::from_be_bytes(ciphertext[cursor..cursor + 4].try_into().unwrap()) as usize;
        let chunk_iv = &ciphertext[cursor + 4..cursor + 4 + IV_LEN];
        cursor += 4 + IV_LEN;

        if cursor + cipher_len > ciphertext.len() {
            return Err(format!("Truncated ciphertext at chunk {}", i));
        }
        let chunk_cipher = &ciphertext[cursor..cursor + cipher_len];
        cursor += cipher_len;

        let chunk_aad = build_chunk_aad(i, i == chunk_count - 1);
        let chunk_plain = cipher
            .decrypt(
                AesNonce::from_slice(chunk_iv),
                Payload {
                    msg: chunk_cipher,
                    aad: &chunk_aad,
                },
            )
            .map_err(|_| format!("AES-GCM authentication failed on chunk {}", i))?;
        plaintext.extend_from_slice(&chunk_plain);
    }

    if cursor != ciphertext.len() {
        return Err("Trailing unauthenticated bytes after final chunk".to_string());
    }
    if plaintext.len() as u64 != expected_plaintext_size {
        return Err(format!(
            "Plaintext size mismatch: header declared {}, decrypted {}",
            expected_plaintext_size,
            plaintext.len()
        ));
    }

    Ok((plaintext, meta))
}

/// Sanitize a relative POSIX archive path (stripping leading slashes and `.` / `..` segments).
fn sanitize_relative_path(raw: &str) -> String {
    raw.replace('\\', "/")
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .collect::<Vec<_>>()
        .join("/")
}

/// Returns true for OS metadata junk files that should be skipped when bundling a folder.
fn is_ignored_os_artifact(file_name: &str) -> bool {
    matches!(file_name, ".DS_Store" | "Thumbs.db" | "desktop.ini")
        || file_name.starts_with("._")
}

/// Best-effort MIME type inference from file extension.
pub fn infer_mime_from_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("txt") => "text/plain",
        Some("md") => "text/markdown",
        Some("json") => "application/json",
        Some("html" | "htm") => "text/html",
        Some("css") => "text/css",
        Some("js" | "mjs") => "application/javascript",
        Some("csv") => "text/csv",
        Some("xml") => "application/xml",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        Some("gz" | "tgz") => "application/gzip",
        Some("tar") => "application/x-tar",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mov") => "video/quicktime",
        Some("mp3") => "audio/mpeg",
        Some("wav") => "audio/wav",
        Some("ogg") => "audio/ogg",
        Some("flac") => "audio/flac",
        _ => "application/octet-stream",
    }
}

/// Build an uncompressed `STORE` ZIP archive matching `iyou_file/static/js/folder_packer.js`.
pub fn build_store_zip(records: &[(&str, &[u8])]) -> Result<Vec<u8>, String> {
    let entry_count = u16::try_from(records.len())
        .map_err(|_| "Directory contains too many files for ZIP32 archive (> 65535)".to_string())?;

    let mut local_section = Vec::new();
    let mut central_section = Vec::new();

    for (name, data) in records {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| format!("Archive path too long: {}", name))?;
        let data_size = u32::try_from(data.len())
            .map_err(|_| format!("File '{}' exceeds 4 GiB ZIP32 entry limit", name))?;
        let local_offset = u32::try_from(local_section.len())
            .map_err(|_| "Archive exceeds 4 GiB ZIP32 offset limit".to_string())?;
        let crc = crc32fast::hash(data);

        // Local file header (30 bytes + name)
        local_section.extend_from_slice(&0x04034b50u32.to_le_bytes());
        local_section.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        local_section.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        local_section.extend_from_slice(&0u16.to_le_bytes()); // compression: STORE
        local_section.extend_from_slice(&0u16.to_le_bytes()); // mod time
        local_section.extend_from_slice(&0u16.to_le_bytes()); // mod date
        local_section.extend_from_slice(&crc.to_le_bytes());
        local_section.extend_from_slice(&data_size.to_le_bytes());
        local_section.extend_from_slice(&data_size.to_le_bytes());
        local_section.extend_from_slice(&name_len.to_le_bytes());
        local_section.extend_from_slice(&0u16.to_le_bytes()); // extra len
        local_section.extend_from_slice(name_bytes);
        local_section.extend_from_slice(data);

        // Central directory header (46 bytes + name)
        central_section.extend_from_slice(&0x02014b50u32.to_le_bytes());
        central_section.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_section.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_section.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        central_section.extend_from_slice(&0u16.to_le_bytes()); // STORE
        central_section.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central_section.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central_section.extend_from_slice(&crc.to_le_bytes());
        central_section.extend_from_slice(&data_size.to_le_bytes());
        central_section.extend_from_slice(&data_size.to_le_bytes());
        central_section.extend_from_slice(&name_len.to_le_bytes());
        central_section.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_section.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_section.extend_from_slice(&0u16.to_le_bytes()); // disk number
        central_section.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_section.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_section.extend_from_slice(&local_offset.to_le_bytes());
        central_section.extend_from_slice(name_bytes);
    }

    let central_offset = u32::try_from(local_section.len())
        .map_err(|_| "Archive central directory offset exceeds ZIP32 limit".to_string())?;
    let central_size = u32::try_from(central_section.len())
        .map_err(|_| "Archive central directory size exceeds ZIP32 limit".to_string())?;

    // End of Central Directory record (22 bytes)
    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(&0x06054b50u32.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes()); // disk num
    eocd.extend_from_slice(&0u16.to_le_bytes()); // start disk
    eocd.extend_from_slice(&entry_count.to_le_bytes());
    eocd.extend_from_slice(&entry_count.to_le_bytes());
    eocd.extend_from_slice(&central_size.to_le_bytes());
    eocd.extend_from_slice(&central_offset.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes()); // comment len

    let mut archive = Vec::with_capacity(local_section.len() + central_section.len() + eocd.len());
    archive.extend_from_slice(&local_section);
    archive.extend_from_slice(&central_section);
    archive.extend_from_slice(&eocd);
    Ok(archive)
}

/// Recursively collect regular files under `dir` (skipping symlinks and OS junk artifacts).
fn walk_directory_files(
    dir: &Path,
    prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("Failed to read directory '{}': {}", dir.display(), e))?;

    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("Failed to read directory entry: {}", e))?;
        let file_name = entry.file_name().to_string_lossy().to_string();
        if is_ignored_os_artifact(&file_name) {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Failed to inspect '{}': {}", path.display(), e))?;
        if meta.file_type().is_symlink() {
            continue;
        }

        let rel = if prefix.is_empty() {
            sanitize_relative_path(&file_name)
        } else {
            sanitize_relative_path(&format!("{}/{}", prefix, file_name))
        };
        if rel.is_empty() {
            continue;
        }

        if meta.is_dir() {
            walk_directory_files(&path, &rel, out)?;
        } else if meta.is_file() {
            out.push((rel, path));
        }
    }
    Ok(())
}

/// Package a local file or directory into plaintext bytes + `EncryptedFileMeta`.
pub fn package_source_path(source: &Path) -> Result<PackagedSource, String> {
    if !source.exists() {
        return Err(format!("Source path does not exist: {}", source.display()));
    }

    let metadata = fs::metadata(source)
        .map_err(|e| format!("Failed to read source metadata '{}': {}", source.display(), e))?;

    if metadata.is_file() {
        let bytes = fs::read(source)
            .map_err(|e| format!("Failed to read file '{}': {}", source.display(), e))?;
        let file_name = source
            .file_name()
            .and_then(|n| n.to_str())
            .map(sanitize_relative_path)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "download.bin".to_string());
        let mime = infer_mime_from_path(source).to_string();
        let size = bytes.len() as u64;
        return Ok(PackagedSource {
            bytes,
            meta: EncryptedFileMeta {
                name: file_name,
                mime,
                size,
                payload_type: "FILE".to_string(),
                manifest: None,
            },
        });
    }

    if metadata.is_dir() {
        let dir_name = source
            .file_name()
            .and_then(|n| n.to_str())
            .map(sanitize_relative_path)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "iyou-directory".to_string());

        let mut collected: Vec<(String, PathBuf)> = Vec::new();
        walk_directory_files(source, &dir_name, &mut collected)?;
        collected.sort_by(|a, b| a.0.cmp(&b.0));

        if collected.is_empty() {
            return Err("Selected folder contains no files to encrypt".to_string());
        }

        let mut manifest_entries = Vec::with_capacity(collected.len());
        let mut owned_records: Vec<(String, Vec<u8>)> = Vec::with_capacity(collected.len() + 1);

        for (rel_path, full_path) in collected {
            let file_bytes = fs::read(&full_path)
                .map_err(|e| format!("Failed to read '{}': {}", full_path.display(), e))?;
            let digest = hex::encode(Sha256::digest(&file_bytes));
            let mut entry_iv = [0u8; IV_LEN];
            OsRng.fill_bytes(&mut entry_iv);

            manifest_entries.push(DirectoryManifestEntry {
                name: rel_path.clone(),
                sha256: digest,
                size: file_bytes.len() as u64,
                mime: infer_mime_from_path(&full_path).to_string(),
                iv: BASE64_URL.encode(entry_iv),
            });
            owned_records.push((rel_path, file_bytes));
        }

        let manifest = DirectoryManifest {
            schema_version: 1,
            manifest_type: "directory".to_string(),
            name: dir_name.clone(),
            created_at: Utc::now().to_rfc3339(),
            entries: manifest_entries,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| format!("Failed to serialize directory manifest: {}", e))?;

        let mut zip_refs: Vec<(&str, &[u8])> = Vec::with_capacity(owned_records.len() + 1);
        zip_refs.push((DIRECTORY_MANIFEST_FILENAME, &manifest_bytes));
        for (name, data) in &owned_records {
            zip_refs.push((name.as_str(), data.as_slice()));
        }

        let zip_bytes = build_store_zip(&zip_refs)?;
        let size = zip_bytes.len() as u64;
        return Ok(PackagedSource {
            bytes: zip_bytes,
            meta: EncryptedFileMeta {
                name: format!("{}.zip", dir_name),
                mime: "application/zip".to_string(),
                size,
                payload_type: "DIRECTORY".to_string(),
                manifest: Some(manifest),
            },
        });
    }

    Err("Source path must be a regular file or directory".to_string())
}

/// Build the canonical `iyou-file-enclave-v1` message signed by Ed25519 `did:key:z6Mk...`.
pub fn build_enclave_canonical_message(
    action: &str,
    sender_did: &str,
    blossom_sha256: &str,
    timestamp: u64,
) -> String {
    format!(
        "{}\n{}\n{}\n{}\n{}",
        ENCLAVE_PROTOCOL_VERSION, action, sender_did, blossom_sha256, timestamp
    )
}

/// Sign an `iyou-file-enclave-v1` canonical payload using an Ed25519 `SigningKey`.
pub fn sign_enclave_message(
    signing_key: &SigningKey,
    action: &str,
    sender_did: &str,
    blossom_sha256: &str,
    timestamp: u64,
) -> String {
    let msg = build_enclave_canonical_message(action, sender_did, blossom_sha256, timestamp);
    let sig = signing_key.sign(msg.as_bytes());
    BASE64_URL.encode(sig.to_bytes())
}

/// Verify an `iyou-file-enclave-v1` Ed25519 signature directly against a `did:key:z6Mk...` string.
pub fn verify_enclave_did_signature(
    action: &str,
    sender_did: &str,
    blossom_sha256: &str,
    timestamp: u64,
    signature_b64u: &str,
) -> Result<(), String> {
    let suffix = sender_did
        .strip_prefix("did:key:z")
        .ok_or_else(|| "Invalid DID: expected 'did:key:z...'".to_string())?;
    let decoded = bs58::decode(suffix)
        .into_vec()
        .map_err(|_| "Invalid base58btc encoding in did:key".to_string())?;
    if decoded.len() != 34 || decoded[0] != 0xed || decoded[1] != 0x01 {
        return Err("Unsupported did:key multicodec (expected 0xed01 + 32-byte Ed25519 key)".to_string());
    }
    let pk_bytes: [u8; 32] = decoded[2..34]
        .try_into()
        .map_err(|_| "Malformed Ed25519 public key length".to_string())?;
    let verifying_key = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("Invalid Ed25519 public key: {}", e))?;

    let sig_raw = BASE64_URL
        .decode(signature_b64u.trim())
        .map_err(|_| "Malformed base64url Ed25519 signature".to_string())?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| "Invalid Ed25519 signature length (expected 64 bytes)".to_string())?;
    let sig = Ed25519Signature::from_bytes(&sig_arr);

    let canonical = build_enclave_canonical_message(action, sender_did, blossom_sha256, timestamp);
    verifying_key
        .verify(canonical.as_bytes(), &sig)
        .map_err(|_| "Ed25519 signature verification failed".to_string())
}

/// Resolve and authorize the signing persona for encrypted file sharing.
///
/// Enforces the Level 0 Air-Gap: any Anchor / `level == 0` / `derivation_index == 0`
/// or system-reserved / L3+ persona is rejected fail-closed.
pub fn resolve_authorized_share_profile<'a>(
    vault: &'a VaultStore,
    requested_profile_id: Option<&str>,
) -> Result<&'a Profile, String> {
    let profile = if let Some(pid) = requested_profile_id.map(str::trim).filter(|s| !s.is_empty()) {
        if vault.dependents.iter().any(|d| d.dependent_id == pid)
            || vault.roles.iter().any(|r| r.role_id == pid)
            || vault.businesses.iter().any(|b| b.business_id == pid)
        {
            return Err(
                "ERR_AIR_GAP_VIOLATION: Dependent, role, and business identities cannot register personal file shares"
                    .to_string(),
            );
        }
        vault
            .get_profile_by_id(pid)
            .ok_or_else(|| format!("Profile not found: '{}'", pid))?
    } else {
        vault
            .profiles
            .iter()
            .find(|p| p.active)
            .or_else(|| vault.profiles.first())
            .ok_or_else(|| "No active persona found in vault".to_string())?
    };

    if profile.derivation_index == 0
        || profile.level == 0
        || profile.is_system_reserved
        || crate::grace::is_persona_bridge_prohibited(profile)
    {
        return Err(
            "ERR_ANCHOR_AIRGAPPED: Level 0 Anchor identity cannot sign or register encrypted file shares. Switch to a Level 1 or Level 2 persona."
                .to_string(),
        );
    }

    Ok(profile)
}

/// Construct a signed Blossom `BUD-02` (`kind: 24242`) upload authorization header.
pub fn build_bud02_upload_auth_header(
    vault: &VaultStore,
    profile_id: &str,
    blossom_sha256: &str,
    now_unix: u64,
) -> Result<String, String> {
    let expiration = now_unix.saturating_add(300);
    let mut event = serde_json::json!({
        "kind": 24242,
        "created_at": now_unix as i64,
        "content": "Authorize Blossom upload",
        "tags": [
            ["t", "upload"],
            ["x", blossom_sha256],
            ["expiration", expiration.to_string()]
        ]
    });

    crate::sign_event_in_vault_for_profile(vault, &mut event, Some(profile_id))?;
    let event_bytes = serde_json::to_vec(&event)
        .map_err(|e| format!("Failed to serialize BUD-02 auth event: {}", e))?;
    Ok(format!("Nostr {}", BASE64_STD.encode(&event_bytes)))
}

/// Atomically persist encrypted ciphertext bytes to the local Blossom blobs directory.
pub fn pin_blob_to_local_blossom(
    blobs_dir: &Path,
    blossom_sha256: &str,
    ciphertext: &[u8],
) -> Result<PathBuf, String> {
    if !crate::blossom::is_valid_hash(blossom_sha256) {
        return Err("Invalid SHA-256 digest for local Blossom pin".to_string());
    }
    fs::create_dir_all(blobs_dir)
        .map_err(|e| format!("Failed to prepare local Blossom directory: {}", e))?;

    let final_path = blobs_dir.join(blossom_sha256);
    if final_path.exists() {
        return Ok(final_path);
    }

    let tmp_name = format!(".{}.{}.tmp", blossom_sha256, uuid::Uuid::new_v4());
    let tmp_path = blobs_dir.join(tmp_name);
    fs::write(&tmp_path, ciphertext)
        .map_err(|e| format!("Failed to write ciphertext to local Blossom temp file: {}", e))?;
    fs::rename(&tmp_path, &final_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Failed to commit local Blossom blob: {}", e)
    })?;

    Ok(final_path)
}

/// Upload encrypted ciphertext bytes to an upstream Blossom server (`BUD-02` `PUT`).
async fn upload_ciphertext_to_remote_blossom(
    client: &reqwest::Client,
    upload_url: &str,
    blossom_sha256: &str,
    auth_header: &str,
    ciphertext: Vec<u8>,
) -> Result<(), String> {
    let resp = client
        .put(upload_url)
        .header("Content-Type", "application/octet-stream")
        .header("X-SHA-256", blossom_sha256)
        .header("Authorization", auth_header)
        .body(ciphertext)
        .send()
        .await
        .map_err(|e| format!("Remote Blossom upload request failed: {}", e))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        let snippet: String = body.chars().take(160).collect();
        return Err(format!(
            "Remote Blossom upload rejected (HTTP {}): {}",
            status.as_u16(),
            snippet
        ));
    }
    Ok(())
}

/// Register transfer metadata with `iyou_file` (`POST /api/v1/enclave/shares/register/`).
///
/// Strictly zero-knowledge: never transmits DEK, URL fragment, passphrase, or filename.
async fn register_share_with_gateway(
    client: &reqwest::Client,
    gateway_base_url: &str,
    sender_did: &str,
    blossom_sha256: &str,
    timestamp: u64,
    signature_b64u: &str,
    payload_type: &str,
    encrypted_size_bytes: u64,
    chunk_count: u32,
    expires_in_hours: u32,
    max_downloads: Option<u32>,
) -> Result<(Option<String>, Option<String>), String> {
    let register_url = format!(
        "{}/api/v1/enclave/shares/register/",
        gateway_base_url.trim_end_matches('/')
    );

    let mut payload = serde_json::json!({
        "sender_did": sender_did,
        "blossom_sha256": blossom_sha256,
        "timestamp": timestamp,
        "signature_b64u": signature_b64u,
        "payload_type": payload_type,
        "encrypted_size_bytes": encrypted_size_bytes,
        "chunk_count": chunk_count,
        "expires_in_hours": expires_in_hours,
    });
    if let Some(limit) = max_downloads {
        payload["max_downloads"] = serde_json::json!(limit);
    }

    let resp = client
        .post(&register_url)
        .header("Content-Type", "application/json")
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("Failed to reach iyou_file registration gateway: {}", e))?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let snippet: String = text.chars().take(200).collect();
        return Err(format!(
            "iyou_file registration failed (HTTP {}): {}",
            status.as_u16(),
            snippet
        ));
    }

    let json_val: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    let share_id = json_val
        .get("share_id")
        .and_then(|v| v.as_str())
        .map(String::from);
    let download_path = json_val
        .get("download_path")
        .and_then(|v| v.as_str())
        .map(String::from);

    Ok((share_id, download_path))
}

/// End-to-end Tauri command: encrypt a local file or directory, pin to local Blossom (`:9002`),
/// optionally upload via `BUD-02` to `cdn.iyou.me/upload`, register with `file.iyou.me`, and
/// return the ready-to-share URL containing the local `#dek` / `#pw.<salt>.<wrapped_dek>` fragment.
pub async fn create_encrypted_file_share_inner(
    app: &AppHandle,
    options: CreateEncryptedShareOptions,
) -> Result<EnclaveShareResult, String> {
    if crate::enclave_is_locked(app) {
        return Err(crate::enclave_locked_error().to_string());
    }

    let source_trimmed = options.source_path.trim();
    if source_trimmed.is_empty() {
        return Err("Select a local file or folder to encrypt and share".to_string());
    }

    let expires_in_hours = options.expires_in_hours.unwrap_or(DEFAULT_EXPIRES_IN_HOURS);
    if !(1..=720).contains(&expires_in_hours) {
        return Err("Expiry must be between 1 and 720 hours".to_string());
    }
    if let Some(limit) = options.max_downloads {
        if limit < 1 {
            return Err("max_downloads must be at least 1".to_string());
        }
    }

    let vault = vault::load_vault(app)?;
    let profile = resolve_authorized_share_profile(&vault, options.profile_id.as_deref())?;
    let profile_id = profile.profile_id.clone();
    let sender_did = profile.did.clone();
    let ed_kp = vault::get_profile_keypair(&vault, &profile_id)?;

    let passphrase_opt = options
        .passphrase
        .map(|pw| Zeroizing::new(pw.trim().to_string()))
        .filter(|pw| !pw.is_empty());

    // Run CPU-bound packaging, PBKDF2 KEK derivation, and chunked AES-GCM off the async executor.
    let source_path_buf = PathBuf::from(source_trimmed);
    let encrypted = tokio::task::spawn_blocking(move || {
        let packaged = package_source_path(&source_path_buf)?;
        encrypt_iyoufile_v1(
            &packaged.bytes,
            &packaged.meta,
            passphrase_opt.as_deref().map(|s| s.as_str()),
        )
    })
    .await
    .map_err(|e| format!("Encryption worker failed: {}", e))??;

    // 1. Pin ciphertext to local Blossom PDS (`{app_local_data_dir}/blobs/<sha256>`).
    let app_data = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("Failed to resolve local data directory: {}", e))?;
    let blobs_dir = app_data.join("blobs");
    pin_blob_to_local_blossom(&blobs_dir, &encrypted.blossom_sha256, &encrypted.ciphertext)?;

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "System clock before UNIX epoch".to_string())?
        .as_secs();

    // Route outbound Blossom/gateway federation through the SOCKS5
    // dispatcher (loopback targets always bypass the proxy).
    let routing_target = options
        .remote_blossom_upload_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_REMOTE_BLOSSOM_UPLOAD_URL);
    let outbound_prefs = crate::load_preferences(app);
    let http_client =
        crate::network::build_outbound_http_client(routing_target, &outbound_prefs, Duration::from_secs(120))
            .map_err(|e| format!("Failed to initialize HTTP client: {}", e))?;

    // 2. Upload ciphertext to upstream Blossom (`BUD-02` `kind: 24242`) if enabled.
    let upload_remote = options.upload_remote.unwrap_or(true);
    let mut remote_uploaded = false;
    if upload_remote {
        let remote_url = options
            .remote_blossom_upload_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_REMOTE_BLOSSOM_UPLOAD_URL);
        let bud02_auth = build_bud02_upload_auth_header(
            &vault,
            &profile_id,
            &encrypted.blossom_sha256,
            now_unix,
        )?;
        upload_ciphertext_to_remote_blossom(
            &http_client,
            remote_url,
            &encrypted.blossom_sha256,
            &bud02_auth,
            encrypted.ciphertext,
        )
        .await?;
        remote_uploaded = true;
    }

    // 3. Register transfer metadata with `iyou_file` using `iyou-file-enclave-v1` Ed25519 signature.
    let gateway_base = options
        .file_gateway_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_FILE_GATEWAY_URL)
        .trim_end_matches('/');

    let sig_b64u = sign_enclave_message(
        &ed_kp.signing_key,
        "register",
        &sender_did,
        &encrypted.blossom_sha256,
        now_unix,
    );

    let (share_id, _download_path) = register_share_with_gateway(
        &http_client,
        gateway_base,
        &sender_did,
        &encrypted.blossom_sha256,
        now_unix,
        &sig_b64u,
        &encrypted.payload_type,
        encrypted.encrypted_size_bytes,
        encrypted.chunk_count,
        expires_in_hours,
        options.max_downloads,
    )
    .await?;

    let share_url = format!(
        "{}/d/{}#{}",
        gateway_base, encrypted.blossom_sha256, &*encrypted.fragment
    );

    Ok(EnclaveShareResult {
        share_url,
        blossom_sha256: encrypted.blossom_sha256,
        payload_type: encrypted.payload_type,
        encrypted_size_bytes: encrypted.encrypted_size_bytes,
        chunk_count: encrypted.chunk_count,
        local_pinned: true,
        remote_uploaded,
        registered: true,
        sender_did,
        passphrase_protected: encrypted.passphrase_protected,
        share_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::VaultStore;
    use std::io::Write;

    #[test]
    fn test_iyoufile_v1_multichunk_aes_gcm_roundtrip_and_tamper_rejection() {
        // 4 MiB + 123 KiB forces 2 encrypted chunks (> 4 MiB).
        let total_len = CHUNK_SIZE + 123 * 1024;
        let mut plaintext = vec![0u8; total_len];
        for (idx, b) in plaintext.iter_mut().enumerate() {
            *b = ((idx * 31 + 17) & 0xff) as u8;
        }

        let meta = EncryptedFileMeta {
            name: "large-report.bin".to_string(),
            mime: "application/octet-stream".to_string(),
            size: plaintext.len() as u64,
            payload_type: "FILE".to_string(),
            manifest: None,
        };

        let encrypted = encrypt_iyoufile_v1(&plaintext, &meta, None).expect("encrypt multi-chunk");
        assert_eq!(encrypted.chunk_count, 2);
        assert_eq!(encrypted.payload_type, "FILE");
        assert!(!encrypted.passphrase_protected);
        assert_eq!(encrypted.fragment.len(), 43); // 32 bytes base64url unpadded
        assert_eq!(&encrypted.ciphertext[0..8], IYOUFILE_MAGIC);
        assert_eq!(encrypted.ciphertext[8], IYOUFILE_VERSION);
        assert_eq!(encrypted.ciphertext[9], FLAG_FILE);
        assert_eq!(
            u32::from_be_bytes(encrypted.ciphertext[12..16].try_into().unwrap()),
            CHUNK_SIZE as u32
        );
        assert_eq!(
            u32::from_be_bytes(encrypted.ciphertext[16..20].try_into().unwrap()),
            2
        );
        assert_eq!(
            u64::from_be_bytes(encrypted.ciphertext[24..32].try_into().unwrap()),
            total_len as u64
        );

        let expected_sha = hex::encode(Sha256::digest(&encrypted.ciphertext));
        assert_eq!(encrypted.blossom_sha256, expected_sha);

        let (decrypted, decoded_meta) =
            decrypt_iyoufile_v1(&encrypted.ciphertext, &encrypted.fragment, None)
                .expect("decrypt multi-chunk");
        assert_eq!(decrypted, plaintext);
        assert_eq!(decoded_meta, meta);

        // Flip 1 bit in final chunk ciphertext -> must fail GCM authentication.
        let mut tampered = encrypted.ciphertext.clone();
        let last_idx = tampered.len() - 1;
        tampered[last_idx] ^= 0x01;
        assert!(decrypt_iyoufile_v1(&tampered, &encrypted.fragment, None).is_err());

        // Empty 0-byte file emits 1 empty chunk and round-trips cleanly.
        let empty_meta = EncryptedFileMeta {
            name: "empty.txt".to_string(),
            mime: "text/plain".to_string(),
            size: 0,
            payload_type: "FILE".to_string(),
            manifest: None,
        };
        let empty_enc = encrypt_iyoufile_v1(&[], &empty_meta, None).expect("encrypt empty");
        assert_eq!(empty_enc.chunk_count, 1);
        let (empty_plain, empty_dec_meta) =
            decrypt_iyoufile_v1(&empty_enc.ciphertext, &empty_enc.fragment, None)
                .expect("decrypt empty");
        assert!(empty_plain.is_empty());
        assert_eq!(empty_dec_meta, empty_meta);
    }

    #[test]
    fn test_pbkdf2_aes_256_kw_passphrase_wrap_and_unwrap_roundtrip() {
        let plaintext = b"zero-knowledge passphrase-wrapped payload";
        let meta = EncryptedFileMeta {
            name: "secret.txt".to_string(),
            mime: "text/plain".to_string(),
            size: plaintext.len() as u64,
            payload_type: "FILE".to_string(),
            manifest: None,
        };

        let encrypted = encrypt_iyoufile_v1(plaintext, &meta, Some("correct-horse-battery-staple"))
            .expect("encrypt with passphrase");
        assert!(encrypted.passphrase_protected);
        assert!(encrypted.fragment.starts_with("pw."));
        let parts: Vec<&str> = encrypted.fragment.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], "pw");
        assert_eq!(parts[1].len(), 22); // 16-byte salt base64url unpadded
        assert_eq!(parts[2].len(), 54); // 40-byte wrapped DEK base64url unpadded

        // Direct DEK unwrap matches original random DEK byte-for-byte.
        let unwrapped_dek =
            unwrap_dek_with_passphrase(&encrypted.fragment, "correct-horse-battery-staple")
                .expect("unwrap DEK");
        assert_eq!(*unwrapped_dek, *encrypted.dek);

        // Full IYOUFILE v1 decryption with correct passphrase succeeds.
        let (decrypted, decoded_meta) = decrypt_iyoufile_v1(
            &encrypted.ciphertext,
            &encrypted.fragment,
            Some("correct-horse-battery-staple"),
        )
        .expect("decrypt with passphrase");
        assert_eq!(decrypted, plaintext);
        assert_eq!(decoded_meta, meta);

        // Wrong passphrase or missing passphrase must fail closed.
        assert!(
            decrypt_iyoufile_v1(&encrypted.ciphertext, &encrypted.fragment, Some("wrong-pw"))
                .is_err()
        );
        assert!(decrypt_iyoufile_v1(&encrypted.ciphertext, &encrypted.fragment, None).is_err());
    }

    #[test]
    fn test_iyou_file_enclave_v1_ed25519_signature_verification() {
        let seed = [0x42u8; 32];
        let kp = vault::derive_deterministic_keypair(&seed, 1);
        assert!(kp.did.starts_with("did:key:z6Mk"));

        let blossom_sha256 = hex::encode(Sha256::digest(b"enclave-drop-test-ciphertext"));
        let ts = 1_765_692_000u64;

        let sig_b64u = sign_enclave_message(
            &kp.signing_key,
            "register",
            &kp.did,
            &blossom_sha256,
            ts,
        );

        verify_enclave_did_signature("register", &kp.did, &blossom_sha256, ts, &sig_b64u)
            .expect("valid enclave signature must verify");

        // Tampered action, hash, timestamp, or DID must fail closed.
        assert!(
            verify_enclave_did_signature("revoke", &kp.did, &blossom_sha256, ts, &sig_b64u).is_err()
        );
        assert!(
            verify_enclave_did_signature("register", &kp.did, &blossom_sha256, ts + 1, &sig_b64u)
                .is_err()
        );
        let other_kp = vault::derive_deterministic_keypair(&seed, 2);
        assert!(
            verify_enclave_did_signature("register", &other_kp.did, &blossom_sha256, ts, &sig_b64u)
                .is_err()
        );
    }

    #[test]
    fn test_level_0_anchor_airgap_guard_blocks_file_share() {
        let seed = [0x11u8; 32];
        let l0 = vault::derive_deterministic_keypair(&seed, 0);
        let l1 = vault::derive_deterministic_keypair(&seed, 1);
        let l2 = vault::derive_deterministic_keypair(&seed, 2);

        let make_profile = |id: &str, idx: u32, level: u8, reserved: bool, active: bool, did: String| {
            Profile {
                profile_id: id.to_string(),
                profile_name: id.to_string(),
                derivation_index: idx,
                did,
                credentials: vec![],
                nostr_pubkey_hex: vault::derive_secp256k1_pubkey_hex(&seed, idx),
                level,
                is_system_reserved: reserved,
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
        };

        let mut vault = VaultStore {
            root_seed_base58: bs58::encode(seed).into_string(),
            profiles: vec![
                make_profile("anchor", 0, 0, true, true, l0.did.clone()),
                make_profile("primary", 1, 1, false, false, l1.did.clone()),
                make_profile("burner", 2, 2, false, false, l2.did.clone()),
            ],
            sovereign_identities: vec![],
            dependents: vec![],
            roles: vec![],
            businesses: vec![],
            child_pods: vec![],
        };

        // Active profile is Level 0 -> fail closed.
        let err_active = resolve_authorized_share_profile(&vault, None).unwrap_err();
        assert!(err_active.contains("ERR_ANCHOR_AIRGAPPED"));

        // Explicitly requesting "anchor" -> fail closed.
        let err_explicit = resolve_authorized_share_profile(&vault, Some("anchor")).unwrap_err();
        assert!(err_explicit.contains("ERR_ANCHOR_AIRGAPPED"));

        // Explicitly requesting Level 1 or Level 2 succeeds.
        let p1 = resolve_authorized_share_profile(&vault, Some("primary")).expect("L1 allowed");
        assert_eq!(p1.derivation_index, 1);
        let p2 = resolve_authorized_share_profile(&vault, Some("burner")).expect("L2 allowed");
        assert_eq!(p2.derivation_index, 2);

        // Switching active profile to L1 allows default resolution and BUD-02 event signing.
        vault.profiles[0].active = false;
        vault.profiles[1].active = true;
        let active_l1 = resolve_authorized_share_profile(&vault, None).expect("active L1 allowed");
        assert_eq!(active_l1.profile_id, "primary");

        let sha = hex::encode(Sha256::digest(b"bud02-test"));
        let auth_header =
            build_bud02_upload_auth_header(&vault, "primary", &sha, 1_765_692_000)
                .expect("BUD-02 auth header signed by L1");
        assert!(auth_header.starts_with("Nostr "));
        let decoded = BASE64_STD
            .decode(auth_header.strip_prefix("Nostr ").unwrap())
            .expect("valid base64");
        let evt: serde_json::Value = serde_json::from_slice(&decoded).expect("valid JSON");
        assert_eq!(evt["kind"], 24242);
        assert_eq!(evt["pubkey"], active_l1.nostr_pubkey_hex);
        assert!(evt["sig"].as_str().unwrap().len() == 128);
    }

    #[test]
    fn test_directory_packaging_builds_store_zip_and_skips_os_artifacts() {
        let tmp_root = std::env::temp_dir().join(format!("iyou_share_dir_{}", uuid::Uuid::new_v4()));
        let sub_dir = tmp_root.join("nested");
        fs::create_dir_all(&sub_dir).expect("create temp dir");

        fs::File::create(tmp_root.join("hello.txt"))
            .unwrap()
            .write_all(b"hello enclave")
            .unwrap();
        fs::File::create(sub_dir.join("notes.md"))
            .unwrap()
            .write_all(b"# Encrypted Folder")
            .unwrap();
        // OS artifacts must be skipped
        fs::File::create(tmp_root.join(".DS_Store"))
            .unwrap()
            .write_all(b"junk")
            .unwrap();
        fs::File::create(sub_dir.join("Thumbs.db"))
            .unwrap()
            .write_all(b"junk")
            .unwrap();

        let packaged = package_source_path(&tmp_root).expect("package directory");
        assert_eq!(packaged.meta.payload_type, "DIRECTORY");
        assert_eq!(packaged.meta.mime, "application/zip");
        let manifest = packaged.meta.manifest.as_ref().expect("manifest present");
        assert_eq!(manifest.schema_version, 1);
        assert_eq!(manifest.manifest_type, "directory");
        assert_eq!(manifest.entries.len(), 2);
        assert!(manifest.entries.iter().all(|e| !e.name.contains(".DS_Store")));
        assert!(manifest.entries.iter().all(|e| !e.name.contains("Thumbs.db")));

        // Verify STORE ZIP starts with PK\x03\x04 local header and contains _iyou_manifest.json.
        assert_eq!(&packaged.bytes[0..4], b"PK\x03\x04");
        let zip_str = String::from_utf8_lossy(&packaged.bytes);
        assert!(zip_str.contains(DIRECTORY_MANIFEST_FILENAME));
        assert!(zip_str.contains("hello.txt"));
        assert!(zip_str.contains("nested/notes.md"));

        // Encrypt & decrypt the directory bundle round-trip.
        let encrypted = encrypt_iyoufile_v1(&packaged.bytes, &packaged.meta, None)
            .expect("encrypt directory bundle");
        assert_eq!(encrypted.ciphertext[9], FLAG_DIRECTORY);
        let (decrypted_zip, decoded_meta) =
            decrypt_iyoufile_v1(&encrypted.ciphertext, &encrypted.fragment, None)
                .expect("decrypt directory bundle");
        assert_eq!(decrypted_zip, packaged.bytes);
        assert_eq!(decoded_meta.payload_type, "DIRECTORY");

        let _ = fs::remove_dir_all(&tmp_root);
    }
}
