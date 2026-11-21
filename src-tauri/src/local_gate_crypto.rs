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

//! Canonical Local Gate Cryptographic Envelope (OMNI-ENCLAVE-SPEC-V1 §4.1)
//!
//! Provides memory-hard KDF (Argon2id) and AES-256-GCM authenticated
//! encryption for local gate master root seed wrapping at rest.
//! Supports canonical `ver: 2` envelopes with backward compatibility for
//! legacy `ver: 1` and base64 plaintext envelopes.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

pub const LOCAL_GATE_HKDF_INFO: &[u8] = b"iyou-mobile/local-gate/v1";
pub const ARGON2_M_COST: u32 = 65536; // 64 MiB
pub const ARGON2_T_COST: u32 = 3;
pub const ARGON2_P_COST: u32 = 1;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Argon2ParamsWire {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalGateEnvelopeV2 {
    pub ver: u8,
    pub kdf: String,
    pub params: Argon2ParamsWire,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_b64: String,
    pub tag_b64: String,
}

/// Derive a 32-byte AES-256-GCM key from a passphrase and salt using
/// Argon2id followed by HKDF-SHA256 domain expansion.
pub fn derive_local_gate_key_argon2id(
    passphrase: &str,
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(
        ARGON2_M_COST,
        ARGON2_T_COST,
        ARGON2_P_COST,
        Some(32),
    )
    .map_err(|e| format!("Invalid Argon2 params: {}", e))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut intermediate_key = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut intermediate_key)
        .map_err(|e| format!("Argon2id KDF derivation failed: {}", e))?;

    // HKDF-SHA256 domain expansion
    let hk = Hkdf::<Sha256>::new(Some(salt), &intermediate_key);
    intermediate_key.zeroize();

    let mut final_key = Zeroizing::new([0u8; 32]);
    hk.expand(LOCAL_GATE_HKDF_INFO, &mut *final_key)
        .map_err(|e| format!("HKDF expansion failed: {}", e))?;

    Ok(final_key)
}

/// Legacy ver: 1 key derivation (HKDF-SHA256 directly from passphrase).
pub fn derive_local_gate_key_v1(
    passphrase: &str,
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, String> {
    let hk = Hkdf::<Sha256>::new(Some(salt), passphrase.as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(LOCAL_GATE_HKDF_INFO, &mut *key)
        .map_err(|e| format!("HKDF v1 expansion failed: {}", e))?;
    Ok(key)
}

/// Seal a plaintext buffer (such as the 32-byte master seed) into a canonical
/// `ver: 2` Argon2id local gate envelope.
pub fn seal_local_gate_v2(
    plaintext: &[u8],
    passphrase: &str,
) -> Result<LocalGateEnvelopeV2, String> {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);

    let key = derive_local_gate_key_argon2id(passphrase, &salt)?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(&*key)
        .map_err(|e| format!("AES-256-GCM cipher init failed: {}", e))?;

    let payload = Payload {
        msg: plaintext,
        aad: LOCAL_GATE_HKDF_INFO,
    };

    let mut ct_with_tag = cipher
        .encrypt(nonce, payload)
        .map_err(|e| format!("AES-256-GCM seal failed: {}", e))?;

    if ct_with_tag.len() < TAG_LEN {
        return Err("Ciphertext buffer too short".to_string());
    }

    let tag_bytes = ct_with_tag.split_off(ct_with_tag.len() - TAG_LEN);
    let ciphertext_bytes = ct_with_tag;

    Ok(LocalGateEnvelopeV2 {
        ver: 2,
        kdf: "argon2id".to_string(),
        params: Argon2ParamsWire {
            m_cost: ARGON2_M_COST,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
        },
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_b64: BASE64.encode(&ciphertext_bytes),
        tag_b64: BASE64.encode(&tag_bytes),
    })
}

/// Unseal a `ver: 2` Argon2id envelope into a zeroizing plaintext buffer.
pub fn unseal_local_gate_v2(
    envelope: &LocalGateEnvelopeV2,
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if envelope.ver != 2 {
        return Err(format!("Unsupported envelope version: {}", envelope.ver));
    }
    if envelope.kdf != "argon2id" {
        return Err(format!("Unsupported KDF: {}", envelope.kdf));
    }

    let salt = hex::decode(&envelope.salt_hex)
        .map_err(|e| format!("Invalid salt hex: {}", e))?;
    let nonce_bytes = hex::decode(&envelope.nonce_hex)
        .map_err(|e| format!("Invalid nonce hex: {}", e))?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(format!("Invalid nonce length: {}", nonce_bytes.len()));
    }

    let ciphertext = BASE64
        .decode(&envelope.ciphertext_b64)
        .map_err(|e| format!("Invalid ciphertext base64: {}", e))?;
    let tag = BASE64
        .decode(&envelope.tag_b64)
        .map_err(|e| format!("Invalid tag base64: {}", e))?;
    if tag.len() != TAG_LEN {
        return Err(format!("Invalid tag length: {}", tag.len()));
    }

    let key = derive_local_gate_key_argon2id(passphrase, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&*key)
        .map_err(|e| format!("AES-256-GCM cipher init failed: {}", e))?;

    let nonce = Nonce::from_slice(&nonce_bytes);

    let mut combined = ciphertext;
    combined.extend_from_slice(&tag);

    let payload = Payload {
        msg: &combined,
        aad: LOCAL_GATE_HKDF_INFO,
    };

    let plaintext = cipher
        .decrypt(nonce, payload)
        .map_err(|_| "Decryption failed: incorrect PIN/passphrase or corrupted envelope".to_string())?;

    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_local_gate_v2_seal_unseal_roundtrip() {
        let secret = b"my-ultra-secret-32-byte-root-see";
        let passphrase = "correct-horse-battery-staple";

        let envelope = seal_local_gate_v2(secret, passphrase).expect("Seal must succeed");
        assert_eq!(envelope.ver, 2);
        assert_eq!(envelope.kdf, "argon2id");
        assert_eq!(envelope.params.m_cost, 65536);

        let unsealed = unseal_local_gate_v2(&envelope, passphrase).expect("Unseal must succeed");
        assert_eq!(&*unsealed, secret);

        // Incorrect passphrase must fail closed
        let failed = unseal_local_gate_v2(&envelope, "wrong-passphrase");
        assert!(failed.is_err());
    }
}
