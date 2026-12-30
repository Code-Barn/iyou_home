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

//! Invite Capability Tokens (RFC-002).
//!
//! Signed, quota-limited admission credentials minted with the active Level 1
//! Ed25519 identity. Every minted token is recorded in a local SQLite ledger
//! (`invites.db`) as an `invite_graph` edge (`parent_did → child_did`, with
//! `child_did = ''` while the invite is unclaimed), a full `issued_tokens`
//! payload row for copy/QR/validation, and a `revoked_nonces` tombstone set.
//!
//! Signature scheme (RFC-002 §3.2):
//!   1. Canonical payload: JSON with alphabetically sorted keys and zero
//!      insignificant whitespace over the ten token fields (signature
//!      excluded).
//!   2. Digest: SHA-256 of the canonical payload bytes.
//!   3. Signature: Ed25519 over the 32-byte digest, base58-encoded.
//!
//! Issuance policy (RFC-002 §5.2):
//!   - Admin:   unlimited issuance of any tier (locally scoped via the
//!              `issuers` table, operator-configured).
//!   - Genesis: the vault's root / Operator identity (current L1 Public
//!              Persona). Uncapped issuance, because the same chicken-and-egg
//!              deadlock that waives mutual vetting (`is_genesis`, resolved
//!              structurally against the local vault) also applies to the
//!              token count: an operator onboarding a community must be able
//!              to keep minting after the third invite. The moderation-flag
//!              gate and the member-tier restriction still apply.
//!   - Member:  member-tier tokens only, ≤ 3 per rolling 30-day window,
//!              gated on vetting (account age > 14 d, ≥ 5 mutual contacts,
//!              0 active moderation flags).
//!   - Guest:   cannot mint.
//!
//! Quota accounting counts only tokens that still hold admission value:
//! a token that was revoked *before it was ever redeemed* returns its slot
//! to the rolling window (see `quota_used_last_30d`). A token that carried
//! real admissions (`uses_count > 0`) keeps its slot, so revoking a token
//! after the fact cannot launder Sybil volume back into a fresh budget.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

use tauri::{AppHandle, Manager};

// ---------- constants (RFC-002 §5.2) ----------

/// Token schema version.
pub const TOKEN_VERSION: u8 = 1;
/// Member issuance cap per rolling 30-day window.
pub const MEMBER_MONTHLY_QUOTA: u32 = 3;
/// Founding Steward issuance cap per rolling 30-day window.
pub const STEWARD_MONTHLY_QUOTA: u32 = 10;
/// Member vetting: account must be older than 14 days.
pub const MEMBER_ACCOUNT_AGE_DAYS: i64 = 14;
/// Member vetting: default mutual-contact requirement (5).
///
/// Operators may tune this per-enclave via
/// `UserPreferences::invite_min_contacts` (see `set_vetting_threshold`), but
/// it is clamped to `[MIN_CONTACTS_THRESHOLD_FLOOR,
/// MAX_CONTACTS_THRESHOLD_CEILING]` so the anti-Sybil gate can be tightened or
/// relaxed but never removed for ordinary members.
pub const MEMBER_MIN_CONTACTS: usize = 5;
/// Hard floor for the operator-tunable mutual-contact threshold.
///
/// Genesis/Admin issuers bypass the gate entirely (see
/// `VettingSnapshot::is_genesis`); every other member is held to at least this
/// many mutual contacts, so no configuration can reduce ordinary-peer
/// anti-Sybil to zero.
pub const MIN_CONTACTS_THRESHOLD_FLOOR: usize = 1;
/// Hard ceiling for the operator-tunable mutual-contact threshold.
pub const MAX_CONTACTS_THRESHOLD_CEILING: usize = 50;
/// Upper bound on `valid_days` when minting (RFC §5.1: expiry ≤ 90 d).
pub const MAX_VALID_DAYS: u64 = 90;
/// Upper bound on `valid_days` when minting a `StewardDelegation` VC.
pub const MAX_STEWARD_DELEGATION_DAYS: u64 = 365;
/// `max_uses` clamp for ordinary peer issuers (RFC §5.1: shared family tokens
/// ≤ 4). Genesis/Admin identities mint community-scale codes and are held to
/// `MAX_USES_PER_TOKEN_GENESIS` instead — see `max_uses_limit_for`.
pub const MAX_USES_PER_TOKEN: u32 = 4;
/// `max_uses` ceiling for Founding Stewards (delegated network seeders).
pub const MAX_USES_PER_TOKEN_STEWARD: u32 = 25;
/// `max_uses` ceiling for Genesis / Operator issuers, who mint community-scale
/// onboarding codes (e.g. a 10–50 use campus or mesh invite).
///
/// A high-`max_uses` token is a *shared bearer credential*: every holder of
/// the link can consume a use. Issuers minting community codes should treat the
/// QR/link as a secret and prefer short `valid_days`.
pub const MAX_USES_PER_TOKEN_GENESIS: u32 = 100;
/// W3C Verifiable Credential type name for delegated Founding Stewards.
pub const STEWARD_DELEGATION_VC_TYPE: &str = "StewardDelegation";
/// Airlock landing page for scannable invites.
///
/// QR codes and share links point at an absolute HTTPS URL rather than the raw
/// token JSON: phone cameras only offer "Open in Safari/Chrome" for payloads
/// they recognise as links, and otherwise mis-parse a JSON blob as an
/// SMS/phone-number payload.
pub const INVITE_AIRLOCK_BASE: &str = "https://iyou.me/airlock/";
/// Nonce floor: 16 random bytes = 32 lowercase hex chars.
pub const NONCE_MIN_BYTES: usize = 16;

// ---------- wire types ----------

/// Issuer / invite role. Wire values are the lowercase variant names:
/// "admin" | "steward" | "member" | "guest".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InviteTier {
    Admin,
    Steward,
    Member,
    Guest,
}

impl InviteTier {
    pub fn parse(s: &str) -> Result<InviteTier, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "admin" => Ok(InviteTier::Admin),
            "steward" => Ok(InviteTier::Steward),
            "member" => Ok(InviteTier::Member),
            "guest" => Ok(InviteTier::Guest),
            other => Err(format!(
                "Unknown invite tier '{}' (expected admin | steward | member | guest)",
                other
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            InviteTier::Admin => "admin",
            InviteTier::Steward => "steward",
            InviteTier::Member => "member",
            InviteTier::Guest => "guest",
        }
    }
}

/// Signed invite capability token. Field order here is for struct ergonomics;
/// the canonical signing payload is re-sorted alphabetically (see
/// `canonical_payload`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteCapabilityToken {
    pub v: u8,
    pub issuer_did: String,
    /// Empty string = portable across satellites.
    pub satellite_id: String,
    /// >= 16 random hex bytes (32+ lowercase hex chars).
    pub nonce: String,
    pub max_uses: u32,
    pub uses_count: u32,
    /// "admin" | "steward" | "member" | "guest".
    pub tier: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub scope: Vec<String>,
    /// Base58 Ed25519 signature over SHA-256(canonical payload). Not part of
    /// the signed payload.
    #[serde(default)]
    pub signature: String,
    /// Active W3C `StewardDelegation` VC embedded when minted under delegated
    /// Founding Steward standing so `iyou_idp` can verify the delegation chain.
    /// Omitted when `None` so standard tokens remain byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_vc: Option<serde_json::Value>,
}

/// Signed W3C `StewardDelegation` credential handoff returned when an Admin
/// promotes a friend to Founding Steward.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StewardDelegationResult {
    pub vc_json: String,
    pub subject_did: String,
    pub issuer_did: String,
    pub expires_at: u64,
}

/// Outcome of a token gate evaluation. `reason` carries the RFC-002 denial
/// code (`INVITE_INVALID | INVITE_EXPIRED | INVITE_USED | INVITE_REVOKED`)
/// when `valid` is false.
#[derive(Debug, Clone, Serialize)]
pub struct ValidationResult {
    pub valid: bool,
    pub reason: Option<String>,
    pub detail: Option<String>,
    pub issuer_did: Option<String>,
    pub tier: Option<String>,
    pub expires_at: Option<u64>,
}

/// One issued invite, rendered for the management table.
#[derive(Debug, Clone, Serialize)]
pub struct InviteRecord {
    pub nonce: String,
    /// Full signed token JSON — copyable and QR-encodable.
    pub token_json: String,
    /// Base64url-encoded token JSON for deep link airlock URLs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_base64: Option<String>,
    pub issuer_did: String,
    pub tier: String,
    pub created_at: u64,
    pub expires_at: u64,
    /// Recipient DID once claimed; `None` while unclaimed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_did: Option<String>,
    pub uses_count: u32,
    pub max_uses: u32,
    /// "live" | "used" | "revoked" | "expired".
    pub status: String,
}

/// Issuer standing for the UI badge: role, rolling quota, vetting progress.
#[derive(Debug, Clone, Serialize)]
pub struct VettingStatus {
    pub account_age_days: i64,
    pub contact_count: usize,
    /// Operator-configurable mutual-contact requirement applied to ordinary
    /// members. Clamped to `[MIN_CONTACTS_THRESHOLD_FLOOR,
    /// MAX_CONTACTS_THRESHOLD_CEILING]`.
    pub min_contacts_required: usize,
    /// `min_contacts_required - contact_count`. Negative when the issuer is
    /// short of the requirement.
    pub contacts_remaining: i64,
    pub active_moderation_flags: usize,
    pub account_age_ok: bool,
    pub contacts_ok: bool,
    pub flags_ok: bool,
    /// True when the issuer may mint under the current standing. Genesis and
    /// Admin issuers are `true` regardless of the contact threshold.
    pub eligible: bool,
    /// True when the issuer is the vault's root / Genesis identity (the
    /// operator's Level 1 public persona). Genesis issuers are exempt from the
    /// account-age and mutual-contact gates, which are otherwise impossible to
    /// satisfy during first-run bootstrap.
    pub is_genesis: bool,
    /// True when the issuer has Founding Steward standing (either `steward` in
    /// `invites.db` or a valid, unexpired `StewardDelegation` VC in the vault).
    pub is_steward: bool,
    /// True specifically when the vault holds a valid, unexpired
    /// `StewardDelegation` VC bound to the active DID.
    pub has_steward_credential: bool,
    /// Human-readable explanation of why the mutual-vetting gate is not being
    /// applied, or `None` when ordinary vetting is in force.
    pub bypass_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IssuerStatus {
    pub did: String,
    pub role: String,
    pub quota_used_last_30d: u32,
    /// 0 = unlimited.
    pub quota_limit: u32,
    /// Rolling 30-day issuance cap for this issuer, or `None` when no cap is
    /// in force (`Admin` registry entries and the Genesis / Operator
    /// identity). This is the authority the frontend reads: it must never
    /// assume a fixed ceiling of 3, which is the *ordinary member* bound.
    pub issuance_quota_limit: Option<u32>,
    /// Effective `max_uses` ceiling for this issuer: 4 for ordinary members,
    /// 100 for Genesis / Operator. Surfaced so the modal's input bounds match
    /// the enforcing predicate instead of hard-coding a stale limit.
    pub max_uses_limit: u32,
    pub vetting: VettingStatus,
}

/// Rendered invite handoff: the scannable deep link plus its QR data URL.
///
/// The enclave builds both from one `token_json` so the wire format (airlock
/// base + base64url token) has exactly one authority — the frontend never
/// hand-rolls the link.
#[derive(Debug, Clone, Serialize)]
pub struct InviteQrPayload {
    /// `https://iyou.me/airlock/?invite=<base64url token>` — shareable and
    /// scannable as a browser link.
    pub link: String,
    /// `data:image/png;base64,...` QR encoding of `link`.
    pub qr_data_url: String,
}

// ---------- crypto core (RFC-002 §3) ----------

/// Serialize the ten signed fields as a JSON object with alphabetically
/// sorted keys and no insignificant whitespace.
pub fn canonical_payload(token: &InviteCapabilityToken) -> Result<Vec<u8>, String> {
    let canonical: BTreeMap<String, serde_json::Value> =
        serde_json::from_value(serde_json::json!({
            "v": token.v,
            "issuer_did": token.issuer_did,
            "satellite_id": token.satellite_id,
            "nonce": token.nonce,
            "max_uses": token.max_uses,
            "uses_count": token.uses_count,
            "tier": token.tier,
            "created_at": token.created_at,
            "expires_at": token.expires_at,
            "scope": token.scope,
        }))
        .map_err(|e| format!("Canonical mapping failed: {}", e))?;
    serde_json::to_vec(&canonical)
        .map_err(|e| format!("Canonical serialization failed: {}", e))
}

/// SHA-256 of the canonical payload.
pub fn token_digest(token: &InviteCapabilityToken) -> Result<[u8; 32], String> {
    let mut hasher = Sha256::new();
    hasher.update(canonical_payload(token)?);
    Ok(hasher.finalize().into())
}

/// Extract the Ed25519 public key from a `did:key:z6Mk...` URI by stripping
/// the `did:key:` prefix, the multibase `z`, and the Ed25519 multicodec
/// prefix `0xed01`.
pub fn did_to_verifying_key(did: &str) -> Result<VerifyingKey, String> {
    let rest = did
        .strip_prefix("did:key:")
        .ok_or_else(|| "issuer_did is not a did:key URI".to_string())?;
    let b58 = rest.strip_prefix('z').unwrap_or(rest);
    let bytes = bs58::decode(b58)
        .into_vec()
        .map_err(|e| format!("Invalid base58 in issuer DID: {}", e))?;
    if bytes.len() != 34 || bytes[0] != 0xed || bytes[1] != 0x01 {
        return Err("issuer_did is not an Ed25519 (0xed01) key".to_string());
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&bytes[2..34]);
    VerifyingKey::from_bytes(&pubkey)
        .map_err(|e| format!("Invalid Ed25519 public key: {}", e))
}

/// Sign the token: Ed25519 over SHA-256(canonical payload), base58-encoded.
pub fn sign_token(token: &InviteCapabilityToken, signing_key: &SigningKey) -> Result<String, String> {
    let digest = token_digest(token)?;
    let signature = signing_key.sign(&digest);
    Ok(bs58::encode(signature.to_bytes()).into_string())
}

/// Decode a base58 signature (optional multibase `z` prefix tolerated).
fn decode_signature(sig: &str) -> Result<[u8; 64], String> {
    let b58 = sig.trim().strip_prefix('z').unwrap_or(sig.trim());
    let bytes = bs58::decode(b58)
        .into_vec()
        .map_err(|e| format!("Invalid base58 signature: {}", e))?;
    if bytes.len() != 64 {
        return Err(format!(
            "Signature must be 64 bytes (got {})",
            bytes.len()
        ));
    }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

/// Independently verify the token signature against the issuer DID.
pub fn verify_token_signature(token: &InviteCapabilityToken) -> Result<(), String> {
    if token.signature.is_empty() {
        return Err("Token is missing its signature".to_string());
    }
    let verifying_key = did_to_verifying_key(&token.issuer_did)?;
    let digest = token_digest(token)?;
    let signature = Signature::from_bytes(&decode_signature(&token.signature)?);
    verifying_key
        .verify(&digest, &signature)
        .map_err(|_| "Signature verification failed".to_string())
}

/// Fresh nonce: 16 OS-random bytes, lowercase hex.
fn gen_nonce() -> String {
    let mut bytes = [0u8; NONCE_MIN_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------- vetting & quota predicates (RFC-002 §5.2) ----------

/// Clamp an operator-supplied mutual-contact threshold into the enforceable
/// range. Anything outside the range is a hard configuration error upstream;
/// this keeps the predicate total.
pub fn clamp_min_contacts(value: u32) -> usize {
    (value as usize).clamp(
        MIN_CONTACTS_THRESHOLD_FLOOR,
        MAX_CONTACTS_THRESHOLD_CEILING,
    )
}

/// Effective `max_uses` ceiling for an issuer: community-scale (100) for
/// Genesis / Operator, Founding Steward bound (25) for Stewards, and RFC-002's
/// family-token bound of 4 for ordinary peers.
#[allow(dead_code)]
pub fn max_uses_limit_for(snapshot: &VettingSnapshot) -> u32 {
    if snapshot.is_genesis {
        MAX_USES_PER_TOKEN_GENESIS
    } else if snapshot.is_steward {
        MAX_USES_PER_TOKEN_STEWARD
    } else {
        MAX_USES_PER_TOKEN
    }
}

/// Role-aware `max_uses` ceiling: `Admin` and `Genesis` get 100, `Steward` (DB
/// role or valid `StewardDelegation` VC) gets 25, ordinary `Member` gets 4.
pub fn max_uses_limit_for_role(role: InviteTier, snapshot: &VettingSnapshot) -> u32 {
    if role == InviteTier::Admin || snapshot.is_genesis {
        MAX_USES_PER_TOKEN_GENESIS
    } else if role == InviteTier::Steward || snapshot.is_steward {
        MAX_USES_PER_TOKEN_STEWARD
    } else {
        MAX_USES_PER_TOKEN
    }
}

/// base64url (RFC 4648 §5) with padding stripped.
///
/// Padding is dropped because the output is carried in a URL query value, where
/// `=` would otherwise need escaping. The alphabet is URL-safe (`-` / `_`), so
/// the result needs no percent-encoding either.
pub fn base64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Build the scannable invite deep link for a serialized signed token.
///
/// `token_json` must be the token's JSON text; it is encoded as UTF-8 bytes
/// into the `invite` query parameter. The receiving airlock page decodes it
/// back to JSON and runs the normal RFC-002 admission gate, so this is a
/// transport encoding only — it adds no confidentiality.
pub fn invite_deep_link(token_json: &str) -> String {
    format!(
        "{}?invite={}",
        INVITE_AIRLOCK_BASE,
        base64url_encode(token_json.as_bytes())
    )
}

/// Validate the token JSON, build the airlock deep link, and render its QR.
///
/// Both outputs come from the same `token_json`, so the copyable link and the
/// scanned QR can never drift apart.
pub fn render_invite_qr_payload(token_json: &str) -> Result<InviteQrPayload, String> {
    // Reject malformed payloads before handing bytes to the QR encoder.
    let _: serde_json::Value = serde_json::from_str(token_json)
        .map_err(|e| format!("Invalid token JSON for QR encoding: {}", e))?;
    let link = invite_deep_link(token_json);
    let qr_data_url = crate::pairing::render_qr_png_b64(&link)?;
    Ok(InviteQrPayload { link, qr_data_url })
}

/// Local standing snapshot feeding the member vetting predicate.
#[derive(Debug, Clone, Copy)]
pub struct VettingSnapshot {
    /// Proxy account creation timestamp (earliest contact `created_at`, or 0).
    pub joined_unix: i64,
    pub contact_count: usize,
    /// RFC-003 moderation-flag count; absent ledger = 0 in v0.2.1.
    pub active_moderation_flags: usize,
    /// Operator-tunable mutual-contact requirement for ordinary members.
    pub min_contacts_required: usize,
    /// True when the issuer is the vault's root / Genesis identity. Genesis
    /// issuers are exempt from the account-age and mutual-contact gates.
    pub is_genesis: bool,
    /// True when the issuer has Founding Steward standing (via `invites.db`
    /// role `steward` or a valid, unexpired `StewardDelegation` VC).
    pub is_steward: bool,
}

impl Default for VettingSnapshot {
    fn default() -> Self {
        Self {
            joined_unix: 0,
            contact_count: 0,
            active_moderation_flags: 0,
            min_contacts_required: MEMBER_MIN_CONTACTS,
            is_genesis: false,
            is_steward: false,
        }
    }
}

/// Status line describing why the mutual-vetting gate is not applied, or
/// `None` when ordinary vetting is in force. Surfaced verbatim to the UI so
/// the operator sees *why* issuance is permitted rather than a silent hole.
pub fn genesis_bypass_reason(snapshot: &VettingSnapshot) -> Option<String> {
    if snapshot.is_genesis {
        return Some(format!(
            "Operator bootstrap mode: mutual vetting bypassed (Genesis / Operator identity, {} contact(s) — threshold {} not applied)",
            snapshot.contact_count, snapshot.min_contacts_required
        ));
    }
    if snapshot.is_steward {
        return Some(format!(
            "Founding Steward delegation active: mutual vetting waived ({} contact(s), up to {} uses/token, {} tokens/30d)",
            snapshot.contact_count, MAX_USES_PER_TOKEN_STEWARD, STEWARD_MONTHLY_QUOTA
        ));
    }
    None
}

/// Compute whole-day account age from `joined_unix` to `now`.
/// When `joined_unix <= 0` (e.g. a brand-new account with 0 contacts), returns
/// `0` instead of `now / 86_400` (~20817 days since Unix epoch).
pub fn compute_account_age_days(joined_unix: i64, now: u64) -> i64 {
    if joined_unix <= 0 {
        return 0;
    }
    ((now as i64).saturating_sub(joined_unix) / 86_400).max(0)
}

/// Member vetting: account age > 14 days, ≥ `min_contacts_required` contacts,
/// 0 flags.
///
/// Genesis / Operator and Founding Steward issuers bypass the account-age and
/// mutual-contact gates (see `enforce_issuance_policy`) but are **never**
/// exempt from the moderation-flag gate: a flagged identity stops issuing
/// regardless of tier.
pub fn member_eligible(snapshot: &VettingSnapshot, now: u64) -> Result<(), String> {
    // Safety gate first, and it applies to everyone including Genesis/Steward:
    // an issuer carrying active moderation flags must not mint.
    if snapshot.active_moderation_flags > 0 {
        return Err(format!(
            "Member vetting: issuer has {} active moderation flags",
            snapshot.active_moderation_flags
        ));
    }
    if snapshot.is_genesis || snapshot.is_steward {
        return Ok(());
    }
    let age_days = compute_account_age_days(snapshot.joined_unix, now);
    if age_days <= MEMBER_ACCOUNT_AGE_DAYS {
        return Err(format!(
            "Member vetting: account age {}d must exceed {}d before issuance",
            age_days, MEMBER_ACCOUNT_AGE_DAYS
        ));
    }
    if snapshot.contact_count < snapshot.min_contacts_required {
        return Err(format!(
            "Member vetting: need >= {} mutual contacts (have {})",
            snapshot.min_contacts_required, snapshot.contact_count
        ));
    }
    Ok(())
}

/// Effective rolling-30-day issuance cap for an issuer, or `None` when the
/// issuer is uncapped.
///
/// `None` is the single "unlimited" signal used everywhere a limit is
/// expected: it flows from here into `enforce_issuance_policy` and out to the
/// UI as `IssuerStatus::issuance_quota_limit`, so the enclave and the modal
/// can never disagree about whether a cap is in force.
///
/// **Tier ceilings:**
///   * `Admin` / Genesis — `None` (unlimited).
///   * `Steward` (role or valid `StewardDelegation` VC) — `Some(10)`.
///   * Ordinary `Member` — `Some(3)`.
pub fn issuance_quota_limit(role: InviteTier, snapshot: &VettingSnapshot) -> Option<u32> {
    if role == InviteTier::Admin || snapshot.is_genesis {
        None
    } else if role == InviteTier::Steward || snapshot.is_steward {
        Some(STEWARD_MONTHLY_QUOTA)
    } else {
        Some(MEMBER_MONTHLY_QUOTA)
    }
}

/// Rolling-quota predicate. `None` means no cap is in force and the issuer is
/// always free to mint; a `Some(limit)` is exhausted once the window already
/// holds `limit` counted tokens (see `quota_used_last_30d`).
pub fn check_issuance_quota(used_last_30d: u32, quota_limit: Option<u32>) -> Result<(), String> {
    let Some(limit) = quota_limit else {
        return Ok(());
    };
    if used_last_30d >= limit {
        return Err(format!(
            "Rolling 30-day issuance quota exhausted ({} of {} used)",
            used_last_30d, limit
        ));
    }
    Ok(())
}

/// Enforce the RFC-002 §5.2 issuance matrix for a resolved caller role.
pub fn enforce_issuance_policy(
    caller_role: InviteTier,
    requested: InviteTier,
    used_last_30d: u32,
    quota_limit: Option<u32>,
    vetting: &VettingSnapshot,
    now: u64,
) -> Result<(), String> {
    // Moderation-flag safety gate applies strictly across ALL tiers.
    if vetting.active_moderation_flags > 0 {
        return Err(format!(
            "Member vetting: issuer has {} active moderation flags",
            vetting.active_moderation_flags
        ));
    }

    match caller_role {
        InviteTier::Guest => Err("Guest issuers cannot mint invite tokens".to_string()),
        InviteTier::Admin => {
            // Pre-vetted operators: unlimited issuance of any tier (0 moderation flags already verified).
            Ok(())
        }
        InviteTier::Steward => {
            if requested != InviteTier::Member {
                return Err(format!(
                    "Stewards may only mint member-tier invites ({} tokens require an admin issuer)",
                    requested.as_str()
                ));
            }
            // Founding Stewards bypass account-age and mutual-contact gates,
            // subject to the Steward rolling 30-day quota (10 tokens) unless Genesis.
            if !vetting.is_genesis {
                let effective_limit = quota_limit.or(Some(STEWARD_MONTHLY_QUOTA));
                check_issuance_quota(used_last_30d, effective_limit)?;
            }
            Ok(())
        }
        InviteTier::Member => {
            if requested != InviteTier::Member {
                return Err(format!(
                    "Members may only mint member-tier invites ({} tokens require an admin issuer)",
                    requested.as_str()
                ));
            }
            member_eligible(vetting, now)?;
            // Genesis / Operator issuers are exempt from the rolling count. The
            // gate is keyed off the snapshot rather than the caller's
            // `quota_limit` argument so the waiver holds even for a caller that
            // passes a stale `Some(MEMBER_MONTHLY_QUOTA)`.
            if !vetting.is_genesis {
                let effective_limit = if vetting.is_steward {
                    quota_limit.or(Some(STEWARD_MONTHLY_QUOTA))
                } else {
                    quota_limit
                };
                check_issuance_quota(used_last_30d, effective_limit)?;
            }
            Ok(())
        }
    }
}

// ---------- StewardDelegation W3C Verifiable Credential ----------

/// Mint and sign a W3C `StewardDelegation` Verifiable Credential delegating
/// Founding Steward invite privileges (`max_uses <= 25`, `10` tokens / 30d) to
/// `subject_did` (`did:key:z6Mk...`).
pub fn mint_steward_delegation_vc(
    signing_key: &SigningKey,
    issuer_did: &str,
    subject_did: &str,
    valid_days: u64,
    now: u64,
) -> Result<StewardDelegationResult, String> {
    let issuer = issuer_did.trim();
    let subject = subject_did.trim();
    if issuer.is_empty() {
        return Err("Issuer DID must not be empty".to_string());
    }
    if subject.is_empty() {
        return Err("Friend DID must not be empty".to_string());
    }
    // Validate both DIDs are well-formed Ed25519 did:key URIs.
    let _ = did_to_verifying_key(issuer)?;
    let _ = did_to_verifying_key(subject)
        .map_err(|e| format!("Invalid friend DID '{}': {}", subject, e))?;
    if subject == issuer {
        return Err("Cannot mint a StewardDelegation credential to yourself".to_string());
    }

    let clamped_days = valid_days.clamp(1, MAX_STEWARD_DELEGATION_DAYS);
    let expires_at = now.saturating_add(clamped_days.saturating_mul(86_400));

    let issuance_dt = DateTime::<Utc>::from_timestamp(now as i64, 0)
        .ok_or_else(|| "Invalid issuance timestamp".to_string())?;
    let expiry_dt = DateTime::<Utc>::from_timestamp(expires_at as i64, 0)
        .ok_or_else(|| "Invalid expiration timestamp".to_string())?;

    let payload = serde_json::json!({
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": ["VerifiableCredential", STEWARD_DELEGATION_VC_TYPE],
        "issuer": issuer,
        "issuanceDate": issuance_dt.to_rfc3339(),
        "expirationDate": expiry_dt.to_rfc3339(),
        "credentialSubject": {
            "id": subject,
            "role": "steward",
            "maxUsesPerToken": MAX_USES_PER_TOKEN_STEWARD,
            "monthlyQuota": STEWARD_MONTHLY_QUOTA
        }
    });

    let key_b58 = bs58::encode(signing_key.to_bytes()).into_string();
    let vc_json = did_rust::issue_vc(&payload.to_string(), issuer, &key_b58)
        .map_err(|e| format!("Failed to sign StewardDelegation credential: {}", e))?;

    Ok(StewardDelegationResult {
        vc_json,
        subject_did: subject.to_string(),
        issuer_did: issuer.to_string(),
        expires_at,
    })
}

/// Verify a W3C `StewardDelegation` Verifiable Credential fail-closed:
/// 1. Valid JSON object with `@context` and `type` containing both
///    `"VerifiableCredential"` and `"StewardDelegation"`.
/// 2. `issuer` is a valid Ed25519 `did:key:z6Mk...` and != `expected_subject_did`
///    (prevents self-signed delegation forgery).
/// 3. `credentialSubject.id` matches `expected_subject_did`.
/// 4. `expirationDate` is present, valid RFC-3339, and strictly greater than `now`.
/// 5. Cryptographic signature verifies via `did_rust::verify_vc`, and if
///    `proof.verificationMethod` is present it is bound to `issuer`.
/// 6. Signer authority:
///    - When `trusted_admin_dids` is `Some(admins)`, `issuer` MUST appear in `admins`.
///    - When `conn` is `Some(db)`, if `issuer` has an explicit row in `issuers`
///      whose role is NOT `admin` (e.g. `member` or `guest`), reject fail-closed.
pub fn verify_steward_delegation_vc(
    vc_json: &str,
    expected_subject_did: &str,
    now: u64,
    trusted_admin_dids: Option<&[String]>,
    conn: Option<&Connection>,
) -> Result<serde_json::Value, String> {
    let trimmed = vc_json.trim();
    if trimmed.is_empty() {
        return Err("StewardDelegation credential JSON must not be empty".to_string());
    }
    let vc: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("Invalid StewardDelegation JSON: {}", e))?;

    if vc.get("@context").is_none() {
        return Err("StewardDelegation missing '@context'".to_string());
    }

    let types: Vec<&str> = match vc.get("type") {
        Some(serde_json::Value::Array(arr)) => {
            arr.iter().filter_map(|v| v.as_str()).collect()
        }
        Some(serde_json::Value::String(s)) => vec![s.as_str()],
        _ => return Err("StewardDelegation missing 'type'".to_string()),
    };
    if !types.contains(&"VerifiableCredential") || !types.contains(&STEWARD_DELEGATION_VC_TYPE) {
        return Err(
            "Credential 'type' must include both 'VerifiableCredential' and 'StewardDelegation'"
                .to_string(),
        );
    }

    let issuer = match vc.get("issuer") {
        Some(serde_json::Value::String(s)) => s.trim(),
        Some(serde_json::Value::Object(obj)) => obj
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or(""),
        _ => "",
    };
    if issuer.is_empty() {
        return Err("StewardDelegation missing 'issuer' DID".to_string());
    }
    let _ = did_to_verifying_key(issuer)
        .map_err(|e| format!("StewardDelegation issuer is not a valid Ed25519 did:key: {}", e))?;

    let subject = vc
        .get("credentialSubject")
        .and_then(|s| s.get("id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if subject.is_empty() {
        return Err("StewardDelegation missing 'credentialSubject.id'".to_string());
    }
    if subject != expected_subject_did.trim() {
        return Err(format!(
            "StewardDelegation subject '{}' does not match active identity '{}'",
            subject,
            expected_subject_did.trim()
        ));
    }
    if issuer == subject {
        return Err(
            "StewardDelegation cannot be self-signed (issuer matches subject DID)".to_string(),
        );
    }

    // Expiration check (fail-closed if missing, malformed, or expired).
    let exp_str = vc
        .get("expirationDate")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "StewardDelegation missing required 'expirationDate'".to_string())?;
    let exp_dt = DateTime::parse_from_rfc3339(exp_str)
        .map_err(|e| format!("StewardDelegation has invalid 'expirationDate': {}", e))?;
    if exp_dt.timestamp() <= now as i64 {
        return Err("StewardDelegation credential has expired".to_string());
    }

    // Verify proof object & bind verificationMethod to issuer DID.
    let proof = vc
        .get("proof")
        .and_then(|p| p.as_object())
        .ok_or_else(|| "StewardDelegation missing cryptographic 'proof'".to_string())?;
    if let Some(vm) = proof.get("verificationMethod").and_then(|v| v.as_str()) {
        let vm_did = vm.split('#').next().unwrap_or("");
        if vm_did != issuer {
            return Err(
                "StewardDelegation proof verificationMethod does not match issuer DID".to_string(),
            );
        }
    }

    // Cryptographic signature verification via did_rust.
    let verification_raw = did_rust::verify_vc(trimmed);
    let verification: serde_json::Value = serde_json::from_str(&verification_raw)
        .map_err(|_| "Failed to parse StewardDelegation verification result".to_string())?;
    if !verification["valid"].as_bool().unwrap_or(false) {
        return Err(format!(
            "StewardDelegation signature verification failed: {}",
            verification["error"].as_str().unwrap_or("invalid signature")
        ));
    }

    // Authority check: explicit trusted Admin/Genesis DID list when provided.
    if let Some(admins) = trusted_admin_dids {
        if !admins.iter().any(|a| a.trim() == issuer) {
            return Err(format!(
                "StewardDelegation issuer '{}' is not an authorized Admin / Genesis DID",
                issuer
            ));
        }
    }

    // If the local registry explicitly records the issuer with a non-Admin role,
    // reject fail-closed (never honor a StewardDelegation signed by a known Guest/Member).
    if let Some(db) = conn {
        if let Ok(Some(recorded_role)) = db
            .query_row(
                "SELECT role FROM issuers WHERE did = ?1",
                params![issuer],
                |row| row.get::<_, String>(0),
            )
            .optional()
        {
            if InviteTier::parse(&recorded_role).ok() != Some(InviteTier::Admin) {
                return Err(format!(
                    "StewardDelegation issuer '{}' holds non-admin role '{}'",
                    issuer, recorded_role
                ));
            }
        }
    }

    Ok(vc)
}

/// Scan the vault's credentials for a valid, unexpired `StewardDelegation` VC
/// issued to `subject_did`. Returns the parsed VC JSON object on match.
pub fn find_active_steward_delegation_vc_in_vault(
    vault: &crate::vault::VaultStore,
    subject_did: &str,
    now: u64,
    trusted_admin_dids: Option<&[String]>,
    conn: Option<&Connection>,
) -> Option<serde_json::Value> {
    let target_did = subject_did.trim();
    if target_did.is_empty() {
        return None;
    }
    for profile in &vault.profiles {
        for cred in &profile.credentials {
            if cred.credential_type != STEWARD_DELEGATION_VC_TYPE
                && !cred.raw_payload.contains(STEWARD_DELEGATION_VC_TYPE)
            {
                continue;
            }
            if let Ok(valid_vc) = verify_steward_delegation_vc(
                &cred.raw_payload,
                target_did,
                now,
                trusted_admin_dids,
                conn,
            ) {
                return Some(valid_vc);
            }
        }
    }
    None
}

/// Resolve an active `StewardDelegation` VC for `subject_did` from the app vault.
pub fn find_active_steward_delegation_vc(
    app: &AppHandle,
    subject_did: &str,
    conn: Option<&Connection>,
    now: u64,
) -> Option<serde_json::Value> {
    let Ok(vault) = crate::vault::load_vault(app) else {
        return None;
    };
    find_active_steward_delegation_vc_in_vault(&vault, subject_did, now, None, conn)
}

/// Resolve whether `did` is the vault's root / Genesis (operator) identity.
///
/// Matches any non-system-reserved Level 1 primary identity
/// (`level == 1 && !is_system_reserved && (profile_id == "primary" || derivation_index == 0 || derivation_index == 1)`),
/// so renamed primary profiles retain Genesis/Admin standing while Level 0
/// anchors, retired primaries (`level == 2`), and Level 2+ burners remain excluded.
pub fn is_genesis_identity_in_vault(vault: &crate::vault::VaultStore, did: &str) -> bool {
    vault
        .profiles
        .iter()
        .any(|p| p.did == did && p.is_primary_l1())
}

/// Genesis is defined *structurally* — the DID must be a profile that actually
/// exists in this vault and be the current Level 1 Public Persona:
///   * `profile_id == "primary"`, which also excludes break-glass tombstoned
///     `retired_primary_*` personas, and
///   * `level == 1` and `!is_system_reserved`, which excludes the Level 0
///     Anchor sanctum and all Level 2+ contextual burners.
///
/// The original genesis persona is the `derivation_index == 1` derivation;
/// after `rotate_primary_persona` the successor primary is derived at index
/// N > 1 and keeps genesis standing, so the check deliberately does not pin
/// the index.
///
/// Because the DID is matched against a local vault profile, the signal is not
/// forgeable from outside the enclave: a peer cannot claim genesis standing by
/// asserting a DID.
pub fn is_genesis_identity(app: &AppHandle, did: &str) -> bool {
    let Ok(vault) = crate::vault::load_vault(app) else {
        return false;
    };
    is_genesis_identity_in_vault(&vault, did)
}

/// Build the local standing snapshot. Contacts come from `contacts.json`; the
/// account-age proxy is the earliest contact record. Moderation flags are 0
/// until RFC-003 lands. The mutual-contact threshold is the operator preference
/// `invite_min_contacts`, clamped into the enforceable range.
pub fn synthesize_vetting_snapshot(app: &AppHandle) -> VettingSnapshot {
    let mut contact_count = 0usize;
    let mut joined_unix = 0i64;
    if let Ok(store) = crate::contacts::load_contact_store(app) {
        contact_count = store.contacts.len();
        joined_unix = store
            .contacts
            .iter()
            .filter_map(|c| (c.created_at > 0).then_some(c.created_at))
            .min()
            .unwrap_or(0);
    }
    let min_contacts_required =
        clamp_min_contacts(crate::load_preferences(app).invite_min_contacts);
    // Genesis is evaluated against the *active* L1 DID — the same identity
    // `mint_invite_token` signs with, resolved via the shared helper.
    let active_did = crate::resolve_profile_keypair(app, None)
        .map(|(_, did)| did)
        .ok();
    let is_genesis = active_did
        .as_deref()
        .map(|did| is_genesis_identity(app, did))
        .unwrap_or(false);
    let is_steward = active_did
        .as_deref()
        .map(|did| {
            let conn = invites_connection(app).ok();
            let db_steward = conn
                .as_ref()
                .map(|c| resolve_issuer_role(c, did) == InviteTier::Steward)
                .unwrap_or(false);
            db_steward
                || find_active_steward_delegation_vc(app, did, conn.as_ref(), unix_now()).is_some()
        })
        .unwrap_or(false);
    VettingSnapshot {
        joined_unix,
        contact_count,
        active_moderation_flags: 0,
        min_contacts_required,
        is_genesis,
        is_steward,
    }
}

// ---------- SQLite ledger ----------

/// Mandated DDL from RFC-002 §4 plus the local token/issuer stores.
/// Includes an idempotent migration upgrading legacy `issuers` tables whose
/// `CHECK` constraint did not yet include `'steward'`.
pub fn init_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS invite_graph (
            edge_id       INTEGER PRIMARY KEY AUTOINCREMENT,
            parent_did    TEXT NOT NULL,
            child_did     TEXT NOT NULL,
            token_nonce   TEXT NOT NULL UNIQUE,
            tier_at_issue TEXT NOT NULL,
            created_at    INTEGER NOT NULL,
            revoked_at    INTEGER NULL,
            banned_under  INTEGER NULL
        );
        CREATE TABLE IF NOT EXISTS revoked_nonces (
            nonce         TEXT PRIMARY KEY,
            revoked_at    INTEGER NOT NULL,
            revoked_by    TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS issued_tokens (
            nonce        TEXT PRIMARY KEY,
            token_json   TEXT NOT NULL,
            issuer_did   TEXT NOT NULL,
            tier         TEXT NOT NULL,
            max_uses     INTEGER NOT NULL,
            uses_count   INTEGER NOT NULL DEFAULT 0,
            created_at   INTEGER NOT NULL,
            expires_at   INTEGER NOT NULL,
            child_did    TEXT NOT NULL DEFAULT '',
            revoked_at   INTEGER
        );
        CREATE TABLE IF NOT EXISTS issuers (
            did        TEXT PRIMARY KEY,
            role       TEXT NOT NULL CHECK (role IN ('admin','steward','member','guest')),
            updated_at INTEGER NOT NULL
        );
        "#,
    )
    .map_err(|e| format!("Failed to init invite ledger schema: {}", e))?;

    // Migrate pre-existing `issuers` tables created before the `'steward'` role existed.
    let existing_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'issuers'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| format!("Failed to inspect issuers schema: {}", e))?;
    if let Some(sql) = existing_sql {
        if !sql.contains("'steward'") {
            conn.execute_batch(
                r#"
                BEGIN;
                CREATE TABLE issuers_migrated (
                    did        TEXT PRIMARY KEY,
                    role       TEXT NOT NULL CHECK (role IN ('admin','steward','member','guest')),
                    updated_at INTEGER NOT NULL
                );
                INSERT INTO issuers_migrated (did, role, updated_at)
                    SELECT did, role, updated_at FROM issuers;
                DROP TABLE issuers;
                ALTER TABLE issuers_migrated RENAME TO issuers;
                COMMIT;
                "#,
            )
            .map_err(|e| format!("Failed to migrate issuers table for steward role: {}", e))?;
        }
    }

    Ok(())
}

pub fn invites_db_path(app: &AppHandle) -> PathBuf {
    let mut path = app
        .path()
        .app_local_data_dir()
        .unwrap_or_else(|_| PathBuf::from("."));
    path.push("invites.db");
    path
}

/// Open (creating if needed) an invite ledger database at `path`.
pub fn invites_connection_at_path(path: &Path) -> Result<Connection, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create invite ledger directory: {}", e))?;
    }
    let conn = Connection::open(path)
        .map_err(|e| format!("Failed to open invite ledger: {}", e))?;
    let _ = conn.busy_timeout(Duration::from_millis(5000));
    init_schema(&conn)?;
    Ok(conn)
}

/// Open (creating if needed) the invite ledger database.
pub fn invites_connection(app: &AppHandle) -> Result<Connection, String> {
    invites_connection_at_path(&invites_db_path(app))
}

/// Auto-enroll the vault's primary Level 1 persona (`level == 1`,
/// `!is_system_reserved`, matching `profile_id == "primary"` or
/// `derivation_index == 0` / `1`) as `admin` in `invites.db` inside
/// `data_dir` so freshly bootstrapped, renamed, or regenerated vaults
/// immediately have unrestricted operator standing at `0` contacts and `0d` age.
pub fn enroll_primary_admin_at_dir(
    data_dir: &Path,
    vault: &crate::vault::VaultStore,
) -> Result<Option<String>, String> {
    let Some(primary) = vault.primary_admin_profile() else {
        return Ok(None);
    };
    let conn = invites_connection_at_path(&data_dir.join("invites.db"))?;
    set_issuer_role_in_db(&conn, &primary.did, InviteTier::Admin)?;
    Ok(Some(primary.did.clone()))
}

/// AppHandle wrapper for `enroll_primary_admin_at_dir`.
pub fn enroll_primary_admin(
    app: &AppHandle,
    vault: &crate::vault::VaultStore,
) -> Result<Option<String>, String> {
    let data_dir = app
        .path()
        .app_local_data_dir()
        .unwrap_or_else(|_| PathBuf::from("."));
    enroll_primary_admin_at_dir(&data_dir, vault)
}

/// Record a minted token in both the referral graph and the token store.
fn persist_minted_token(conn: &mut Connection, token: &InviteCapabilityToken) -> Result<(), String> {
    let tx = conn
        .transaction()
        .map_err(|e| format!("Failed to begin invite ledger transaction: {}", e))?;
    tx.execute(
        "INSERT INTO issued_tokens (nonce, token_json, issuer_did, tier, max_uses, uses_count, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7)",
        params![
            token.nonce,
            serde_json::to_string(token).map_err(|e| format!("Failed to serialize token: {}", e))?,
            token.issuer_did,
            token.tier,
            token.max_uses,
            token.created_at as i64,
            token.expires_at as i64,
        ],
    )
    .map_err(|e| format!("Failed to insert issued token: {}", e))?;
    tx.execute(
        "INSERT INTO invite_graph (parent_did, child_did, token_nonce, tier_at_issue, created_at) VALUES (?1, '', ?2, ?3, ?4)",
        params![token.issuer_did, token.nonce, token.tier, token.created_at as i64],
    )
    .map_err(|e| format!("Failed to insert invite graph edge: {}", e))?;
    tx.commit()
        .map_err(|e| format!("Failed to commit invite ledger: {}", e))?;
    Ok(())
}

/// Number of invites issued by `issuer_did` in the rolling 30-day window that
/// still count against the quota.
///
/// **Refund rule.** A token that was revoked *before it was ever redeemed*
/// (`revoked_at IS NOT NULL AND uses_count = 0`) held no admission value and
/// is therefore excluded: revoking a mistaken or superseded invite gives the
/// slot back to the window. A token that actually carried admissions
/// (`uses_count > 0`) keeps its slot, so revoking a used token cannot launder
/// Sybil volume into a fresh budget. Live and expired tokens are both
/// counted — an expired invite was still issued volume.
pub fn quota_used_last_30d(conn: &Connection, issuer_did: &str, now: u64) -> u32 {
    let cutoff = (now as i64).saturating_sub(30 * 86_400);
    conn.query_row(
        "SELECT COUNT(*) FROM issued_tokens
         WHERE issuer_did = ?1
           AND created_at >= ?2
           AND NOT (revoked_at IS NOT NULL AND uses_count = 0)",
        params![issuer_did, cutoff],
        |row| row.get::<_, i64>(0),
    )
    .map(|n| n.max(0) as u32)
    .unwrap_or(0)
}

pub fn resolve_issuer_role(conn: &Connection, did: &str) -> InviteTier {
    conn.query_row(
        "SELECT role FROM issuers WHERE did = ?1",
        params![did],
        |row| row.get::<_, String>(0),
    )
        .ok()
        .and_then(|r| InviteTier::parse(&r).ok())
        .unwrap_or(InviteTier::Member)
}

/// Operator configuration: upsert an issuer role (RFC-002 admin registry).
pub fn set_issuer_role_in_db(conn: &Connection, did: &str, role: InviteTier) -> Result<(), String> {
    let now = unix_now() as i64;
    conn.execute(
        "INSERT INTO issuers (did, role, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(did) DO UPDATE SET role = excluded.role, updated_at = excluded.updated_at",
        params![did, role.as_str(), now],
    )
    .map_err(|e| format!("Failed to set issuer role: {}", e))?;
    Ok(())
}

pub fn is_nonce_revoked(conn: &Connection, nonce: &str) -> Result<bool, String> {
    conn.query_row(
        "SELECT 1 FROM revoked_nonces WHERE nonce = ?1",
        params![nonce],
        |_| Ok(()),
    )
    .optional()
    .map(|found| found.is_some())
    .map_err(|e| format!("Failed to check revoked nonces: {}", e))
}

/// Revoke an invite: tombstone the nonce and stamp `revoked_at` on its graph
/// edge and token row (RFC-002 §6.1).
pub fn revoke_invite_nonce(
    conn: &mut Connection,
    nonce: &str,
    actor_did: &str,
) -> Result<(), String> {
    let now = unix_now() as i64;
    // Refuse to revoke an unknown nonce — fail closed.
    let known = conn
        .query_row(
            "SELECT 1 FROM issued_tokens WHERE nonce = ?1",
            params![nonce],
            |_| Ok(()),
        )
        .optional()
        .map_err(|e| format!("Failed to look up nonce: {}", e))?
        .is_some();
    if !known {
        return Err(format!("No invite found for nonce '{}'", nonce));
    }
    let tx = conn
        .transaction()
        .map_err(|e| format!("Failed to begin revocation transaction: {}", e))?;
    tx.execute(
        "INSERT OR IGNORE INTO revoked_nonces (nonce, revoked_at, revoked_by) VALUES (?1, ?2, ?3)",
        params![nonce, now, actor_did],
    )
    .map_err(|e| format!("Failed to tombstone revoked nonce: {}", e))?;
    tx.execute(
        "UPDATE issued_tokens SET revoked_at = ?1 WHERE nonce = ?2",
        params![now, nonce],
    )
    .map_err(|e| format!("Failed to stamp revoked token: {}", e))?;
    tx.execute(
        "UPDATE invite_graph SET revoked_at = ?1 WHERE token_nonce = ?2 AND revoked_at IS NULL",
        params![now, nonce],
    )
    .map_err(|e| format!("Failed to stamp revoked graph edge: {}", e))?;
    tx.commit()
        .map_err(|e| format!("Failed to commit revocation: {}", e))?;
    Ok(())
}

/// RFC-003 branch pruning: revoke every invite token issued by `issuer_did`
/// (claimed or unredeemed), stamping its whole `invite_graph` subtree as
/// revoked. Returns the number of tokens revoked. Tokens already revoked are
/// skipped (idempotent re-pruning).
pub fn prune_issuer_branch(
    conn: &mut Connection,
    issuer_did: &str,
    actor_did: &str,
) -> Result<usize, String> {
    let nonces: Vec<String> = {
        let mut stmt = conn
            .prepare(
                "SELECT nonce FROM issued_tokens WHERE issuer_did = ?1 AND revoked_at IS NULL",
            )
            .map_err(|e| format!("Failed to prepare branch prune: {}", e))?;
        let rows = stmt
            .query_map(params![issuer_did], |row| row.get::<_, String>(0))
            .map_err(|e| format!("Failed to query issued tokens: {}", e))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
    };

    for nonce in &nonces {
        revoke_invite_nonce(conn, nonce, actor_did)?;
    }
    Ok(nonces.len())
}

/// Full list of issued invites, newest first, with computed status evaluated
/// at `now`.
pub fn list_invite_records(conn: &Connection, now: u64) -> Result<Vec<InviteRecord>, String> {
    let now = now as i64;
    let mut stmt = conn
        .prepare(
            "SELECT nonce, token_json, issuer_did, tier, max_uses, uses_count, created_at, expires_at, child_did, revoked_at
             FROM issued_tokens ORDER BY created_at DESC",
        )
        .map_err(|e| format!("Failed to prepare invite listing: {}", e))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, Option<i64>>(9)?,
            ))
        })
        .map_err(|e| format!("Failed to query invites: {}", e))?;

    let mut records = Vec::new();
    for row in rows {
        let (nonce, token_json, issuer_did, tier, max_uses, uses_count, created_at, expires_at, child_did, revoked_at) =
            row.map_err(|e| format!("Failed to decode invite row: {}", e))?;
        let child = if child_did.is_empty() {
            None
        } else {
            Some(child_did)
        };
        let status = if revoked_at.is_some() {
            "revoked".to_string()
        } else if child.is_some() {
            "used".to_string()
        } else if expires_at < now {
            "expired".to_string()
        } else {
            "live".to_string()
        };
        let token_base64 = Some(base64url_encode(token_json.as_bytes()));
        records.push(InviteRecord {
            nonce,
            token_json,
            token_base64,
            issuer_did,
            tier,
            created_at: created_at.max(0) as u64,
            expires_at: expires_at.max(0) as u64,
            child_did: child,
            uses_count: uses_count.max(0) as u32,
            max_uses: max_uses.max(0) as u32,
            status,
        });
    }
    Ok(records)
}

/// Look up the locally tracked uses/claimant for a nonce (None if the token
/// was minted elsewhere).
pub fn lookup_issued_uses(
    conn: &Connection,
    nonce: &str,
) -> Result<Option<(u32, String)>, String> {
    conn.query_row(
        "SELECT uses_count, child_did FROM issued_tokens WHERE nonce = ?1",
        params![nonce],
        |row| {
            Ok((
                row.get::<_, i64>(0)?.max(0) as u32,
                row.get::<_, String>(1)?,
            ))
        },
    )
    .optional()
    .map_err(|e| format!("Failed to look up issued token: {}", e))
}

/// Node-side consumption primitive (reserved for the future admission
/// handshake): binds the invite to a child DID and advances the ledger use
/// count. Not yet wired to IPC — Milestone 1 exposes the gate preview only.
/// Exercised by unit tests.
#[allow(dead_code)]
pub(crate) fn consume_token(conn: &Connection, nonce: &str, child_did: &str) -> Result<(), String> {
    if child_did.is_empty() {
        return Err("Refusing to consume invite for an empty child DID".to_string());
    }
    let affected = conn
        .execute(
            "UPDATE issued_tokens SET uses_count = uses_count + 1,
                    child_did = CASE WHEN child_did = '' THEN ?1 ELSE child_did END
             WHERE nonce = ?2",
            params![child_did, nonce],
        )
        .map_err(|e| format!("Failed to consume token: {}", e))?;
    if affected == 0 {
        return Err(format!("Unknown token nonce '{}'", nonce));
    }
    conn.execute(
        "UPDATE invite_graph SET child_did = ?1 WHERE token_nonce = ?2 AND (child_did = '' OR child_did = ?1)",
        params![child_did, nonce],
    )
    .map_err(|e| format!("Failed to update invite graph: {}", e))?;
    Ok(())
}

// ---------- gate evaluation (RFC-002 §6.2) ----------

/// Denial reasons mapped to RFC-002 codes.
#[derive(Debug, Clone, PartialEq)]
pub enum DenialReason {
    Invalid(String),
    Expired,
    Used,
    Revoked,
}

impl DenialReason {
    pub fn code(&self) -> &'static str {
        match self {
            DenialReason::Invalid(_) => "INVITE_INVALID",
            DenialReason::Expired => "INVITE_EXPIRED",
            DenialReason::Used => "INVITE_USED",
            DenialReason::Revoked => "INVITE_REVOKED",
        }
    }

    pub fn message(&self) -> String {
        match self {
            DenialReason::Invalid(detail) => detail.clone(),
            DenialReason::Expired => "Token has expired".to_string(),
            DenialReason::Used => "Token has exhausted its use budget".to_string(),
            DenialReason::Revoked => "Token has been revoked by its issuer".to_string(),
        }
    }
}

/// Validate a token at the admission gate. Order matters and is fail-fast:
/// schema → expiry → signature → revocation → use budget → replay/self-claim.
pub fn validate_token(
    token: &InviteCapabilityToken,
    now: u64,
    is_revoked: bool,
    known_uses: Option<u32>,
    claimed_child: Option<&str>,
    presenting_did: &str,
) -> Result<(), DenialReason> {
    if token.v != TOKEN_VERSION {
        return Err(DenialReason::Invalid(format!(
            "Unsupported token version {}",
            token.v
        )));
    }
    if InviteTier::parse(&token.tier).is_err() {
        return Err(DenialReason::Invalid(format!(
            "Unknown token tier '{}'",
            token.tier
        )));
    }
    if token.nonce.len() < NONCE_MIN_BYTES * 2
        || !token.nonce.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(DenialReason::Invalid(
            "Nonce must be >= 16 hex bytes (32 hex chars)".to_string(),
        ));
    }
    if token.max_uses == 0 {
        return Err(DenialReason::Invalid(
            "Token max_uses must be >= 1".to_string(),
        ));
    }
    if token.issuer_did.is_empty() {
        return Err(DenialReason::Invalid(
            "Token is missing issuer_did".to_string(),
        ));
    }
    if presenting_did.trim().is_empty() {
        return Err(DenialReason::Invalid(
            "Presenting DID must not be empty".to_string(),
        ));
    }
    if presenting_did.trim() == token.issuer_did {
        return Err(DenialReason::Invalid(
            "Self-invitation denied: presenting DID matches issuer_did".to_string(),
        ));
    }
    if token.expires_at <= now {
        return Err(DenialReason::Expired);
    }
    verify_token_signature(token).map_err(DenialReason::Invalid)?;
    if is_revoked {
        return Err(DenialReason::Revoked);
    }
    if let Some(claimed) = claimed_child {
        if !claimed.is_empty() && claimed != presenting_did.trim() {
            return Err(DenialReason::Used);
        }
    }
    let uses = known_uses.unwrap_or(token.uses_count).max(token.uses_count);
    if uses >= token.max_uses {
        return Err(DenialReason::Used);
    }
    Ok(())
}

// ---------- high-level mint (called from lib.rs) ----------

/// Mint, sign, and persist an invite token as the active L1 identity.
pub fn mint_invite_token(
    app: &AppHandle,
    signing_key: &SigningKey,
    issuer_did: &str,
    tier: &str,
    max_uses: u32,
    valid_days: u64,
    scope: Vec<String>,
    satellite_id: Option<String>,
) -> Result<InviteCapabilityToken, String> {
    let now = unix_now();
    let mut vetting = synthesize_vetting_snapshot(app);
    let mut conn = invites_connection(app)?;
    if !issuer_did.is_empty() && is_genesis_identity(app, issuer_did) {
        vetting.is_genesis = true;
        // Ensure active primary L1 identity is enrolled as Admin in invites.db.
        let has_row: bool = conn
            .query_row(
                "SELECT 1 FROM issuers WHERE did = ?1",
                params![issuer_did],
                |_| Ok(()),
            )
            .optional()
            .unwrap_or(None)
            .is_some();
        if !has_row {
            let _ = set_issuer_role_in_db(&conn, issuer_did, InviteTier::Admin);
        }
    }
    let active_delegation_vc =
        find_active_steward_delegation_vc(app, issuer_did, Some(&conn), now);
    let db_role = resolve_issuer_role(&conn, issuer_did);
    if db_role == InviteTier::Steward || active_delegation_vc.is_some() {
        vetting.is_steward = true;
    }
    // Embed the active StewardDelegation VC in Airlock invite payloads when
    // minted under Steward standing so iyou_idp can verify delegated seeders.
    let embed_vc = if !vetting.is_genesis && db_role != InviteTier::Admin {
        active_delegation_vc
    } else {
        None
    };
    mint_token_core_with_delegation(
        &mut conn,
        signing_key,
        issuer_did,
        tier,
        max_uses,
        valid_days,
        scope,
        satellite_id,
        &vetting,
        now,
        embed_vc,
    )
}

/// Testable core of `mint_invite_token` with injected connection/snapshot/now.
#[cfg(test)]
pub(crate) fn mint_token_core(
    conn: &mut Connection,
    signing_key: &SigningKey,
    issuer_did: &str,
    tier: &str,
    max_uses: u32,
    valid_days: u64,
    scope: Vec<String>,
    satellite_id: Option<String>,
    vetting: &VettingSnapshot,
    now: u64,
) -> Result<InviteCapabilityToken, String> {
    mint_token_core_with_delegation(
        conn,
        signing_key,
        issuer_did,
        tier,
        max_uses,
        valid_days,
        scope,
        satellite_id,
        vetting,
        now,
        None,
    )
}

/// Full testable core supporting an optional embedded W3C `StewardDelegation` VC.
#[allow(clippy::too_many_arguments)]
pub(crate) fn mint_token_core_with_delegation(
    conn: &mut Connection,
    signing_key: &SigningKey,
    issuer_did: &str,
    tier: &str,
    max_uses: u32,
    valid_days: u64,
    scope: Vec<String>,
    satellite_id: Option<String>,
    vetting: &VettingSnapshot,
    now: u64,
    delegation_vc: Option<serde_json::Value>,
) -> Result<InviteCapabilityToken, String> {
    let requested = InviteTier::parse(tier)?;
    let role = resolve_issuer_role(conn, issuer_did);
    let max_uses_limit = max_uses_limit_for_role(role, vetting);
    if max_uses == 0 || max_uses > max_uses_limit {
        return Err(format!(
            "max_uses must be between 1 and {}",
            max_uses_limit
        ));
    }
    let valid_days = valid_days.clamp(1, MAX_VALID_DAYS);

    let used_last_30d = quota_used_last_30d(conn, issuer_did, now);
    // Single authority for the cap: `None` (unlimited) for `Admin` / Genesis,
    // `Some(10)` for `Steward`, `Some(3)` for ordinary members.
    let quota_limit = issuance_quota_limit(role, vetting);
    enforce_issuance_policy(role, requested, used_last_30d, quota_limit, vetting, now)?;

    let mut token = InviteCapabilityToken {
        v: TOKEN_VERSION,
        issuer_did: issuer_did.to_string(),
        satellite_id: satellite_id.unwrap_or_default(),
        nonce: gen_nonce(),
        max_uses,
        uses_count: 0,
        tier: requested.as_str().to_string(),
        created_at: now,
        expires_at: now.saturating_add(valid_days.saturating_mul(86_400)),
        scope,
        signature: String::new(),
        delegation_vc,
    };
    let signature = sign_token(&token, signing_key)?;
    token.signature = signature;

    persist_minted_token(conn, &token)?;
    Ok(token)
}

/// Issuer status snapshot for the UI badge, resolved for `did` (the caller
/// resolves the active L1 identity exactly like the minting command does).
pub fn issuer_status(app: &AppHandle, did: &str) -> Result<IssuerStatus, String> {
    let conn = invites_connection(app)?;
    let now = unix_now();
    let mut snapshot = synthesize_vetting_snapshot(app);
    // `did` is resolved by the caller from the active persona; trust that
    // parameter over the independently-synthesized active DID so the badge can
    // never disagree with the identity the mint command would use.
    if !did.is_empty() {
        snapshot.is_genesis = snapshot.is_genesis || is_genesis_identity(app, did);
        if snapshot.is_genesis {
            let has_row: bool = conn
                .query_row(
                    "SELECT 1 FROM issuers WHERE did = ?1",
                    params![did],
                    |_| Ok(()),
                )
                .optional()
                .unwrap_or(None)
                .is_some();
            if !has_row {
                let _ = set_issuer_role_in_db(&conn, did, InviteTier::Admin);
            }
        }
    }
    let db_role = resolve_issuer_role(&conn, did);
    let has_steward_credential =
        find_active_steward_delegation_vc(app, did, Some(&conn), now).is_some();
    let is_steward = db_role == InviteTier::Steward || has_steward_credential;
    snapshot.is_steward = is_steward;

    // Effective role surfaced to the UI: promotes an ordinary `Member` who
    // holds a valid `StewardDelegation` VC to `"steward"` without overwriting
    // an `Admin` or explicit `Guest` role.
    let effective_role = if db_role == InviteTier::Member && has_steward_credential {
        InviteTier::Steward
    } else {
        db_role
    };

    let quota_used_last_30d = quota_used_last_30d(&conn, did, now);
    let age_days = compute_account_age_days(snapshot.joined_unix, now);
    let account_age_ok = age_days > MEMBER_ACCOUNT_AGE_DAYS;
    let contacts_ok = snapshot.contact_count >= snapshot.min_contacts_required;
    let flags_ok = snapshot.active_moderation_flags == 0;
    let bypass_reason = genesis_bypass_reason(&snapshot);
    // Genesis, Admin, and Steward issuers skip the age/contact gates entirely.
    // Moderation flags are never waived for anyone.
    let is_genesis = snapshot.is_genesis;
    let bypassed = is_genesis
        || effective_role == InviteTier::Admin
        || effective_role == InviteTier::Steward
        || is_steward;
    let eligible = flags_ok && (bypassed || (account_age_ok && contacts_ok));
    let contacts_remaining =
        (snapshot.min_contacts_required as i64) - (snapshot.contact_count as i64);
    // Resolved after the Genesis / Admin / Steward standing check above so the
    // surfaced cap matches the identity the mint command would actually use.
    let issuance_quota_limit = issuance_quota_limit(effective_role, &snapshot);
    Ok(IssuerStatus {
        did: did.to_string(),
        role: effective_role.as_str().to_string(),
        quota_used_last_30d,
        // Legacy numeric projection of `issuance_quota_limit`, where 0 encodes
        // "unlimited" (Admin and Genesis / Operator).
        quota_limit: issuance_quota_limit.unwrap_or(0),
        issuance_quota_limit,
        max_uses_limit: max_uses_limit_for_role(effective_role, &snapshot),
        vetting: VettingStatus {
            account_age_days: age_days,
            contact_count: snapshot.contact_count,
            min_contacts_required: snapshot.min_contacts_required,
            contacts_remaining,
            active_moderation_flags: snapshot.active_moderation_flags,
            account_age_ok,
            contacts_ok,
            flags_ok,
            eligible,
            is_genesis,
            is_steward,
            has_steward_credential,
            bypass_reason,
        },
    })
}

// ---------- tests ----------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signing_key() -> SigningKey {
        // Deterministic keypair via the vault derivation path (index 1 = L1
        // public persona) so DIDs and signatures are reproducible.
        crate::vault::derive_deterministic_keypair(&[0x5e; 32], 1).signing_key
    }

    fn test_did() -> String {
        crate::vault::derive_deterministic_keypair(&[0x5e; 32], 1).did
    }

    /// Build an unsigned test token with a safe expiry window.
    fn base_token() -> InviteCapabilityToken {
        InviteCapabilityToken {
            v: TOKEN_VERSION,
            issuer_did: test_did(),
            satellite_id: String::new(),
            nonce: "aabbccddeeff00112233445566778899".to_string(),
            max_uses: 2,
            uses_count: 0,
            tier: "member".to_string(),
            created_at: 1_700_000_000,
            expires_at: 1_710_000_000,
            scope: vec!["join".to_string()],
            signature: String::new(),
            delegation_vc: None,
        }
    }

    /// Build and sign a token ready for gate evaluation.
    fn signed_token() -> InviteCapabilityToken {
        let signing_key = test_signing_key();
        let mut t = base_token();
        t.signature = sign_token(&t, &signing_key).expect("sign");
        t
    }

    /// Canonical verification time: between token creation and expiry.
    fn now() -> u64 {
        1_700_086_400
    }

    fn mem_db() -> Connection {
        let conn = Connection::open_in_memory().expect("in-memory db");
        init_schema(&conn).expect("schema");
        conn
    }

    #[test]
    fn canonical_payload_is_sorted_and_compact() {
        let token = signed_token();
        let payload = canonical_payload(&token).expect("canonical");
        let text = String::from_utf8(payload).expect("utf8");
        // Field keys must be alphabetically sorted with zero insignificant
        // whitespace.
        let keys_in_order = [
            "created_at",
            "expires_at",
            "issuer_did",
            "max_uses",
            "nonce",
            "satellite_id",
            "scope",
            "tier",
            "uses_count",
            "v",
        ];
        let mut idx = 0;
        for key in &keys_in_order {
            let quoted = format!("\"{}\":", key);
            let pos = text.find(&quoted).expect("key present");
            assert!(pos >= idx, "keys out of alphabetical order: {}", key);
            idx = pos + quoted.len();
        }
        assert!(text.starts_with(r#"{"created_at":"#));
        assert!(text.ends_with(r#","v":1}"#));
        assert!(!text.contains(": "), "no insignificant whitespace after colon");
        assert!(!text.contains(", "), "no insignificant whitespace after comma");
    }

    #[test]
    fn token_digest_matches_sha256_of_canonical() {
        let token = signed_token();
        let digest = token_digest(&token).expect("digest");
        let canonical = canonical_payload(&token).expect("canonical");
        let mut hasher = Sha256::new();
        hasher.update(&canonical);
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(digest, expected);
    }

    #[test]
    fn signature_round_trip_verifies_against_did_key() {
        let token = signed_token();
        assert!(!token.signature.is_empty());
        assert!(verify_token_signature(&token).is_ok(), "valid signature should verify");
    }

    #[test]
    fn did_key_pubkey_extraction_rejects_foreign_multicodec() {
        // Short gibberish with wrong length; the function must reject before key parse.
        let err = did_to_verifying_key("did:key:z6Mkabc123").unwrap_err();
        assert!(err.contains("Ed25519") || err.contains("length"), "unexpected: {}", err);
    }

    #[test]
    fn tampered_token_fails_signature() {
        let mut token = signed_token();
        // Tamper with a signed field.
        token.tier = "admin".to_string();
        let err = verify_token_signature(&token).unwrap_err();
        assert!(err.contains("Signature verification failed"), "unexpected: {}", err);

        // Tamper with the signature itself.
        token.tier = "member".to_string();
        let original = token.signature.clone();
        token.signature = format!("z{}", &original[..original.len().saturating_sub(1)]);
        assert!(verify_token_signature(&token).is_err());
    }

    #[test]
    fn expired_token_denied() {
        let signing_key = test_signing_key();
        let mut expired = base_token();
        expired.expires_at = 1_700_000_100; // well before now
        expired.signature = sign_token(&expired, &signing_key).expect("sign");
        let err = validate_token(&expired, now(), false, None, None, "did:key:z6Mkrecv").unwrap_err();
        assert_eq!(err, DenialReason::Expired);
        assert_eq!(err.code(), "INVITE_EXPIRED");

        // Boundary: expires_at == now → expired.
        let mut boundary = base_token();
        boundary.expires_at = now();
        boundary.signature = sign_token(&boundary, &signing_key).expect("sign");
        let err2 = validate_token(&boundary, now(), false, None, None, "did:key:z6Mkrecv").unwrap_err();
        assert_eq!(err2, DenialReason::Expired);
    }

    #[test]
    fn revoked_nonce_denied() {
        let mut conn = mem_db();
        let signing_key = test_signing_key();
        let mut token = signed_token();
        token.nonce = "11111111111111111111111111111111".to_string();
        token.signature = sign_token(&token, &signing_key).expect("sign");

        // Nonce unknown → revoke fails closed.
        revoke_invite_nonce(&mut conn, &token.nonce, &token.issuer_did).unwrap_err();
        assert!(!is_nonce_revoked(&conn, &token.nonce).expect("query"));

        // Persist then revoke.
        persist_minted_token(&mut conn, &token).expect("persist");
        revoke_invite_nonce(&mut conn, &token.nonce, &token.issuer_did).expect("revoke");
        assert!(is_nonce_revoked(&conn, &token.nonce).expect("query"));
        let err = validate_token(&token, now(), true, None, None, "did:key:z6Mkrecv").unwrap_err();
        assert_eq!(err, DenialReason::Revoked);
        assert_eq!(err.code(), "INVITE_REVOKED");
    }

    #[test]
    fn used_up_and_replay_denied() {
        let signing_key = test_signing_key();
        // Exhausted use budget: sign a token that has uses_count=1 (== max_uses).
        let mut exhausted = base_token();
        exhausted.uses_count = 1;
        exhausted.max_uses = 1;
        exhausted.signature = sign_token(&exhausted, &signing_key).expect("sign");
        let err = validate_token(&exhausted, now(), false, None, None, "did:key:z6Mkrecv").unwrap_err();
        assert_eq!(err, DenialReason::Used);

        // Replay: token already claimed by a different DID.
        let token = signed_token();
        let err2 = validate_token(&token, now(), false, None, Some("did:key:z6Mkowner"), "did:key:z6Mkevil").unwrap_err();
        assert_eq!(err2, DenialReason::Used);

        // Claimant itself may present again while under the use budget.
        assert!(
            validate_token(&token, now(), false, None, Some("did:key:z6Mkrecv"), "did:key:z6Mkrecv").is_ok(),
            "claimant may present their own token"
        );
    }

    #[test]
    fn self_invitation_denied() {
        // Unsigned token is fine: self-claim is caught at step 6 (before
        // signature check at step 8).
        let token = base_token();
        // Presenting DID matches issuer.
        let err = validate_token(&token, now(), false, None, None, &token.issuer_did).unwrap_err();
        assert_eq!(err.code(), "INVITE_INVALID");
    }

    #[test]
    fn member_vetting_boundaries() {
        let now = now();
        let fresh = VettingSnapshot { joined_unix: (now as i64) - 14 * 86_400, contact_count: 5, active_moderation_flags: 0, ..Default::default() };
        // Exactly 14 days is NOT > 14.
        let err = enforce_issuance_policy(InviteTier::Member, InviteTier::Member, 0, Some(3), &fresh, now).unwrap_err();
        assert!(err.contains("14d"), "unexpected: {}", err);
        let old = VettingSnapshot { joined_unix: (now as i64) - 15 * 86_400, contact_count: 5, active_moderation_flags: 0, ..Default::default() };
        assert!(enforce_issuance_policy(InviteTier::Member, InviteTier::Member, 0, Some(3), &old, now).is_ok());
        // Too few contacts.
        let few = VettingSnapshot { joined_unix: (now as i64) - 60 * 86_400, contact_count: 4, active_moderation_flags: 0, ..Default::default() };
        let err = enforce_issuance_policy(InviteTier::Member, InviteTier::Member, 0, Some(3), &few, now).unwrap_err();
        assert!(err.contains("contacts"), "unexpected: {}", err);
        // Active moderation flags block issuance.
        let flagged = VettingSnapshot { joined_unix: (now as i64) - 60 * 86_400, contact_count: 5, active_moderation_flags: 1, ..Default::default() };
        let err = enforce_issuance_policy(InviteTier::Member, InviteTier::Member, 0, Some(3), &flagged, now).unwrap_err();
        assert!(err.contains("moderation"), "unexpected: {}", err);
        // Member cannot mint admin-tier invites.
        let old = VettingSnapshot { joined_unix: (now as i64) - 60 * 86_400, contact_count: 5, active_moderation_flags: 0, ..Default::default() };
        let err = enforce_issuance_policy(InviteTier::Member, InviteTier::Admin, 0, Some(3), &old, now).unwrap_err();
        assert!(err.contains("only mint member-tier"), "unexpected: {}", err);
    }

    #[test]
    fn genesis_bypasses_bootstrap_impossible_gates() {
        let now = now();
        // The chicken-and-egg bootstrap case: brand-new root operator with an
        // empty contact book and a brand-new account. Every ordinary member
        // gate fails, but the Genesis identity must still be able to mint the
        // first onboarding invite.
        let genesis = VettingSnapshot {
            joined_unix: now as i64,
            contact_count: 0,
            active_moderation_flags: 0,
            min_contacts_required: MEMBER_MIN_CONTACTS,
            is_genesis: true,
            ..Default::default()
        };
        assert_eq!(member_eligible(&genesis, now), Ok(()));
        assert!(enforce_issuance_policy(
            InviteTier::Member,
            InviteTier::Member,
            0,
            Some(3),
            &genesis,
            now
        )
        .is_ok());

        // The identical snapshot WITHOUT genesis standing still fails closed —
        // here on the account-age gate, which is evaluated first.
        let peer = VettingSnapshot { is_genesis: false, ..genesis };
        let err = member_eligible(&peer, now).unwrap_err();
        assert!(err.contains("account age"), "unexpected: {}", err);

        // And an aged-in peer with an empty contact book is rejected on the
        // mutual-contact gate.
        let peer = VettingSnapshot {
            joined_unix: (now as i64) - 60 * 86_400,
            ..peer
        };
        let err = member_eligible(&peer, now).unwrap_err();
        assert!(err.contains("mutual contacts"), "unexpected: {}", err);
    }

    #[test]
    fn genesis_never_bypasses_moderation_flags_or_tier_restrictions() {
        let now = now();
        // Safety gate is never waived, not even for the operator.
        let flagged_genesis = VettingSnapshot {
            joined_unix: now as i64,
            contact_count: 0,
            active_moderation_flags: 2,
            min_contacts_required: MEMBER_MIN_CONTACTS,
            is_genesis: true,
            ..Default::default()
        };
        let err = member_eligible(&flagged_genesis, now).unwrap_err();
        assert!(err.contains("moderation"), "unexpected: {}", err);

        // Genesis status does not grant admin-tier issuance — only the
        // `issuers` registry role does.
        let genesis = VettingSnapshot {
            active_moderation_flags: 0,
            is_genesis: true,
            ..flagged_genesis
        };
        let err = enforce_issuance_policy(
            InviteTier::Member,
            InviteTier::Admin,
            0,
            Some(3),
            &genesis,
            now,
        )
        .unwrap_err();
        assert!(err.contains("only mint member-tier"), "unexpected: {}", err);

        // ...and the rolling quota no longer applies to Genesis: the operator's
        // own onboarding run is exactly the case a 3-token cap deadlocks.
        // The waiver is keyed off the snapshot, so it holds even against a
        // stale `Some(3)` limit from the caller.
        assert_eq!(issuance_quota_limit(InviteTier::Member, &genesis), None);
        assert!(enforce_issuance_policy(
            InviteTier::Member,
            InviteTier::Member,
            3,
            Some(3),
            &genesis,
            now,
        )
        .is_ok());
        assert!(enforce_issuance_policy(
            InviteTier::Member,
            InviteTier::Member,
            999,
            Some(3),
            &genesis,
            now,
        )
        .is_ok());

        // An ordinary member under the *same* stale limit is still refused.
        // Flags cleared, so the only gate left to fail is the quota.
        let peer = VettingSnapshot {
            joined_unix: (now as i64) - 60 * 86_400,
            contact_count: 5,
            active_moderation_flags: 0,
            is_genesis: false,
            ..flagged_genesis
        };
        assert_eq!(
            issuance_quota_limit(InviteTier::Member, &peer),
            Some(MEMBER_MONTHLY_QUOTA)
        );
        let err = enforce_issuance_policy(
            InviteTier::Member,
            InviteTier::Member,
            3,
            Some(MEMBER_MONTHLY_QUOTA),
            &peer,
            now,
        )
        .unwrap_err();
        assert!(err.contains("quota"), "unexpected: {}", err);
    }

    #[test]
    fn genesis_mints_far_past_the_member_quota() {
        let mut conn = mem_db();
        let signing_key = test_signing_key();
        let kp = crate::vault::derive_deterministic_keypair(&[0x5e; 32], 1);
        let now = now();
        // Fresh operator: empty contact book, brand-new account. Every ordinary
        // member gate fails; the Genesis identity must still be able to mint
        // the 4th, 5th, ... token of the window.
        let genesis = VettingSnapshot {
            joined_unix: now as i64,
            contact_count: 0,
            active_moderation_flags: 0,
            min_contacts_required: MEMBER_MIN_CONTACTS,
            is_genesis: true,
            ..Default::default()
        };
        assert_eq!(issuance_quota_limit(InviteTier::Member, &genesis), None);

        let mint = |conn: &mut Connection| {
            mint_token_core(
                conn,
                &signing_key,
                &kp.did,
                "member",
                1,
                30,
                vec!["join".to_string()],
                None,
                &genesis,
                now,
            )
        };

        // Tokens 1–3 fill the ordinary member allowance exactly.
        for i in 1..=3 {
            mint(&mut conn)
                .unwrap_or_else(|e| panic!("genesis token {} must mint: {}", i, e));
        }
        assert_eq!(quota_used_last_30d(&conn, &kp.did, now), 3);

        // The 4th and 5th — the tokens a member could never mint — succeed.
        let fourth = mint(&mut conn)
            .expect("Genesis must mint a 4th token in the rolling window");
        assert!(verify_token_signature(&fourth).is_ok());
        assert_eq!(quota_used_last_30d(&conn, &kp.did, now), 4);
        let fifth = mint(&mut conn)
            .expect("Genesis must mint a 5th token in the rolling window");
        assert!(verify_token_signature(&fifth).is_ok());
        assert_eq!(quota_used_last_30d(&conn, &kp.did, now), 5);

        // ...and the ledger recorded them all as live member-tier tokens.
        let records = list_invite_records(&conn, now).expect("list");
        assert_eq!(records.len(), 5);
        assert!(records.iter().all(|r| r.tier == "member" && r.status == "live"));
        assert!(records.iter().all(|r| {
            r.token_base64.as_deref() == Some(&base64url_encode(r.token_json.as_bytes()))
        }));

        // The same ledger against an ordinary peer identity is still capped:
        // only the waiver is new, not the quota arithmetic.
        let peer = VettingSnapshot {
            joined_unix: (now as i64) - 60 * 86_400,
            contact_count: 5,
            is_genesis: false,
            ..genesis
        };
        assert_eq!(
            issuance_quota_limit(InviteTier::Member, &peer),
            Some(MEMBER_MONTHLY_QUOTA)
        );
        let err = mint_token_core(
            &mut conn,
            &signing_key,
            &kp.did,
            "member",
            1,
            30,
            vec!["join".to_string()],
            None,
            &peer,
            now,
        )
        .unwrap_err();
        assert!(err.contains("quota exhausted (5 of 3 used)"), "unexpected: {}", err);
    }

    #[test]
    fn revoking_an_unused_token_refunds_the_quota_slot() {
        let mut conn = mem_db();
        let signing_key = test_signing_key();
        let kp = crate::vault::derive_deterministic_keypair(&[0x5e; 32], 1);
        let now = now();
        let peer = VettingSnapshot {
            joined_unix: (now as i64) - 60 * 86_400,
            contact_count: 5,
            active_moderation_flags: 0,
            ..Default::default()
        };
        let mint = |conn: &mut Connection| {
            mint_token_core(
                conn,
                &signing_key,
                &kp.did,
                "member",
                2,
                30,
                vec!["join".to_string()],
                None,
                &peer,
                now,
            )
        };

        // Three live tokens exhaust the ordinary member allowance.
        let first = mint(&mut conn).expect("mint 1");
        let second = mint(&mut conn).expect("mint 2");
        let third = mint(&mut conn).expect("mint 3");
        assert_eq!(quota_used_last_30d(&conn, &kp.did, now), 3);
        let err = mint(&mut conn).unwrap_err();
        assert!(err.contains("quota exhausted"), "unexpected: {}", err);

        // A revoked *used* token keeps its slot: real admissions were made.
        consume_token(&mut conn, &first.nonce, "did:key:z6Mkchild").expect("consume");
        revoke_invite_nonce(&mut conn, &first.nonce, &kp.did).expect("revoke");
        assert_eq!(
            quota_used_last_30d(&conn, &kp.did, now),
            3,
            "a revoked token that carried admissions must not be refunded"
        );
        assert!(mint(&mut conn).is_err(), "quota must still be exhausted");

        // A revoked *unused* token returns its slot: it never admitted anyone.
        revoke_invite_nonce(&mut conn, &second.nonce, &kp.did).expect("revoke");
        assert_eq!(
            quota_used_last_30d(&conn, &kp.did, now),
            2,
            "revoking an unused token must decrement the active quota count"
        );

        // The refunded slot is immediately usable.
        let replacement = mint(&mut conn)
            .expect("the refunded slot must be mintable again");
        assert!(verify_token_signature(&replacement).is_ok());
        assert_eq!(quota_used_last_30d(&conn, &kp.did, now), 3);
        assert!(mint(&mut conn).is_err(), "quota is full again");

        // Revoking the last unused token leaves exactly the two tokens that
        // still count: the used-and-revoked one (no refund) and the live
        // replacement. The ledger still shows all four rows — revocation is a
        // tombstone, not a deletion.
        revoke_invite_nonce(&mut conn, &third.nonce, &kp.did).expect("revoke");
        assert_eq!(quota_used_last_30d(&conn, &kp.did, now), 2);
        assert_eq!(list_invite_records(&conn, now).expect("list").len(), 4);
    }

    #[test]
    fn quota_refund_is_scoped_to_the_revoked_unused_token() {
        let mut conn = mem_db();
        let signing_key = test_signing_key();
        let kp = crate::vault::derive_deterministic_keypair(&[0x5e; 32], 1);
        let now = now();
        let genesis = VettingSnapshot { is_genesis: true, ..Default::default() };

        let other = "did:key:z6Mkotherissuer";
        let a = mint_token_core(
            &mut conn, &signing_key, &kp.did, "member", 1, 30, vec!["join".to_string()], None,
            &genesis, now,
        )
        .expect("mint a");
        let b = mint_token_core(
            &mut conn, &signing_key, &kp.did, "member", 1, 30, vec!["join".to_string()], None,
            &genesis, now,
        )
        .expect("mint b");
        // A second issuer's token must be untouched by the first's revocation.
        mint_token_core(
            &mut conn, &signing_key, other, "member", 1, 30, vec!["join".to_string()], None,
            &genesis, now,
        )
        .expect("mint other");

        revoke_invite_nonce(&mut conn, &a.nonce, &kp.did).expect("revoke a");
        assert_eq!(quota_used_last_30d(&conn, &kp.did, now), 1);
        assert_eq!(
            quota_used_last_30d(&conn, other, now),
            1,
            "another issuer's window is unaffected"
        );

        // Double revocation is idempotent and does not double-refund.
        revoke_invite_nonce(&mut conn, &a.nonce, &kp.did).expect("re-revoke a");
        assert_eq!(quota_used_last_30d(&conn, &kp.did, now), 1);
        assert!(verify_token_signature(&b).is_ok());
    }

    #[test]
    fn quota_refund_does_not_reach_back_outside_the_window() {
        let mut conn = mem_db();
        let signing_key = test_signing_key();
        let kp = crate::vault::derive_deterministic_keypair(&[0x5e; 32], 1);
        let now = now();
        let genesis = VettingSnapshot { is_genesis: true, ..Default::default() };
        let long_ago = now - 40 * 86_400;

        let stale = mint_token_core(
            &mut conn, &signing_key, &kp.did, "member", 1, 30, vec!["join".to_string()], None,
            &genesis, long_ago,
        )
        .expect("mint stale");
        assert_eq!(
            quota_used_last_30d(&conn, &kp.did, now),
            0,
            "a token older than 30 days is outside the window regardless of state"
        );
        // Revoking it changes nothing: it was never counted.
        revoke_invite_nonce(&mut conn, &stale.nonce, &kp.did).expect("revoke");
        assert_eq!(quota_used_last_30d(&conn, &kp.did, now), 0);
    }

    #[test]
    fn admin_and_genesis_report_no_quota_limit() {
        let now = now();
        let peer = VettingSnapshot {
            joined_unix: (now as i64) - 60 * 86_400,
            contact_count: 5,
            ..Default::default()
        };
        let genesis = VettingSnapshot { is_genesis: true, ..peer };

        // Ordinary member: the RFC-002 bound.
        assert_eq!(
            issuance_quota_limit(InviteTier::Member, &peer),
            Some(MEMBER_MONTHLY_QUOTA)
        );
        // Genesis member identity: uncapped.
        assert_eq!(issuance_quota_limit(InviteTier::Member, &genesis), None);
        // Admin registry entry: uncapped at any vetting standing.
        assert_eq!(issuance_quota_limit(InviteTier::Admin, &peer), None);
        assert_eq!(issuance_quota_limit(InviteTier::Admin, &genesis), None);
        // A guest is rejected before the quota is ever consulted.
        assert!(enforce_issuance_policy(
            InviteTier::Guest,
            InviteTier::Member,
            0,
            issuance_quota_limit(InviteTier::Guest, &peer),
            &peer,
            now
        )
        .is_err());

        // The predicate itself: `None` is unlimited, `Some(n)` trips at n.
        assert!(check_issuance_quota(u32::MAX, None).is_ok());
        assert!(check_issuance_quota(2, Some(3)).is_ok());
        assert!(check_issuance_quota(3, Some(3)).is_err());
        assert!(check_issuance_quota(4, Some(3)).is_err());
    }

    #[test]
    fn configurable_threshold_gates_ordinary_members() {
        let now = now();
        let base = VettingSnapshot {
            joined_unix: (now as i64) - 60 * 86_400,
            contact_count: 3,
            active_moderation_flags: 0,
            min_contacts_required: MEMBER_MIN_CONTACTS,
            is_genesis: false,
            ..Default::default()
        };
        // Default threshold of 5 rejects a 3-contact issuer.
        let err = member_eligible(&base, now).unwrap_err();
        assert!(err.contains("need >= 5 mutual contacts"), "unexpected: {}", err);

        // Operator tunes the requirement down to 3 — now satisfied.
        let relaxed = VettingSnapshot { min_contacts_required: 3, ..base };
        assert_eq!(member_eligible(&relaxed, now), Ok(()));

        // ...and the error text tracks the configured value.
        let strict = VettingSnapshot { min_contacts_required: 10, ..base };
        let err = member_eligible(&strict, now).unwrap_err();
        assert!(
            err.contains("need >= 10 mutual contacts (have 3)"),
            "unexpected: {}",
            err
        );
    }

    #[test]
    fn threshold_clamp_keeps_anti_sybil_floor_intact() {
        // The operator can never configure the gate away for ordinary members.
        assert_eq!(clamp_min_contacts(0), MIN_CONTACTS_THRESHOLD_FLOOR);
        assert_eq!(clamp_min_contacts(1), 1);
        assert_eq!(clamp_min_contacts(5), 5);
        assert_eq!(
            clamp_min_contacts(u32::MAX),
            MAX_CONTACTS_THRESHOLD_CEILING
        );
    }

    #[test]
    fn genesis_bypass_reason_is_surfaced_only_for_genesis() {
        let now = now();
        let peer = VettingSnapshot {
            joined_unix: (now as i64) - 60 * 86_400,
            contact_count: 0,
            ..Default::default()
        };
        assert!(genesis_bypass_reason(&peer).is_none());

        let genesis = VettingSnapshot { is_genesis: true, ..peer };
        let reason = genesis_bypass_reason(&genesis).expect("genesis reason");
        assert!(
            reason.contains("Operator bootstrap mode: mutual vetting bypassed"),
            "unexpected: {}",
            reason
        );
    }

    #[test]
    fn genesis_member_mints_a_bootstrap_token() {
        let mut conn = mem_db();
        let signing_key = test_signing_key();
        let kp = crate::vault::derive_deterministic_keypair(&[0x5e; 32], 1);
        let now = now();
        let genesis = VettingSnapshot {
            joined_unix: now as i64,
            contact_count: 0,
            active_moderation_flags: 0,
            min_contacts_required: MEMBER_MIN_CONTACTS,
            is_genesis: true,
            ..Default::default()
        };
        let token = mint_token_core(
            &mut conn,
            &signing_key,
            &kp.did,
            "member",
            1,
            30,
            vec!["join".to_string()],
            None,
            &genesis,
            now,
        )
        .expect("genesis issuer must be able to mint the first invite");
        assert!(verify_token_signature(&token).is_ok());
        assert_eq!(token.tier, "member");
    }

    #[test]
    fn guest_cannot_issue_and_admin_unlimited() {
        let now = now();
        let snapshot = VettingSnapshot { joined_unix: (now as i64) - 60 * 86_400, contact_count: 5, active_moderation_flags: 0, ..Default::default() };
        assert!(enforce_issuance_policy(InviteTier::Guest, InviteTier::Member, 0, Some(3), &snapshot, now).is_err());
        // Admin: far past quota, still mintable.
        assert!(enforce_issuance_policy(InviteTier::Admin, InviteTier::Admin, 999, None, &snapshot, now).is_ok());
        assert!(enforce_issuance_policy(InviteTier::Admin, InviteTier::Guest, 999, None, &snapshot, now).is_ok());
    }

    #[test]
    fn member_quota_exhaustion_rejects_fourth() {
        let mut conn = mem_db();
        let signing_key = test_signing_key();
        let kp = crate::vault::derive_deterministic_keypair(&[0x5e; 32], 1);
        let now = now();
        let snapshot = VettingSnapshot { joined_unix: (now as i64) - 60 * 86_400, contact_count: 5, active_moderation_flags: 0, ..Default::default() };

        // Mint 3 invites within the window — all succeed.
        for _ in 0..3 {
            let t = mint_token_core(
                &mut conn,
                &signing_key,
                &kp.did,
                "member",
                1,
                30,
                vec!["join".to_string()],
                None,
                &snapshot,
                now,
            )
            .expect("member mint should succeed within quota");
            assert!(verify_token_signature(&t).is_ok());
        }
        assert_eq!(quota_used_last_30d(&conn, &kp.did, now), 3);

        // 4th mint in the window is rejected.
        let err = mint_token_core(
            &mut conn,
            &signing_key,
            &kp.did,
            "member",
            1,
            30,
            vec!["join".to_string()],
            None,
            &snapshot,
            now,
        )
        .unwrap_err();
        assert!(err.contains("quota"), "unexpected: {}", err);

        // Admin role bypasses the quota (still enforced at the policy layer).
        set_issuer_role_in_db(&conn, &kp.did, InviteTier::Admin).expect("promote");
        let promoted = mint_token_core(
            &mut conn,
            &signing_key,
            &kp.did,
            "admin",
            4,
            30,
            vec!["join".to_string(), "relay:read".to_string()],
            None,
            &snapshot,
            now,
        )
        .expect("admin mint should bypass quota");
        assert_eq!(promoted.tier, "admin");
        assert_eq!(quota_used_last_30d(&conn, &kp.did, now), 4);
    }

    #[test]
    fn base64url_is_url_safe_and_unpadded() {
        // Bytes chosen to hit all three alphabet differences: '+' and '/' in
        // standard base64 become '-' and '_' in base64url, and padding is
        // stripped so the value needs no percent-encoding in a query string.
        let raw = [0xfbu8, 0xff, 0xbf, 0x00, 0x10];
        let encoded = base64url_encode(&raw);
        assert!(!encoded.contains('+'), "unexpected: {}", encoded);
        assert!(!encoded.contains('/'), "unexpected: {}", encoded);
        assert!(!encoded.contains('='), "unexpected: {}", encoded);
        assert!(
            encoded
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "unexpected: {}",
            encoded
        );

        // Round-trips back to the original bytes.
        use base64::Engine as _;
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&encoded)
            .expect("decode");
        assert_eq!(decoded, raw);
    }

    #[test]
    fn invite_deep_link_is_an_absolute_https_url_carrying_the_token() {
        let token_json = serde_json::to_string(&signed_token()).expect("serialize");
        let link = invite_deep_link(&token_json);

        // Phone cameras only offer "open in browser" for absolute HTTPS URLs;
        // this is the property that makes the QR scannable as a link.
        assert!(link.starts_with(INVITE_AIRLOCK_BASE), "unexpected: {}", link);
        assert!(link.starts_with("https://"), "unexpected: {}", link);

        // The `invite` parameter round-trips back to the exact token JSON.
        let encoded = link
            .strip_prefix(INVITE_AIRLOCK_BASE)
            .and_then(|rest| rest.strip_prefix("?invite="))
            .expect("invite query parameter");
        use base64::Engine as _;
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .expect("decode");
        assert_eq!(String::from_utf8(decoded).expect("utf8"), token_json);

        // No percent-encoding was needed: the whole link is URL-safe.
        assert!(!link.contains('%'), "unexpected: {}", link);
        assert!(!link.contains('?') || link.matches('?').count() == 1);
    }

    #[test]
    fn qr_payload_renders_a_png_of_the_link_and_rejects_non_json() {
        let token_json = serde_json::to_string(&signed_token()).expect("serialize");
        let payload = render_invite_qr_payload(&token_json).expect("render");

        // The QR and the copyable link derive from the same token.
        assert_eq!(payload.link, invite_deep_link(&token_json));
        assert!(payload.link.starts_with("https://iyou.me/airlock/?invite="));

        // A real base64 PNG data URL.
        assert!(
            payload.qr_data_url.starts_with("data:image/png;base64,"),
            "unexpected: {}",
            &payload.qr_data_url[..payload.qr_data_url.len().min(40)]
        );
        let png_b64 = payload
            .qr_data_url
            .strip_prefix("data:image/png;base64,")
            .expect("prefix");
        use base64::Engine as _;
        let png = base64::engine::general_purpose::STANDARD
            .decode(png_b64)
            .expect("png decodes");
        assert_eq!(&png[1..4], b"PNG", "not a PNG signature");

        // Malformed token JSON is still rejected before reaching the encoder.
        let err = render_invite_qr_payload("{not json").unwrap_err();
        assert!(err.contains("Invalid token JSON"), "unexpected: {}", err);
    }

    #[test]
    fn community_scale_token_fits_in_a_qr() {
        // Worst case: a fully-populated community token (4 scopes, satellite
        // binding, 100 uses) must still render — the QR has a hard capacity.
        let mut t = signed_token();
        t.max_uses = MAX_USES_PER_TOKEN_GENESIS;
        t.satellite_id = "sat.iyou.me".to_string();
        t.scope = vec![
            "join".to_string(),
            "relay:read".to_string(),
            "relay:write".to_string(),
            "relay:admin".to_string(),
        ];
        let token_json = serde_json::to_string(&t).expect("serialize");
        let payload = render_invite_qr_payload(&token_json)
            .expect("community-scale invite must fit in a QR");
        assert!(payload.qr_data_url.starts_with("data:image/png;base64,"));
    }

    #[test]
    fn max_uses_ceiling_scales_with_genesis_standing() {
        let peer = VettingSnapshot::default();
        assert_eq!(max_uses_limit_for(&peer), MAX_USES_PER_TOKEN);
        assert_eq!(max_uses_limit_for(&peer), 4);

        let genesis = VettingSnapshot { is_genesis: true, ..peer };
        assert_eq!(max_uses_limit_for(&genesis), MAX_USES_PER_TOKEN_GENESIS);
        assert_eq!(max_uses_limit_for(&genesis), 100);
    }

    #[test]
    fn genesis_mints_community_scale_tokens_while_peers_stay_capped_at_four() {
        let mut conn = mem_db();
        let signing_key = test_signing_key();
        let kp = crate::vault::derive_deterministic_keypair(&[0x5e; 32], 1);
        let now = now();

        let peer = VettingSnapshot {
            joined_unix: (now as i64) - 60 * 86_400,
            contact_count: 5,
            ..Default::default()
        };
        let genesis = VettingSnapshot {
            joined_unix: (now as i64) - 60 * 86_400,
            contact_count: 0,
            is_genesis: true,
            ..Default::default()
        };

        // Genesis: community-scale uses are accepted.
        for uses in [10u32, 50, 100] {
            let token = mint_token_core(
                &mut conn,
                &signing_key,
                &kp.did,
                "member",
                uses,
                30,
                vec!["join".to_string()],
                None,
                &genesis,
                now,
            )
            .unwrap_or_else(|e| panic!("genesis should mint max_uses={}: {}", uses, e));
            assert_eq!(token.max_uses, uses);
            assert!(verify_token_signature(&token).is_ok());
        }

        // Genesis ceiling is still enforced above 100.
        let err = mint_token_core(
            &mut conn,
            &signing_key,
            &kp.did,
            "member",
            101,
            30,
            vec!["join".to_string()],
            None,
            &genesis,
            now,
        )
        .unwrap_err();
        assert!(err.contains("between 1 and 100"), "unexpected: {}", err);

        // Ordinary peer: the RFC-002 bound of 4 is unchanged. Uses a fresh
        // ledger so the genesis mints above do not exhaust the rolling quota.
        let mut peer_conn = mem_db();
        let err = mint_token_core(
            &mut peer_conn,
            &signing_key,
            &kp.did,
            "member",
            5,
            30,
            vec!["join".to_string()],
            None,
            &peer,
            now,
        )
        .unwrap_err();
        assert!(err.contains("between 1 and 4"), "unexpected: {}", err);

        // ...and 4 is still fine for a peer.
        let token = mint_token_core(
            &mut peer_conn,
            &signing_key,
            &kp.did,
            "member",
            4,
            30,
            vec!["join".to_string()],
            None,
            &peer,
            now,
        )
        .expect("peer may still mint 4-use tokens");
        assert_eq!(token.max_uses, 4);
    }

    #[test]
    fn mint_persists_and_records_computed_status() {
        let mut conn = mem_db();
        let signing_key = test_signing_key();
        let kp = crate::vault::derive_deterministic_keypair(&[0x5e; 32], 1);
        let now = now();
        let snapshot = VettingSnapshot { joined_unix: (now as i64) - 60 * 86_400, contact_count: 5, active_moderation_flags: 0, ..Default::default() };

        let token = mint_token_core(
            &mut conn,
            &signing_key,
            &kp.did,
            "member",
            2,
            30,
            vec!["join".to_string()],
            Some("sat.iyou.me".to_string()),
            &snapshot,
            now,
        )
        .expect("mint");

        let records = list_invite_records(&conn, now + 10).expect("list");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].nonce, token.nonce);
        assert_eq!(records[0].issuer_did, kp.did);
        assert_eq!(records[0].tier, "member");
        assert_eq!(records[0].status, "live");
        assert!(records[0].child_did.is_none());
        // Stored token_json round-trips with the minted satellite scope.
        let stored: InviteCapabilityToken =
            serde_json::from_str(&records[0].token_json).expect("token_json parses");
        assert_eq!(stored.satellite_id, "sat.iyou.me");
        assert_eq!(stored.issuer_did, kp.did);

        // Consumption binds the invite to a child DID.
        consume_token(&mut conn, &token.nonce, "did:key:z6Mkchild").expect("consume");
        let records = list_invite_records(&conn, now + 10).expect("list");
        assert_eq!(records[0].status, "used");
        assert_eq!(records[0].child_did.as_deref(), Some("did:key:z6Mkchild"));
        assert_eq!(records[0].uses_count, 1);

        // Revocation wins over "used" in status ordering.
        revoke_invite_nonce(&mut conn, &token.nonce, &kp.did).expect("revoke");
        let records = list_invite_records(&conn, now + 10).expect("list");
        assert_eq!(records[0].status, "revoked");
    }

    #[test]
    fn validate_uses_local_ledger_when_known() {
        let mut conn = mem_db();
        let signing_key = test_signing_key();
        let kp = crate::vault::derive_deterministic_keypair(&[0x5e; 32], 1);
        let now = now();
        let snapshot = VettingSnapshot { joined_unix: (now as i64) - 60 * 86_400, contact_count: 5, active_moderation_flags: 0, ..Default::default() };
        let token = mint_token_core(
            &mut conn,
            &signing_key,
            &kp.did,
            "member",
            1,
            30,
            vec!["join".to_string()],
            None,
            &snapshot,
            now,
        )
        .expect("mint");

        // Unknown locally: only the signed payload governs.
        assert!(validate_token(&token, now + 10, false, None, None, "did:key:z6Mkchild").is_ok());

        // Known locally: consumption advances the ledger use count → Used.
        consume_token(&mut conn, &token.nonce, "did:key:z6Mkchild").expect("consume");
        let (uses, child) = lookup_issued_uses(&conn, &token.nonce)
            .expect("lookup")
            .expect("row exists");
        assert_eq!(uses, 1);
        assert_eq!(child, "did:key:z6Mkchild");
        let err = validate_token(&token, now + 10, false, Some(uses), Some(&child), "did:key:z6Mkchild").unwrap_err();
        assert_eq!(err, DenialReason::Used);
    }

    #[test]
    fn test_is_genesis_identity_in_vault_checks_primary_profile() {
        let seed = [0x5eu8; 32];
        let mut profiles = crate::vault::initial_profiles(&seed);
        let anchor_did = profiles[0].did.clone();
        let genesis_did = profiles[1].did.clone();

        // Add a burner (level 2)
        let mut burner = profiles[1].clone();
        burner.profile_id = "burner_test".to_string();
        burner.did = "did:key:z6MkburnerTwo".to_string();
        burner.level = 2;
        let burner_did = burner.did.clone();
        profiles.push(burner);

        // Add a retired primary (level 2)
        let mut retired = profiles[1].clone();
        retired.profile_id = "retired_primary_1".to_string();
        retired.did = "did:key:z6MkretiredPrimary".to_string();
        retired.level = 2;
        let retired_did = retired.did.clone();
        profiles.push(retired);

        let vault = crate::vault::VaultStore {
            root_seed_base58: bs58::encode(seed).into_string(),
            profiles,
            sovereign_identities: Vec::new(),
            dependents: Vec::new(),
            roles: Vec::new(),
            businesses: Vec::new(),
            child_pods: Vec::new(),
        };

        assert!(is_genesis_identity_in_vault(&vault, &genesis_did));
        assert!(!is_genesis_identity_in_vault(&vault, &anchor_did));
        assert!(!is_genesis_identity_in_vault(&vault, &burner_did));
        assert!(!is_genesis_identity_in_vault(&vault, &retired_did));
        assert!(!is_genesis_identity_in_vault(&vault, "did:key:z6Mkunknown"));
    }

    #[test]
    fn fresh_vault_bootstrap_auto_enrolls_primary_admin_and_mints_at_zero_contacts() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "iyou_invite_auto_admin_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let vault_path = tmp_dir.join("vault.json");

        // Bootstrapping a brand-new vault must automatically enroll primary L1 as `admin`.
        let vault = crate::vault::load_or_bootstrap_vault_at_path(&vault_path)
            .expect("bootstrap fresh vault");
        let anchor = vault
            .get_profile_by_id(crate::vault::ANCHOR_PROFILE_ID)
            .expect("anchor");
        let primary = vault
            .get_profile_by_id(crate::vault::DEFAULT_PERSONA_PROFILE_ID)
            .expect("primary");

        let mut conn =
            invites_connection_at_path(&tmp_dir.join("invites.db")).expect("open invites.db");
        assert_eq!(resolve_issuer_role(&conn, &primary.did), InviteTier::Admin);
        assert_eq!(resolve_issuer_role(&conn, &anchor.did), InviteTier::Member);

        // Brand-new account: 0 contacts, 0d account age.
        let now = now();
        let fresh_snapshot = VettingSnapshot {
            joined_unix: now as i64,
            contact_count: 0,
            active_moderation_flags: 0,
            min_contacts_required: MEMBER_MIN_CONTACTS,
            is_genesis: true,
            is_steward: false,
        };
        let kp = crate::vault::get_profile_keypair(&vault, &primary.profile_id)
            .expect("primary keypair");

        // Mints member and community-scale admin invites with 0 contacts / 0d age.
        let member_invite = mint_token_core(
            &mut conn,
            &kp.signing_key,
            &primary.did,
            "member",
            50,
            30,
            vec!["join".to_string()],
            None,
            &fresh_snapshot,
            now,
        )
        .expect("auto-enrolled primary admin must mint member invite at 0 contacts");
        assert_eq!(member_invite.max_uses, 50);
        assert!(verify_token_signature(&member_invite).is_ok());

        let admin_invite = mint_token_core(
            &mut conn,
            &kp.signing_key,
            &primary.did,
            "admin",
            10,
            30,
            vec!["join".to_string()],
            None,
            &fresh_snapshot,
            now,
        )
        .expect("auto-enrolled primary admin must mint admin invite at 0 contacts");
        assert_eq!(admin_invite.tier, "admin");
        assert!(verify_token_signature(&admin_invite).is_ok());

        // Safety gate: moderation flags are strictly enforced even for Admin.
        let flagged_admin = VettingSnapshot {
            active_moderation_flags: 1,
            ..fresh_snapshot
        };
        let err = mint_token_core(
            &mut conn,
            &kp.signing_key,
            &primary.did,
            "member",
            1,
            30,
            vec!["join".to_string()],
            None,
            &flagged_admin,
            now,
        )
        .unwrap_err();
        assert!(err.contains("moderation flags"), "unexpected: {}", err);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn steward_delegation_vc_bypasses_vetting_up_to_25_uses_and_embeds_vc() {
        let admin_kp = crate::vault::derive_deterministic_keypair(&[0x11; 32], 1);
        let friend_seed = [0x22; 32];
        let friend_kp = crate::vault::derive_deterministic_keypair(&friend_seed, 1);
        let mut friend_vault = crate::vault::VaultStore {
            root_seed_base58: bs58::encode(friend_seed).into_string(),
            profiles: crate::vault::initial_profiles(&friend_seed),
            sovereign_identities: vec![],
            dependents: vec![],
            roles: vec![],
            businesses: vec![],
            child_pods: vec![],
        };

        let mut conn = mem_db();
        set_issuer_role_in_db(&conn, &admin_kp.did, InviteTier::Admin).expect("seed admin");

        let now = unix_now();
        let delegation = mint_steward_delegation_vc(
            &admin_kp.signing_key,
            &admin_kp.did,
            &friend_kp.did,
            90,
            now,
        )
        .expect("mint StewardDelegation VC");

        // Verify VC and import into friend's vault.
        let verified = verify_steward_delegation_vc(
            &delegation.vc_json,
            &friend_kp.did,
            now + 60,
            Some(&[admin_kp.did.clone()]),
            Some(&conn),
        )
        .expect("valid StewardDelegation VC must verify");
        crate::vault::add_credential_to_profile(
            &mut friend_vault,
            crate::vault::DEFAULT_PERSONA_PROFILE_ID,
            verified.clone(),
        )
        .expect("store StewardDelegation VC in friend vault");

        // Vault scan locates the active StewardDelegation VC.
        let found_vc = find_active_steward_delegation_vc_in_vault(
            &friend_vault,
            &friend_kp.did,
            now + 60,
            Some(&[admin_kp.did.clone()]),
            Some(&conn),
        )
        .expect("must find active StewardDelegation VC in vault");

        // Friend has 0 contacts, 0d account age, and is NOT Genesis — ordinary vetting fails,
        // but StewardDelegation standing waives age/contacts up to max_uses=25 and 10 tokens/30d.
        let unvetted_member = VettingSnapshot {
            joined_unix: now as i64,
            contact_count: 0,
            active_moderation_flags: 0,
            min_contacts_required: MEMBER_MIN_CONTACTS,
            is_genesis: false,
            is_steward: false,
        };
        assert!(member_eligible(&unvetted_member, now + 60).is_err());

        let steward_snapshot = VettingSnapshot {
            is_steward: true,
            ..unvetted_member
        };
        assert_eq!(member_eligible(&steward_snapshot, now + 60), Ok(()));
        assert_eq!(
            max_uses_limit_for_role(InviteTier::Member, &steward_snapshot),
            MAX_USES_PER_TOKEN_STEWARD
        );
        assert_eq!(
            issuance_quota_limit(InviteTier::Member, &steward_snapshot),
            Some(STEWARD_MONTHLY_QUOTA)
        );

        // Exceeding max_uses=25 is rejected.
        let over_uses_err = mint_token_core_with_delegation(
            &mut conn,
            &friend_kp.signing_key,
            &friend_kp.did,
            "member",
            26,
            30,
            vec!["join".to_string()],
            None,
            &steward_snapshot,
            now + 60,
            Some(found_vc.clone()),
        )
        .unwrap_err();
        assert!(
            over_uses_err.contains("between 1 and 25"),
            "unexpected: {}",
            over_uses_err
        );

        // Minting up to 10 tokens with max_uses=25 succeeds and embeds the StewardDelegation VC.
        let mut first_token = None;
        for i in 1..=10 {
            let tok = mint_token_core_with_delegation(
                &mut conn,
                &friend_kp.signing_key,
                &friend_kp.did,
                "member",
                25,
                30,
                vec!["join".to_string()],
                None,
                &steward_snapshot,
                now + 60,
                Some(found_vc.clone()),
            )
            .unwrap_or_else(|e| panic!("steward token {} must mint: {}", i, e));
            assert_eq!(tok.max_uses, 25);
            assert!(verify_token_signature(&tok).is_ok());
            assert_eq!(tok.delegation_vc.as_ref(), Some(&found_vc));
            if first_token.is_none() {
                first_token = Some(tok);
            }
        }

        // Embedded StewardDelegation VC fits inside an Airlock QR payload.
        let token_json = serde_json::to_string(&first_token.unwrap()).expect("serialize");
        let qr = render_invite_qr_payload(&token_json)
            .expect("steward invite with embedded VC must fit in QR");
        assert!(qr.qr_data_url.starts_with("data:image/png;base64,"));

        // 11th token in 30-day rolling window is rejected.
        let quota_err = mint_token_core_with_delegation(
            &mut conn,
            &friend_kp.signing_key,
            &friend_kp.did,
            "member",
            5,
            30,
            vec!["join".to_string()],
            None,
            &steward_snapshot,
            now + 60,
            Some(found_vc.clone()),
        )
        .unwrap_err();
        assert!(
            quota_err.contains("quota exhausted (10 of 10 used)"),
            "unexpected: {}",
            quota_err
        );

        // Moderation flags still block a Steward issuer.
        let flagged_steward = VettingSnapshot {
            active_moderation_flags: 1,
            ..steward_snapshot
        };
        let flag_err = member_eligible(&flagged_steward, now + 60).unwrap_err();
        assert!(flag_err.contains("moderation flags"), "unexpected: {}", flag_err);
    }

    #[test]
    fn steward_delegation_vc_rejects_expired_forged_self_signed_and_wrong_subject() {
        let admin_kp = crate::vault::derive_deterministic_keypair(&[0x31; 32], 1);
        let friend_kp = crate::vault::derive_deterministic_keypair(&[0x32; 32], 1);
        let attacker_kp = crate::vault::derive_deterministic_keypair(&[0x33; 32], 1);
        let now = unix_now();

        let delegation = mint_steward_delegation_vc(
            &admin_kp.signing_key,
            &admin_kp.did,
            &friend_kp.did,
            10,
            now,
        )
        .expect("mint delegation");

        // 1. Expired VC is rejected fail-closed.
        let expired_err = verify_steward_delegation_vc(
            &delegation.vc_json,
            &friend_kp.did,
            delegation.expires_at,
            Some(&[admin_kp.did.clone()]),
            None,
        )
        .unwrap_err();
        assert!(expired_err.contains("expired"), "unexpected: {}", expired_err);

        // 2. Tampered / forged payload fails cryptographic signature verification.
        let mut tampered: serde_json::Value =
            serde_json::from_str(&delegation.vc_json).expect("parse vc");
        tampered["credentialSubject"]["maxUsesPerToken"] = serde_json::json!(999);
        let tampered_err = verify_steward_delegation_vc(
            &tampered.to_string(),
            &friend_kp.did,
            now + 60,
            Some(&[admin_kp.did.clone()]),
            None,
        )
        .unwrap_err();
        assert!(
            tampered_err.contains("signature verification failed"),
            "unexpected: {}",
            tampered_err
        );

        // 3. Wrong subject DID is rejected.
        let wrong_subj_err = verify_steward_delegation_vc(
            &delegation.vc_json,
            &attacker_kp.did,
            now + 60,
            Some(&[admin_kp.did.clone()]),
            None,
        )
        .unwrap_err();
        assert!(
            wrong_subj_err.contains("does not match active identity"),
            "unexpected: {}",
            wrong_subj_err
        );

        // 4. Forged VC signed by a non-Admin attacker is rejected against trusted admins
        //    and against a local invites.db where the attacker is a non-admin.
        let attacker_vc = mint_steward_delegation_vc(
            &attacker_kp.signing_key,
            &attacker_kp.did,
            &friend_kp.did,
            30,
            now,
        )
        .expect("attacker signs vc");
        let untrusted_err = verify_steward_delegation_vc(
            &attacker_vc.vc_json,
            &friend_kp.did,
            now + 60,
            Some(&[admin_kp.did.clone()]),
            None,
        )
        .unwrap_err();
        assert!(
            untrusted_err.contains("not an authorized Admin"),
            "unexpected: {}",
            untrusted_err
        );

        let conn = mem_db();
        set_issuer_role_in_db(&conn, &attacker_kp.did, InviteTier::Member).expect("seed member");
        let non_admin_db_err = verify_steward_delegation_vc(
            &attacker_vc.vc_json,
            &friend_kp.did,
            now + 60,
            None,
            Some(&conn),
        )
        .unwrap_err();
        assert!(
            non_admin_db_err.contains("non-admin role"),
            "unexpected: {}",
            non_admin_db_err
        );

        // 5. Self-signed VC is rejected (cannot mint or verify).
        assert!(mint_steward_delegation_vc(
            &friend_kp.signing_key,
            &friend_kp.did,
            &friend_kp.did,
            30,
            now
        )
        .is_err());

        let self_payload = serde_json::json!({
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "id": "urn:uuid:self-signed-test",
            "type": ["VerifiableCredential", STEWARD_DELEGATION_VC_TYPE],
            "issuer": friend_kp.did,
            "issuanceDate": DateTime::<Utc>::from_timestamp(now as i64, 0).unwrap().to_rfc3339(),
            "expirationDate": DateTime::<Utc>::from_timestamp((now + 86_400) as i64, 0).unwrap().to_rfc3339(),
            "credentialSubject": { "id": friend_kp.did, "role": "steward" }
        });
        let self_key_b58 = bs58::encode(friend_kp.signing_key.to_bytes()).into_string();
        let self_vc = did_rust::issue_vc(&self_payload.to_string(), &friend_kp.did, &self_key_b58)
            .expect("sign self vc");
        let self_err =
            verify_steward_delegation_vc(&self_vc, &friend_kp.did, now + 60, None, None)
                .unwrap_err();
        assert!(self_err.contains("self-signed"), "unexpected: {}", self_err);
    }

    #[test]
    fn legacy_issuers_table_migrates_cleanly_to_allow_steward_role() {
        let conn = Connection::open_in_memory().expect("mem db");
        conn.execute_batch(
            r#"
            CREATE TABLE issuers (
                did        TEXT PRIMARY KEY,
                role       TEXT NOT NULL CHECK (role IN ('admin','member','guest')),
                updated_at INTEGER NOT NULL
            );
            INSERT INTO issuers (did, role, updated_at) VALUES ('did:key:z6MkOldAdmin', 'admin', 1700000000);
            "#,
        )
        .expect("seed legacy schema");

        init_schema(&conn).expect("migrate legacy issuers schema");
        assert_eq!(resolve_issuer_role(&conn, "did:key:z6MkOldAdmin"), InviteTier::Admin);
        set_issuer_role_in_db(&conn, "did:key:z6MkFriend", InviteTier::Steward)
            .expect("steward role must succeed after migration");
        assert_eq!(resolve_issuer_role(&conn, "did:key:z6MkFriend"), InviteTier::Steward);
    }

    #[test]
    fn renamed_primary_l1_profile_matches_genesis_and_enrolls_admin() {
        let seed = [0x77u8; 32];
        let mut profiles = crate::vault::initial_profiles(&seed);
        // Simulate a renamed primary Level 1 persona at derivation_index 0 (non-reserved).
        let renamed_did = profiles[1].did.clone();
        profiles[1].profile_id = "operator_custom".to_string();
        profiles[1].derivation_index = 0;
        profiles[1].level = 1;
        profiles[1].is_system_reserved = false;

        let vault = crate::vault::VaultStore {
            root_seed_base58: bs58::encode(seed).into_string(),
            profiles,
            sovereign_identities: vec![],
            dependents: vec![],
            roles: vec![],
            businesses: vec![],
            child_pods: vec![],
        };

        assert!(is_genesis_identity_in_vault(&vault, &renamed_did));

        let tmp_dir = std::env::temp_dir().join(format!(
            "iyou_renamed_primary_admin_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let enrolled = enroll_primary_admin_at_dir(&tmp_dir, &vault)
            .expect("enroll renamed primary")
            .expect("enrolled did");
        assert_eq!(enrolled, renamed_did);

        let conn = invites_connection_at_path(&tmp_dir.join("invites.db")).expect("open db");
        assert_eq!(resolve_issuer_role(&conn, &renamed_did), InviteTier::Admin);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn zero_joined_unix_reports_zero_days_not_unix_epoch_age() {
        let now = unix_now();
        assert_eq!(compute_account_age_days(0, now), 0);
        assert_eq!(compute_account_age_days(-100, now), 0);
        assert_eq!(compute_account_age_days((now as i64) - 15 * 86_400, now), 15);

        let no_contacts_member = VettingSnapshot {
            joined_unix: 0,
            contact_count: 0,
            active_moderation_flags: 0,
            min_contacts_required: MEMBER_MIN_CONTACTS,
            is_genesis: false,
            is_steward: false,
        };
        let err = member_eligible(&no_contacts_member, now).unwrap_err();
        assert!(
            err.contains("account age 0d must exceed 14d"),
            "joined_unix == 0 must report 0d (not ~20817d): {}",
            err
        );
    }
}