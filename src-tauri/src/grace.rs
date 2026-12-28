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

//! Rust-authoritative in-memory auto-sign grace session and origin-bound
//! signing policy evaluator.
//!
//! Invariants:
//! - `GraceSession` lives strictly in process memory and is never persisted.
//! - Allowed opt-in durations are 0 (Always Prompt, default), 15, 30, or 60
//!   minutes. Legacy values (e.g. 240) are clamped to 60 minutes.
//! - System sleep / clock jumps (> 30s drift between monotonic `Instant` and
//!   wall-clock `SystemTime`) immediately invalidate the active grace session.
//! - Only verified first-party `https://iyou.me` and `https://*.iyou.me`
//!   origins may ever auto-approve routine requests during an active grace
//!   window. Localhost, IP literals, HTTP, and custom origins always prompt.
//! - High-risk actions (governance votes, credentials, high-risk Nostr kinds,
//!   sensitive challenge keywords, Level 0 Anchor) never auto-approve.

use serde::{Deserialize, Serialize};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::AppHandle;

/// Allowed opt-in signing grace durations in minutes.
pub const ALLOWED_GRACE_MINUTES: [u32; 4] = [0, 15, 30, 60];

/// Upper bound on signing grace window duration (60 minutes).
pub const MAX_GRACE_MINUTES: u32 = 60;

/// Maximum permitted drift between wall-clock elapsed time and monotonic
/// elapsed time before assuming system sleep or clock manipulation.
pub const MAX_CLOCK_DRIFT_SECS: u64 = 30;

/// Maximum offline challenge TTL permitted per SEC-004 (AUTH_FLOW_SPEC §18.3).
pub const MAX_OFFLINE_CHALLENGE_TTL_SECS: u64 = 300;

/// Nostr event kinds unconditionally eligible for routine auto-sign during an
/// active grace window from a trusted `https://*.iyou.me` origin.
///
/// - `1`: NIP-01 short text note
/// - `7`: NIP-25 reaction
/// - `20`: NIP-68 photo snap / picture post
/// - `22`: NIP-71 vertical short video / story
/// - `1063`: NIP-94 Blossom media metadata
/// - `30315`: NIP-38 ambient status pill
pub const ROUTINE_NOSTR_KINDS: &[i64] = &[1, 7, 20, 22, 1063, 30315];

/// Blossom BUD-02 / BUD-11 authorization event kind (`24242`).
/// Eligible for routine auto-sign ONLY when its `t` tag(s) strictly specify a
/// non-destructive action in `ROUTINE_BLOSSOM_AUTH_ACTIONS` and never `delete`.
pub const BLOSSOM_AUTH_NOSTR_KIND: i64 = 24242;

/// Non-destructive `t` tag actions permitted for auto-signing Blossom
/// `kind: 24242` authorization events during an active grace window from a
/// trusted `https://*.iyou.me` origin.
pub const ROUTINE_BLOSSOM_AUTH_ACTIONS: &[&str] = &["upload", "get", "list"];

/// Nostr event kinds that ALWAYS require explicit user confirmation.
pub const HIGH_RISK_NOSTR_KINDS: &[i64] = &[0, 1112, 1604, 1605, 9113, 9114, 24133, 30023];

/// Substrings in OIDC / raw sign challenges that force explicit confirmation.
pub const HIGH_RISK_CHALLENGE_KEYWORDS: &[&str] = &[
    "seed",
    "master",
    "anchor",
    "export",
    "rotate",
    "rotation",
    "burn",
    "backup",
    "vote",
    "ballot",
    "governance",
    "domain",
    "revoke",
    "escrow",
    "wipe",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlockMethod {
    Biometric,
    Passphrase,
    BiometricPlusPassphrase,
    SeedRecovery,
}

/// In-memory auto-sign grace session. Never serialized or written to disk.
#[derive(Debug, Clone)]
pub struct GraceSession {
    pub granted_at_mono: Instant,
    pub granted_at_unix: u64,
    pub expires_at_mono: Instant,
    pub expires_at_unix: u64,
    pub duration_minutes: u32,
    pub unlock_method: UnlockMethod,
    pub auto_sign_count: u32,
}

/// Normalize/clamp any configured grace window duration into the supported set
/// `{0, 15, 30, 60}` (clamping legacy values such as `240` down to `60`).
pub fn clamp_grace_minutes(minutes: u32) -> u32 {
    match minutes {
        0 => 0,
        1..=15 => 15,
        16..=30 => 30,
        _ => MAX_GRACE_MINUTES,
    }
}

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl GraceSession {
    /// Start a new in-memory grace session. Returns `None` when the clamped
    /// duration is 0 ("Always Prompt").
    pub fn start(duration_minutes: u32, unlock_method: UnlockMethod) -> Option<Self> {
        Self::start_at(duration_minutes, unlock_method, Instant::now(), current_unix_secs())
    }

    pub fn start_at(
        duration_minutes: u32,
        unlock_method: UnlockMethod,
        now_mono: Instant,
        now_unix: u64,
    ) -> Option<Self> {
        let clamped = clamp_grace_minutes(duration_minutes);
        if clamped == 0 {
            return None;
        }
        let secs = (clamped as u64) * 60;
        Some(Self {
            granted_at_mono: now_mono,
            granted_at_unix: now_unix,
            expires_at_mono: now_mono + Duration::from_secs(secs),
            expires_at_unix: now_unix.saturating_add(secs),
            duration_minutes: clamped,
            unlock_method,
            auto_sign_count: 0,
        })
    }

    /// Evaluate remaining validity in seconds at `(now_mono, now_unix)`.
    ///
    /// Returns `None` if expired OR if wall-clock vs monotonic drift exceeds
    /// `MAX_CLOCK_DRIFT_SECS` (indicating system sleep, hibernation, or clock
    /// tampering).
    pub fn remaining_secs_at(&self, now_mono: Instant, now_unix: u64) -> Option<u64> {
        let mono_elapsed = now_mono.saturating_duration_since(self.granted_at_mono).as_secs();

        // Detect backward wall-clock jump.
        if now_unix < self.granted_at_unix {
            if self.granted_at_unix - now_unix > MAX_CLOCK_DRIFT_SECS {
                return None;
            }
        } else {
            let wall_elapsed = now_unix - self.granted_at_unix;
            if wall_elapsed.abs_diff(mono_elapsed) > MAX_CLOCK_DRIFT_SECS {
                return None;
            }
        }

        if now_mono >= self.expires_at_mono || now_unix >= self.expires_at_unix {
            return None;
        }

        let rem_mono = self
            .expires_at_mono
            .saturating_duration_since(now_mono)
            .as_secs();
        let rem_unix = self.expires_at_unix.saturating_sub(now_unix);
        let rem = rem_mono.min(rem_unix);
        if rem == 0 {
            None
        } else {
            Some(rem)
        }
    }

    pub fn remaining_secs(&self) -> Option<u64> {
        self.remaining_secs_at(Instant::now(), current_unix_secs())
    }
}

/// Inspect the shared grace session slot, automatically pruning/invalidating it
/// if expired or if sleep/clock drift occurred.
pub fn active_grace_remaining_secs(slot: &Mutex<Option<GraceSession>>) -> Option<u64> {
    let mut guard = slot.lock().ok()?;
    let rem = guard.as_ref().and_then(|s| s.remaining_secs());
    if rem.is_none() {
        *guard = None;
    }
    rem
}

/// Inspect active grace session and return `(remaining_secs, expires_at_unix, auto_sign_count)`.
pub fn active_grace_snapshot(slot: &Mutex<Option<GraceSession>>) -> Option<(u64, u64, u32)> {
    let mut guard = slot.lock().ok()?;
    let rem = guard.as_ref().and_then(|s| s.remaining_secs());
    match (rem, guard.as_ref()) {
        (Some(r), Some(s)) => Some((r, s.expires_at_unix, s.auto_sign_count)),
        _ => {
            *guard = None;
            None
        }
    }
}

/// Immediately clear any active grace session.
pub fn clear_grace_session(slot: &Mutex<Option<GraceSession>>) {
    if let Ok(mut guard) = slot.lock() {
        *guard = None;
    }
}

/// Increment the in-memory auto-sign counter on the active grace session.
/// Returns `(auto_sign_count, remaining_secs)` if still active.
pub fn record_grace_auto_sign(slot: &Mutex<Option<GraceSession>>) -> Option<(u32, u64)> {
    let mut guard = slot.lock().ok()?;
    let rem = guard.as_ref().and_then(|s| s.remaining_secs());
    match (rem, guard.as_mut()) {
        (Some(r), Some(s)) => {
            s.auto_sign_count = s.auto_sign_count.saturating_add(1);
            Some((s.auto_sign_count, r))
        }
        _ => {
            *guard = None;
            None
        }
    }
}

/// Clamp or clear an active grace session when user preferences reduce the
/// configured grace duration (e.g., to `0` / Always Prompt, or to a shorter
/// window than currently remaining).
pub fn apply_preference_grace_limit(slot: &Mutex<Option<GraceSession>>, configured_minutes: u32) {
    let clamped = clamp_grace_minutes(configured_minutes);
    if clamped == 0 {
        clear_grace_session(slot);
        return;
    }
    if let Ok(mut guard) = slot.lock() {
        if let Some(session) = guard.as_mut() {
            let max_secs = (clamped as u64) * 60;
            let max_mono = session.granted_at_mono + Duration::from_secs(max_secs);
            let max_unix = session.granted_at_unix.saturating_add(max_secs);
            if session.expires_at_mono > max_mono {
                session.expires_at_mono = max_mono;
            }
            if session.expires_at_unix > max_unix {
                session.expires_at_unix = max_unix;
            }
            session.duration_minutes = session.duration_minutes.min(clamped);
            if session.remaining_secs().is_none() {
                *guard = None;
            }
        }
    }
}

fn is_valid_subdomain_prefix(prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    prefix.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// Strict first-party origin predicate for grace auto-sign eligibility.
///
/// Permits ONLY `https://iyou.me` and `https://<subdomain>.iyou.me` (with
/// optional default port `:443`). Strictly rejects HTTP, `localhost`,
/// `127.0.0.1`, `[::1]`, `tauri://`, arbitrary ports, paths, userinfo, and
/// user-configured `custom_origin` domains.
pub fn is_trusted_first_party_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let Some(authority) = lower.strip_prefix("https://") else {
        return false;
    };
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b' ' | b'\t' | b'\r' | b'\n' | b'[' | b']'))
    {
        return false;
    }
    let host = match authority.split_once(':') {
        Some((h, port)) => {
            if port != "443" {
                return false;
            }
            h
        }
        None => authority,
    };
    if host == "iyou.me" {
        return true;
    }
    if let Some(prefix) = host.strip_suffix(".iyou.me") {
        return is_valid_subdomain_prefix(prefix);
    }
    false
}

/// Typed classification of bridge signing actions for centralized policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningRequestKind<'a> {
    SignChallenge { challenge: &'a str },
    OfflineChallengeVerify { ttl_secs: u64 },
    NostrEvent { kind: i64, tags: &'a [Vec<String>] },
    SignHandleClaim,
    SignCredential,
    PolyCredentialRequest,
    OmniGovernanceBallot,
}

/// Extract NIP-01 `tags` from a JSON Nostr event for fail-closed policy evaluation.
///
/// Non-string entries inside a tag array are mapped to `""` rather than dropped
/// so malformed tags (e.g. `["t", 123]`) still present a `"t"` tag with an
/// invalid action value and fail closed during evaluation.
pub fn extract_nostr_event_tags(event: &serde_json::Value) -> Vec<Vec<String>> {
    let Some(arr) = event.get("tags").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|tag| {
            tag.as_array().map(|elems| {
                elems
                    .iter()
                    .map(|e| e.as_str().unwrap_or("").to_string())
                    .collect()
            })
        })
        .collect()
}

/// Returns true if any `t` tag (case-insensitive tag name) specifies `"delete"`.
pub fn has_blossom_delete_tag(tags: &[Vec<String>]) -> bool {
    tags.iter().any(|tag| {
        tag.first()
            .map(|k| k.eq_ignore_ascii_case("t"))
            .unwrap_or(false)
            && tag
                .get(1)
                .map(|v| v.trim().eq_ignore_ascii_case("delete"))
                .unwrap_or(false)
    })
}

/// Strict fail-closed validator for BUD-02 / BUD-11 Blossom `kind: 24242`
/// event tags eligible for grace auto-signing.
///
/// Requires:
/// - At least one `["t", <action>]` tag.
/// - Every `t` tag (case-insensitive tag name) uses exact lowercase `"t"` and
///   a value in `ROUTINE_BLOSSOM_AUTH_ACTIONS` (`"upload"`, `"get"`, `"list"`).
/// - Zero `delete`, empty, missing-value, or unknown `t` tags.
pub fn is_routine_blossom_auth_tags(tags: &[Vec<String>]) -> bool {
    let mut saw_routine_t = false;
    for tag in tags {
        let Some(key) = tag.first() else {
            continue;
        };
        if !key.eq_ignore_ascii_case("t") {
            continue;
        }
        if key != "t" {
            return false;
        }
        let Some(action) = tag.get(1) else {
            return false;
        };
        let action_lower = action.to_ascii_lowercase();
        if !ROUTINE_BLOSSOM_AUTH_ACTIONS.contains(&action_lower.as_str()) {
            return false;
        }
        saw_routine_t = true;
    }
    saw_routine_t
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    AutoApprove,
    RequireExplicitConfirmation { reason: &'static str },
    Deny { code: &'static str, reason: &'static str },
}

/// Returns true if the persona is air-gapped or otherwise prohibited from
/// external bridge signing (Level 0 Anchor, system-reserved, or Level >= 3).
pub fn is_persona_bridge_prohibited(profile: &crate::vault::Profile) -> bool {
    profile.is_anchor()
        || profile.level == 0
        || profile.derivation_index == 0
        || profile.is_system_reserved
        || profile.level >= 3
}

/// Returns true if an OIDC / raw signing challenge contains a high-risk keyword.
pub fn is_high_risk_challenge(challenge: &str) -> bool {
    let lower = challenge.to_ascii_lowercase();
    HIGH_RISK_CHALLENGE_KEYWORDS
        .iter()
        .any(|kw| lower.contains(kw))
}

/// Centralized, fail-closed signing policy evaluator (Rust single source of truth).
pub fn evaluate_signing_policy(
    enclave_locked: bool,
    grace_window_minutes: u32,
    grace_remaining_secs: Option<u64>,
    verified_origin: Option<&str>,
    target_profile: &crate::vault::Profile,
    request: &SigningRequestKind<'_>,
) -> PolicyDecision {
    evaluate_signing_policy_with_options(
        enclave_locked,
        grace_window_minutes,
        grace_remaining_secs,
        verified_origin,
        target_profile,
        request,
        false,
    )
}

/// Extended signing policy evaluator supporting `force_manual_approval`.
///
/// Any signing request that arrived while the enclave was locked MUST pass
/// `force_manual_approval = true` so `GraceSession::AutoApprove` is bypassed
/// unconditionally and the operator explicitly reviews the request in `WsSignPopup`.
pub fn evaluate_signing_policy_with_options(
    enclave_locked: bool,
    grace_window_minutes: u32,
    grace_remaining_secs: Option<u64>,
    verified_origin: Option<&str>,
    target_profile: &crate::vault::Profile,
    request: &SigningRequestKind<'_>,
    force_manual_approval: bool,
) -> PolicyDecision {
    // 1. Enclave lock invariant: fail closed immediately.
    if enclave_locked {
        return PolicyDecision::Deny {
            code: "ERR_ENCLAVE_LOCKED",
            reason: "Enclave is locked. Unlock iyou_home to authorize signing.",
        };
    }

    // 2. Persona tier air-gap invariant: only Level 1 and Level 2 personas may sign over bridge.
    if is_persona_bridge_prohibited(target_profile) {
        return PolicyDecision::Deny {
            code: "ERR_AIR_GAP_VIOLATION",
            reason: "ERR_AIR_GAP_VIOLATION: Persona tier is air-gapped from external bridge signing",
        };
    }

    // 3. Action risk classification: high-risk actions ALWAYS require explicit confirmation.
    match request {
        SigningRequestKind::OmniGovernanceBallot => {
            return PolicyDecision::RequireExplicitConfirmation {
                reason: "governance_vote",
            };
        }
        SigningRequestKind::SignCredential => {
            return PolicyDecision::RequireExplicitConfirmation {
                reason: "credential_issuance",
            };
        }
        SigningRequestKind::PolyCredentialRequest => {
            return PolicyDecision::RequireExplicitConfirmation {
                reason: "credential_presentation",
            };
        }
        SigningRequestKind::NostrEvent { kind, tags } => {
            if HIGH_RISK_NOSTR_KINDS.contains(kind) {
                return PolicyDecision::RequireExplicitConfirmation {
                    reason: "high_risk_nostr_kind",
                };
            }
            if *kind == BLOSSOM_AUTH_NOSTR_KIND {
                if !is_routine_blossom_auth_tags(tags) {
                    return PolicyDecision::RequireExplicitConfirmation {
                        reason: if has_blossom_delete_tag(tags) {
                            "high_risk_nostr_kind"
                        } else {
                            "non_routine_nostr_kind"
                        },
                    };
                }
            } else if !ROUTINE_NOSTR_KINDS.contains(kind) {
                return PolicyDecision::RequireExplicitConfirmation {
                    reason: "non_routine_nostr_kind",
                };
            }
        }
        SigningRequestKind::SignChallenge { challenge } => {
            if is_high_risk_challenge(challenge) {
                return PolicyDecision::RequireExplicitConfirmation {
                    reason: "high_risk_challenge",
                };
            }
        }
        SigningRequestKind::OfflineChallengeVerify { ttl_secs } => {
            if *ttl_secs > MAX_OFFLINE_CHALLENGE_TTL_SECS {
                return PolicyDecision::Deny {
                    code: "ERR_TTL_EXCEEDED",
                    reason: "Offline challenge TTL exceeds maximum 300s limit",
                };
            }
        }
        SigningRequestKind::SignHandleClaim => {}
    }

    // 4. Requests held while locked MUST ALWAYS require explicit operator review.
    if force_manual_approval {
        return PolicyDecision::RequireExplicitConfirmation {
            reason: "arrived_while_locked",
        };
    }

    // 5. Verified Origin check: only trusted first-party https://*.iyou.me origins may auto-sign.
    let origin_trusted = verified_origin
        .map(is_trusted_first_party_origin)
        .unwrap_or(false);
    if !origin_trusted {
        return PolicyDecision::RequireExplicitConfirmation {
            reason: "untrusted_origin",
        };
    }

    // 6. Opt-in grace preference and active in-memory session check.
    if clamp_grace_minutes(grace_window_minutes) == 0 {
        return PolicyDecision::RequireExplicitConfirmation {
            reason: "grace_disabled",
        };
    }

    match grace_remaining_secs {
        Some(rem) if rem > 0 => PolicyDecision::AutoApprove,
        _ => PolicyDecision::RequireExplicitConfirmation {
            reason: "grace_expired",
        },
    }
}

// ---------------------------------------------------------------------------
// macOS OS Sleep / Screen-Lock / Session-Resign Observer
// ---------------------------------------------------------------------------

static SLEEP_OBSERVER_APP: OnceLock<AppHandle> = OnceLock::new();

#[cfg(target_os = "macos")]
extern "C" {
    fn register_macos_sleep_observer(callback: extern "C" fn());
}

#[cfg(target_os = "macos")]
extern "C" fn on_macos_system_sleep() {
    if let Some(app) = SLEEP_OBSERVER_APP.get() {
        eprintln!("[iyou_home] System sleep / screen lock detected — locking enclave and clearing grace session");
        crate::lock_enclave_from_handle(app);
    }
}

/// Register native OS sleep / screen-lock / session-resign observers so the
/// in-memory `GraceSession` and root seed buffer are cleared immediately on
/// suspend or screen lock.
pub fn register_system_sleep_observer(app: AppHandle) {
    let _ = SLEEP_OBSERVER_APP.set(app);
    #[cfg(target_os = "macos")]
    unsafe {
        register_macos_sleep_observer(on_macos_system_sleep);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_profile(level: u8, derivation_index: u32, is_system_reserved: bool) -> crate::vault::Profile {
        crate::vault::Profile {
            profile_id: if level == 0 { "anchor" } else { "primary" }.to_string(),
            profile_name: "Test".to_string(),
            derivation_index,
            did: "did:key:z6MkTest".to_string(),
            credentials: vec![],
            nostr_pubkey_hex: "aa".repeat(32),
            level,
            is_system_reserved,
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
        }
    }

    #[test]
    fn test_clamp_grace_minutes() {
        assert_eq!(clamp_grace_minutes(0), 0);
        assert_eq!(clamp_grace_minutes(5), 15);
        assert_eq!(clamp_grace_minutes(15), 15);
        assert_eq!(clamp_grace_minutes(30), 30);
        assert_eq!(clamp_grace_minutes(45), 60);
        assert_eq!(clamp_grace_minutes(60), 60);
        assert_eq!(clamp_grace_minutes(240), 60);
        assert_eq!(clamp_grace_minutes(9999), 60);
    }

    #[test]
    fn test_grace_session_normal_expiry_and_sleep_drift_invalidation() {
        let t0_mono = Instant::now();
        let t0_unix = 1_750_000_000u64;

        // 0 minutes => None
        assert!(GraceSession::start_at(0, UnlockMethod::Biometric, t0_mono, t0_unix).is_none());

        // 15 minutes active session
        let session = GraceSession::start_at(15, UnlockMethod::Biometric, t0_mono, t0_unix)
            .expect("15m session should be created");
        assert_eq!(session.duration_minutes, 15);
        assert_eq!(session.remaining_secs_at(t0_mono + Duration::from_secs(60), t0_unix + 60), Some(840));

        // Expired after 15m
        assert_eq!(session.remaining_secs_at(t0_mono + Duration::from_secs(900), t0_unix + 900), None);

        // Sleep / clock jump detection: wall clock advanced by 120s while monotonic advanced by 5s (drift = 115s > 30s)
        assert_eq!(
            session.remaining_secs_at(t0_mono + Duration::from_secs(5), t0_unix + 120),
            None,
            "Forward wall-clock sleep jump must invalidate GraceSession"
        );

        // Backward wall-clock jump > 30s must invalidate GraceSession
        assert_eq!(
            session.remaining_secs_at(t0_mono + Duration::from_secs(5), t0_unix - 60),
            None,
            "Backward wall-clock jump must invalidate GraceSession"
        );

        // Minor NTP jitter (10s <= 30s) stays valid
        assert!(session
            .remaining_secs_at(t0_mono + Duration::from_secs(60), t0_unix + 70)
            .is_some());
    }

    #[test]
    fn test_is_trusted_first_party_origin() {
        assert!(is_trusted_first_party_origin("https://iyou.me"));
        assert!(is_trusted_first_party_origin("https://wun.iyou.me"));
        assert!(is_trusted_first_party_origin("https://chat.iyou.me"));
        assert!(is_trusted_first_party_origin("https://sub.poly.iyou.me"));
        assert!(is_trusted_first_party_origin("https://iyou.me:443"));

        // Strictly rejected origins
        assert!(!is_trusted_first_party_origin("http://iyou.me"));
        assert!(!is_trusted_first_party_origin("http://wun.iyou.me"));
        assert!(!is_trusted_first_party_origin("http://localhost:5173"));
        assert!(!is_trusted_first_party_origin("https://localhost:5173"));
        assert!(!is_trusted_first_party_origin("http://127.0.0.1:9001"));
        assert!(!is_trusted_first_party_origin("http://[::1]:9001"));
        assert!(!is_trusted_first_party_origin("https://custom.partner.org"));
        assert!(!is_trusted_first_party_origin("https://evil-iyou.me"));
        assert!(!is_trusted_first_party_origin("https://wun.iyou.me:8443"));
        assert!(!is_trusted_first_party_origin("https://iyou.me/path"));
        assert!(!is_trusted_first_party_origin("https://iyou.me@evil.com"));
        assert!(!is_trusted_first_party_origin("tauri://localhost"));
        assert!(!is_trusted_first_party_origin(""));
    }

    #[test]
    fn test_evaluate_signing_policy_matrix() {
        let l1 = test_profile(1, 1, false);
        let l2 = test_profile(2, 2, false);
        let l0 = test_profile(0, 0, true);
        let l3 = test_profile(3, 5, false);

        // Locked enclave always denies
        assert!(matches!(
            evaluate_signing_policy(
                true,
                15,
                Some(600),
                Some("https://wun.iyou.me"),
                &l1,
                &SigningRequestKind::NostrEvent { kind: 1, tags: &[] },
            ),
            PolicyDecision::Deny { code: "ERR_ENCLAVE_LOCKED", .. }
        ));

        // Anchor & Level 3 always deny with ERR_AIR_GAP_VIOLATION
        for bad in [&l0, &l3] {
            assert!(matches!(
                evaluate_signing_policy(
                    false,
                    15,
                    Some(600),
                    Some("https://wun.iyou.me"),
                    bad,
                    &SigningRequestKind::NostrEvent { kind: 1, tags: &[] },
                ),
                PolicyDecision::Deny { code: "ERR_AIR_GAP_VIOLATION", .. }
            ));
        }

        // Routine actions from trusted https://*.iyou.me auto-approve when grace active
        for routine in [
            SigningRequestKind::SignChallenge { challenge: "oidc-login-nonce-abc123" },
            SigningRequestKind::OfflineChallengeVerify { ttl_secs: 300 },
            SigningRequestKind::NostrEvent { kind: 1, tags: &[] },
            SigningRequestKind::NostrEvent { kind: 7, tags: &[] },
            SigningRequestKind::SignHandleClaim,
        ] {
            assert_eq!(
                evaluate_signing_policy(false, 15, Some(600), Some("https://wun.iyou.me"), &l1, &routine),
                PolicyDecision::AutoApprove,
                "Expected AutoApprove for {:?}",
                routine
            );
            assert_eq!(
                evaluate_signing_policy(false, 30, Some(600), Some("https://iyou.me"), &l2, &routine),
                PolicyDecision::AutoApprove,
                "Expected AutoApprove for L2 {:?}",
                routine
            );
        }

        // Non-first-party origins (localhost, custom_origin) ALWAYS require explicit confirmation
        for origin in ["http://localhost:5173", "http://127.0.0.1:8000", "https://custom.example.org"] {
            assert_eq!(
                evaluate_signing_policy(
                    false,
                    30,
                    Some(600),
                    Some(origin),
                    &l1,
                    &SigningRequestKind::NostrEvent { kind: 1, tags: &[] },
                ),
                PolicyDecision::RequireExplicitConfirmation { reason: "untrusted_origin" }
            );
        }

        // Governance votes (OMNI_SIGN_REQUEST & kind 1112 / 30023) ALWAYS require confirmation
        assert_eq!(
            evaluate_signing_policy(
                false,
                60,
                Some(3000),
                Some("https://poly.iyou.me"),
                &l1,
                &SigningRequestKind::OmniGovernanceBallot,
            ),
            PolicyDecision::RequireExplicitConfirmation { reason: "governance_vote" }
        );
        for high_kind in HIGH_RISK_NOSTR_KINDS {
            assert_eq!(
                evaluate_signing_policy(
                    false,
                    60,
                    Some(3000),
                    Some("https://wun.iyou.me"),
                    &l1,
                    &SigningRequestKind::NostrEvent { kind: *high_kind, tags: &[] },
                ),
                PolicyDecision::RequireExplicitConfirmation { reason: "high_risk_nostr_kind" }
            );
        }

        // Credentials & presentations ALWAYS require confirmation
        assert_eq!(
            evaluate_signing_policy(
                false,
                60,
                Some(3000),
                Some("https://poly.iyou.me"),
                &l1,
                &SigningRequestKind::SignCredential,
            ),
            PolicyDecision::RequireExplicitConfirmation { reason: "credential_issuance" }
        );
        assert_eq!(
            evaluate_signing_policy(
                false,
                60,
                Some(3000),
                Some("https://poly.iyou.me"),
                &l1,
                &SigningRequestKind::PolyCredentialRequest,
            ),
            PolicyDecision::RequireExplicitConfirmation { reason: "credential_presentation" }
        );

        // High-risk challenge keywords ALWAYS require confirmation
        for kw in HIGH_RISK_CHALLENGE_KEYWORDS {
            let chal = format!("authorize-{}-operation-xyz", kw);
            assert_eq!(
                evaluate_signing_policy(
                    false,
                    60,
                    Some(3000),
                    Some("https://iyou.me"),
                    &l1,
                    &SigningRequestKind::SignChallenge { challenge: &chal },
                ),
                PolicyDecision::RequireExplicitConfirmation { reason: "high_risk_challenge" },
                "Keyword '{}' must force explicit confirmation",
                kw
            );
        }

        // Grace disabled (0m) or expired forces confirmation
        assert_eq!(
            evaluate_signing_policy(
                false,
                0,
                Some(600),
                Some("https://wun.iyou.me"),
                &l1,
                &SigningRequestKind::NostrEvent { kind: 1, tags: &[] },
            ),
            PolicyDecision::RequireExplicitConfirmation { reason: "grace_disabled" }
        );
        assert_eq!(
            evaluate_signing_policy(
                false,
                15,
                None,
                Some("https://wun.iyou.me"),
                &l1,
                &SigningRequestKind::NostrEvent { kind: 1, tags: &[] },
            ),
            PolicyDecision::RequireExplicitConfirmation { reason: "grace_expired" }
        );
    }

    #[test]
    fn test_evaluate_signing_policy_routine_media_stories_and_blossom_auth() {
        let l1 = test_profile(1, 1, false);
        let l2 = test_profile(2, 2, false);
        let l0 = test_profile(0, 0, true);
        let l3 = test_profile(3, 5, false);

        let upload_tags = vec![
            vec!["t".to_string(), "upload".to_string()],
            vec!["x".to_string(), "ab".repeat(32)],
            vec!["expiration".to_string(), "1750000300".to_string()],
        ];
        let get_tags = vec![
            vec!["t".to_string(), "get".to_string()],
            vec!["x".to_string(), "cd".repeat(32)],
        ];
        let list_tags = vec![vec!["t".to_string(), "list".to_string()]];

        // 1. Active grace window + https://snap.iyou.me auto-approves kind 24242 (upload/get/list)
        //    and routine media/story kinds 20, 22, 1063, 30315 for L1 and L2 personas.
        for profile in [&l1, &l2] {
            for origin in ["https://snap.iyou.me", "https://draw.iyou.me", "https://file.iyou.me"] {
                for blossom_tags in [&upload_tags, &get_tags, &list_tags] {
                    assert_eq!(
                        evaluate_signing_policy(
                            false,
                            15,
                            Some(600),
                            Some(origin),
                            profile,
                            &SigningRequestKind::NostrEvent {
                                kind: 24242,
                                tags: blossom_tags,
                            },
                        ),
                        PolicyDecision::AutoApprove,
                        "Expected AutoApprove for kind 24242 tags {:?} from {}",
                        blossom_tags,
                        origin
                    );
                }

                for media_kind in [20, 22, 1063, 30315] {
                    assert_eq!(
                        evaluate_signing_policy(
                            false,
                            15,
                            Some(600),
                            Some(origin),
                            profile,
                            &SigningRequestKind::NostrEvent {
                                kind: media_kind,
                                tags: &[],
                            },
                        ),
                        PolicyDecision::AutoApprove,
                        "Expected AutoApprove for routine media/story kind {} from {}",
                        media_kind,
                        origin
                    );
                }
            }
        }

        // 2. Active grace window + https://snap.iyou.me MUST require explicit confirmation
        //    for kind 24242 with ["t", "delete"] (including mixed-case or tag-smuggling attempts).
        let delete_cases: Vec<Vec<Vec<String>>> = vec![
            vec![
                vec!["t".to_string(), "delete".to_string()],
                vec!["x".to_string(), "ab".repeat(32)],
            ],
            vec![vec!["t".to_string(), "DELETE".to_string()]],
            vec![
                vec!["t".to_string(), "upload".to_string()],
                vec!["t".to_string(), "delete".to_string()],
            ],
        ];
        for tags in &delete_cases {
            assert_eq!(
                evaluate_signing_policy(
                    false,
                    60,
                    Some(3000),
                    Some("https://snap.iyou.me"),
                    &l1,
                    &SigningRequestKind::NostrEvent { kind: 24242, tags },
                ),
                PolicyDecision::RequireExplicitConfirmation {
                    reason: "high_risk_nostr_kind",
                },
                "Blossom delete tags {:?} must never auto-sign",
                tags
            );
        }

        // 3. Kind 24242 with missing, empty, unknown, or non-canonical `t` tag MUST require confirmation.
        let invalid_t_cases: Vec<Vec<Vec<String>>> = vec![
            vec![],
            vec![vec!["x".to_string(), "ab".repeat(32)]],
            vec![vec!["t".to_string()]],
            vec![vec!["t".to_string(), "".to_string()]],
            vec![vec!["t".to_string(), "mirror".to_string()]],
            vec![vec!["t".to_string(), "unknown".to_string()]],
            vec![vec!["T".to_string(), "upload".to_string()]],
            vec![
                vec!["t".to_string(), "upload".to_string()],
                vec!["t".to_string(), "unknown".to_string()],
            ],
        ];
        for tags in &invalid_t_cases {
            assert_eq!(
                evaluate_signing_policy(
                    false,
                    60,
                    Some(3000),
                    Some("https://snap.iyou.me"),
                    &l1,
                    &SigningRequestKind::NostrEvent { kind: 24242, tags },
                ),
                PolicyDecision::RequireExplicitConfirmation {
                    reason: "non_routine_nostr_kind",
                },
                "Blossom non-routine/missing t tags {:?} must require explicit confirmation",
                tags
            );
        }

        // 4. Untrusted origins (https://evil.example, http://localhost:8034) ALWAYS require confirmation.
        for bad_origin in [
            Some("https://evil.example"),
            Some("http://localhost:8034"),
            None,
        ] {
            for req in [
                SigningRequestKind::NostrEvent { kind: 24242, tags: &upload_tags },
                SigningRequestKind::NostrEvent { kind: 20, tags: &[] },
                SigningRequestKind::NostrEvent { kind: 22, tags: &[] },
                SigningRequestKind::NostrEvent { kind: 1063, tags: &[] },
                SigningRequestKind::NostrEvent { kind: 30315, tags: &[] },
            ] {
                assert_eq!(
                    evaluate_signing_policy(false, 60, Some(3000), bad_origin, &l1, &req),
                    PolicyDecision::RequireExplicitConfirmation {
                        reason: "untrusted_origin",
                    },
                    "Untrusted origin {:?} must require confirmation for {:?}",
                    bad_origin,
                    req
                );
            }
        }

        // 5. Locked enclave always fails closed with ERR_ENCLAVE_LOCKED even for trusted snap origin.
        for req in [
            SigningRequestKind::NostrEvent { kind: 24242, tags: &upload_tags },
            SigningRequestKind::NostrEvent { kind: 20, tags: &[] },
            SigningRequestKind::NostrEvent { kind: 22, tags: &[] },
            SigningRequestKind::NostrEvent { kind: 1063, tags: &[] },
            SigningRequestKind::NostrEvent { kind: 30315, tags: &[] },
        ] {
            assert!(
                matches!(
                    evaluate_signing_policy(
                        true,
                        60,
                        Some(3000),
                        Some("https://snap.iyou.me"),
                        &l1,
                        &req,
                    ),
                    PolicyDecision::Deny {
                        code: "ERR_ENCLAVE_LOCKED",
                        ..
                    }
                ),
                "Locked enclave must fail closed for {:?}",
                req
            );
        }

        // 6. Level 0 Anchor and Level 3 personas remain air-gapped for media/Blossom kinds.
        for bad_profile in [&l0, &l3] {
            for req in [
                SigningRequestKind::NostrEvent { kind: 24242, tags: &upload_tags },
                SigningRequestKind::NostrEvent { kind: 20, tags: &[] },
            ] {
                assert!(matches!(
                    evaluate_signing_policy(
                        false,
                        60,
                        Some(3000),
                        Some("https://snap.iyou.me"),
                        bad_profile,
                        &req,
                    ),
                    PolicyDecision::Deny {
                        code: "ERR_AIR_GAP_VIOLATION",
                        ..
                    }
                ));
            }
        }

        // 7. JSON tag extraction fails closed on malformed non-string tag values.
        let malformed_event = serde_json::json!({
            "kind": 24242,
            "tags": [["t", 123], ["t", "upload"]]
        });
        let extracted = extract_nostr_event_tags(&malformed_event);
        assert_eq!(
            evaluate_signing_policy(
                false,
                60,
                Some(3000),
                Some("https://snap.iyou.me"),
                &l1,
                &SigningRequestKind::NostrEvent {
                    kind: 24242,
                    tags: &extracted,
                },
            ),
            PolicyDecision::RequireExplicitConfirmation {
                reason: "non_routine_nostr_kind",
            }
        );
    }
}
