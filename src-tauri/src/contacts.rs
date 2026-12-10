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

//! Contact Enclave — locally stored peer records for the Peer Trust &
//! Alias Lens.
//!
//! Deliberately separate from `VaultStore`: bridge alias queries load only
//! `contacts.json`, so un-scoped WebSocket callers can never reach root
//! seed or key material.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use tauri::{AppHandle, Manager};

use crate::vault;

/// Upper bound on keys per RESOLVE_PEER_ALIASES query (harvesting guard).
pub const MAX_RESOLVE_KEYS: usize = 256;

/// Default `display_name` for an auto-peered sponsor.
pub const SPONSOR_DEFAULT_LABEL: &str = "Sponsor / Inviter";

/// Role marker stamped on a sponsor contact created by invite redemption.
///
/// The trust *tier* is `Level0_5` ("Trusted Alliance") — a sponsor introduced
/// the invitee but is not yet an Inner-Circle peer, and must be able to earn
/// that later. `badge` records the provenance ("Sponsor") separately so the
/// UI can distinguish *how* the edge was established without inventing a fourth
/// trust tier.
pub const SPONSOR_BADGE: &str = "Sponsor";

// ---------- Schema ----------

/// Peer trust tier. Wire/storage values are the variant names verbatim:
/// "Level0", "Level0_5", "Level1".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustLevel {
    #[serde(alias = "level0", alias = "Level0")]
    Level0,
    #[serde(alias = "level0_5", alias = "level0.5", alias = "Level0_5", alias = "Level0.5")]
    Level0_5,
    #[serde(alias = "level1", alias = "Level1")]
    Level1,
}

impl Default for TrustLevel {
    fn default() -> Self {
        TrustLevel::Level1
    }
}

impl TrustLevel {
    /// Canonical RFC-007 §2 / §7 Trust Circle badge string.
    pub fn badge(&self) -> &'static str {
        match self {
            TrustLevel::Level0 => "Inner Circle · 0",
            TrustLevel::Level0_5 => "Trusted Alliance · 0.5",
            TrustLevel::Level1 => "Peer · 1",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerContact {
    /// Canonical identity: primary DID or 64-hex Nostr pubkey.
    pub peer_id: String,
    pub display_name: String,
    #[serde(default)]
    pub trust_level: TrustLevel,
    /// Bound Level 2 sock DIDs, burner nostr hex keys, external handles.
    #[serde(default)]
    pub disclosed_aliases: Vec<String>,
    /// Optional raw signed VC / presentation backing the introduction.
    #[serde(default)]
    pub attestation_receipt: Option<String>,
    /// How this edge came to exist, e.g. `"Sponsor"` when auto-peered from an
    /// invite redemption. `None` for a manually added contact, where
    /// `trust_level` is the only provenance. Independent of the trust tier:
    /// deriving provenance from the tier would conflate "who introduced you"
    /// with "how much you trust them".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge: Option<String>,
    /// True once the relationship is reciprocal. Invite auto-peering sets this
    /// because the sponsor is guaranteed to already hold the invitee's DID in
    /// its own graph — the edge is one-sided only in the sense that the
    /// invitee's acknowledgement has not yet been sent.
    #[serde(default)]
    pub is_mutual: bool,
    /// True when the local user has explicitly blocked/muted this contact.
    /// Projected over `:9001` `RESOLVE_PEER_ALIASES` (alongside `revoked_at`)
    /// so Trust Lens satellites can fold or mute content per RFC-007 §7.6.
    #[serde(default)]
    pub is_blocked: bool,
    #[serde(default)]
    pub revoked_at: Option<i64>,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ContactStore {
    pub contacts: Vec<PeerContact>,
}

// ---------- Normalization ----------

/// Normalize an identity token for storage and lookup. Trims whitespace;
/// lowercases ONLY pure 64-char hex tokens (Nostr x-only keys are case
/// insensitive). DID identifiers use case-sensitive base58/multibase and
/// must be matched verbatim — never blanket-lowercased.
pub fn normalize_key(token: &str) -> String {
    let t = token.trim();
    if t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit()) {
        t.to_ascii_lowercase()
    } else {
        t.to_string()
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------- Persistence ----------

fn get_contacts_path(app: &AppHandle) -> PathBuf {
    let mut path = app
        .path()
        .app_local_data_dir()
        .unwrap_or_else(|_| PathBuf::from("."));
    path.push("contacts.json");
    path
}

pub fn load_contact_store(app: &AppHandle) -> Result<ContactStore, String> {
    load_contact_store_from_path(&get_contacts_path(app))
}

/// Missing file is a normal first-run state: empty store. A corrupt file is
/// quarantined to `contacts.json.corrupt_<ts>.bak` and surfaced as an error
/// — never silently regenerated.
pub fn load_contact_store_from_path(path: &Path) -> Result<ContactStore, String> {
    if !path.exists() {
        return Ok(ContactStore::default());
    }

    let raw = fs::read(path).map_err(|e| format!("Failed to read contacts: {}", e))?;

    let parse_err = |detail: String| -> String {
        match vault::quarantine_corrupt_vault(path) {
            Ok(backup) => format!(
                "Contacts corrupt (quarantined to {}): {}",
                backup.display(),
                detail
            ),
            Err(q) => format!("Contacts corrupt (quarantine failed: {}): {}", q, detail),
        }
    };

    let text = match String::from_utf8(raw) {
        Ok(t) => t,
        Err(_) => return Err(parse_err("File is not valid UTF-8".to_string())),
    };

    serde_json::from_str::<ContactStore>(&text)
        .map_err(|e| parse_err(format!("Failed to parse contacts: {}", e)))
}

pub fn save_contact_store(app: &AppHandle, store: &ContactStore) -> Result<(), String> {
    save_contact_store_to_path(&get_contacts_path(app), store)
}

pub fn save_contact_store_to_path(path: &Path, store: &ContactStore) -> Result<(), String> {
    let json =
        serde_json::to_string(store).map_err(|e| format!("Serialization error: {}", e))?;
    vault::atomic_write_bytes(path, json.as_bytes())
}

// ---------- Mutation helpers ----------

/// Validate + upsert a contact by `peer_id`. Preserves `created_at` of an
/// existing record, stamps `updated_at`, normalizes ids/aliases and removes
/// duplicate aliases. Returns the stored record.
pub fn upsert_contact(
    store: &mut ContactStore,
    mut contact: PeerContact,
) -> Result<PeerContact, String> {
    contact.peer_id = normalize_key(&contact.peer_id);
    if contact.peer_id.is_empty() {
        return Err("peer_id must not be empty".to_string());
    }
    if contact.display_name.trim().is_empty() {
        return Err("display_name must not be empty".to_string());
    }

    // Normalize + dedupe aliases while preserving disclosure order.
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut aliases = Vec::with_capacity(contact.disclosed_aliases.len());
    for alias in contact.disclosed_aliases.drain(..) {
        let normalized = normalize_key(&alias);
        if !normalized.is_empty() && seen.insert(normalized.clone()) {
            aliases.push(normalized);
        }
    }
    // The canonical id itself should never appear as its own alias.
    aliases.retain(|a| a != &contact.peer_id);
    contact.disclosed_aliases = aliases;

    let now = unix_now();
    if let Some(existing) = store
        .contacts
        .iter_mut()
        .find(|c| c.peer_id == contact.peer_id)
    {
        contact.created_at = existing.created_at;
        contact.updated_at = now;
        *existing = contact.clone();
    } else {
        contact.created_at = now;
        contact.updated_at = now;
        store.contacts.push(contact.clone());
    }

    Ok(contact)
}

/// Delete a contact by canonical `peer_id`. Errors when absent so callers
/// can distinguish a no-op from success.
pub fn remove_contact(store: &mut ContactStore, peer_id: &str) -> Result<(), String> {
    let pid = normalize_key(peer_id);
    let before = store.contacts.len();
    store.contacts.retain(|c| c.peer_id != pid);
    if store.contacts.len() == before {
        return Err(format!("Contact '{}' not found", pid));
    }
    Ok(())
}

/// Revoke a contact attestation locally, marking `revoked_at` timestamp and
/// immediately severing reciprocal trust (OMNI-ENCLAVE-SPEC-V1 §2.3).
pub fn revoke_contact_attestation(
    store: &mut ContactStore,
    peer_id: &str,
) -> Result<PeerContact, String> {
    let pid = normalize_key(peer_id);
    let now = unix_now();
    let contact = store
        .contacts
        .iter_mut()
        .find(|c| c.peer_id == pid || c.disclosed_aliases.contains(&pid))
        .ok_or_else(|| format!("Contact '{}' not found", pid))?;

    contact.revoked_at = Some(now);
    contact.is_mutual = false;
    contact.updated_at = now;
    Ok(contact.clone())
}

/// Ingest a Nostr Kind 9113 revocation event and apply it to matching contacts.
/// Matches against receipt ID (`e` tag or content) or peer DID/pubkey (`p` tag).
pub fn ingest_kind_9113_revocation(
    store: &mut ContactStore,
    event: &serde_json::Value,
) -> Result<Option<PeerContact>, String> {
    let author_pubkey = event.get("pubkey").and_then(|v| v.as_str()).unwrap_or("");
    let mut target_receipt = None;
    let mut target_peer = None;

    if let Some(tags) = event.get("tags").and_then(|v| v.as_array()) {
        for tag in tags {
            if let Some(arr) = tag.as_array() {
                if arr.len() >= 2 {
                    let tag_name = arr[0].as_str().unwrap_or("");
                    let val = arr[1].as_str().unwrap_or("");
                    if tag_name == "e" || tag_name == "receipt" {
                        target_receipt = Some(val.to_string());
                    } else if tag_name == "p" || tag_name == "did" {
                        target_peer = Some(val.to_string());
                    }
                }
            }
        }
    }

    let now = unix_now();
    for contact in store.contacts.iter_mut() {
        let matches_receipt = target_receipt.as_deref().is_some()
            && contact.attestation_receipt.as_deref() == target_receipt.as_deref();
        let matches_peer = target_peer.as_deref().is_some()
            && (contact.peer_id == target_peer.as_deref().unwrap()
                || contact.disclosed_aliases.iter().any(|a| a == target_peer.as_deref().unwrap()));
        let matches_author = !author_pubkey.is_empty() && contact.peer_id.contains(author_pubkey);

        if matches_receipt || matches_peer || (target_receipt.is_none() && target_peer.is_none() && matches_author) {
            contact.revoked_at = Some(now);
            contact.is_mutual = false;
            contact.updated_at = now;
            return Ok(Some(contact.clone()));
        }
    }

    Ok(None)
}

// ---------- Sponsor Auto-Peering (RFC-002 invite redemption) ----------

/// Reject anything that is not a `did:key:z…` Ed25519 DID.
///
/// Strict on purpose. This value is written into `contacts.json` on the
/// strength of a redemption event alone, and the alias lens matches `peer_id`
/// verbatim — an unvalidated string here would let a malformed or hostile
/// identifier become a permanent, silently-trusted local record. We delegate
/// the full parse to `invites::did_to_verifying_key`, so the DID grammar has
/// exactly one authority in the crate (a base58btc `did:key` carrying the
/// Ed25519 `0xed01` multicodec and a parseable key).
pub fn validate_sponsor_did(sponsor_did: &str) -> Result<String, String> {
    let trimmed = sponsor_did.trim();
    if trimmed.is_empty() {
        return Err("sponsor_did must not be empty".to_string());
    }
    if !trimmed.starts_with("did:key:") {
        return Err(format!(
            "sponsor_did must be a did:key URI (got '{}')",
            trimmed
        ));
    }
    crate::invites::did_to_verifying_key(trimmed).map_err(|e| {
        format!("sponsor_did is not a valid Ed25519 did:key ({}): {}", trimmed, e)
    })?;
    Ok(trimmed.to_string())
}

/// Record `sponsor_did` as the invitee's first local contact.
///
/// The invite token *is* the Web-of-Trust edge: its `issuer_did` is a
/// cryptographic statement by the sponsor that they vouched for the invitee.
/// Rather than requiring the invitee to manually re-enter the inviter's DID —
/// or standing up a server-side relational store to model "who invited whom" —
/// redemption writes that edge straight into `contacts.json`, which is the
/// only place the relationship needs to exist.
///
/// **Idempotent, and deliberately non-destructive.** A second redemption (the
/// same invite presented twice, or a second invite from the same sponsor) is a
/// no-op on every user-owned field: the existing `display_name`, trust tier,
/// aliases, receipt, and `created_at` are all preserved. A bootstrap must never
/// clobber a petname the invitee chose by hand or a trust tier they set
/// deliberately; only genuinely-absent provenance (`badge`) is filled in.
/// `updated_at` still advances so the write is observable.
///
/// Returns the stored record.
pub fn bootstrap_sponsor_contact_in_store(
    store: &mut ContactStore,
    sponsor_did: &str,
    label: Option<String>,
) -> Result<PeerContact, String> {
    let peer_id = validate_sponsor_did(sponsor_did)?;
    let now = unix_now();

    // Already known: backfill provenance only, preserving everything the
    // invitee (or a prior `upsert_contact`) has since set.
    if let Some(existing) = store
        .contacts
        .iter_mut()
        .find(|c| c.peer_id == peer_id)
    {
        if existing.badge.is_none() {
            existing.badge = Some(SPONSOR_BADGE.to_string());
        }
        if !existing.is_mutual {
            existing.is_mutual = true;
        }
        let stored = existing.clone();
        existing.updated_at = now;
        let mut result = stored;
        result.updated_at = now;
        return Ok(result);
    }

    let display_name = label
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .unwrap_or_else(|| SPONSOR_DEFAULT_LABEL.to_string());

    let contact = PeerContact {
        peer_id,
        display_name,
        trust_level: TrustLevel::Level0_5,
        disclosed_aliases: Vec::new(),
        attestation_receipt: None,
        badge: Some(SPONSOR_BADGE.to_string()),
        is_mutual: true,
        is_blocked: false,
        revoked_at: None,
        created_at: now,
        updated_at: now,
    };
    store.contacts.push(contact.clone());
    Ok(contact)
}

/// Load → bootstrap → save, atomically persisting the sponsor edge.
pub fn bootstrap_sponsor_contact(
    app: &AppHandle,
    sponsor_did: &str,
    label: Option<String>,
) -> Result<PeerContact, String> {
    // Validate *before* touching disk so a malformed DID can never partially
    // mutate the store.
    let peer_id = validate_sponsor_did(sponsor_did)?;
    let mut store = load_contact_store(app)?;
    let stored = bootstrap_sponsor_contact_in_store(&mut store, &peer_id, label)?;
    save_contact_store(app, &store)?;
    Ok(stored)
}

// ---------- Alias Resolution Engine ----------

/// Privacy-safe minimal projection returned to bridge / IPC consumers
/// (RFC-007 §7.3). Strictly carries `nickname`, `trust_level`, `badge`, and
/// `is_blocked` — never `peer_id`, alias lists, receipts, or timestamps.
#[derive(Debug, Clone, Serialize)]
pub struct ResolvedPeer {
    pub nickname: String,
    pub trust_level: TrustLevel,
    pub badge: &'static str,
    pub is_blocked: bool,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct AliasResolution {
    /// Queried key → minimal public projection.
    pub matches: BTreeMap<String, ResolvedPeer>,
    /// Queried keys with no local contact hit (echoed verbatim, trimmed).
    pub unknown: Vec<String>,
}

/// Exact-match lookup against `peer_id ∪ disclosed_aliases`. Pure function;
/// no IO, trivially unit-testable.
pub fn resolve_peer_aliases_in_store(
    store: &ContactStore,
    queries: &[String],
) -> AliasResolution {
    let mut index: HashMap<String, usize> = HashMap::new();
    for (i, contact) in store.contacts.iter().enumerate() {
        index
            .entry(normalize_key(&contact.peer_id))
            .or_insert(i);
        for alias in &contact.disclosed_aliases {
            index.entry(normalize_key(alias)).or_insert(i);
        }
    }

    let mut out = AliasResolution::default();
    for query in queries {
        let key = normalize_key(query);
        match index.get(&key) {
            Some(&i) => {
                let contact = &store.contacts[i];
                out.matches.insert(
                    key,
                    ResolvedPeer {
                        nickname: contact.display_name.clone(),
                        trust_level: contact.trust_level,
                        badge: contact.trust_level.badge(),
                        is_blocked: contact.is_blocked || contact.revoked_at.is_some(),
                    },
                );
            }
            None => out.unknown.push(key),
        }
    }
    out
}

/// Canonical wire frame for both the WebSocket bridge and Tauri IPC.
pub fn resolution_json(store: &ContactStore, queries: &[String]) -> serde_json::Value {
    let resolution = resolve_peer_aliases_in_store(store, queries);
    serde_json::json!({
        "type": "peer_aliases_resolved",
        "matches": resolution.matches,
        "unknown": resolution.unknown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env::temp_dir;

    fn alice() -> PeerContact {
        PeerContact {
            peer_id: "did:key:z6MkAliceMain".to_string(),
            display_name: "Alice".to_string(),
            trust_level: TrustLevel::Level0,
            disclosed_aliases: vec![
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                "did:key:z6MkAliceSock".to_string(),
                "@alice:example.org".to_string(),
            ],
            attestation_receipt: None,
            badge: None,
            is_mutual: false,
            is_blocked: false,
            revoked_at: None,
            created_at: 1000,
            updated_at: 1000,
        }
    }

    fn bob() -> PeerContact {
        PeerContact {
            peer_id: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
                .to_string(),
            display_name: "Bob".to_string(),
            trust_level: TrustLevel::Level0_5,
            disclosed_aliases: vec![],
            attestation_receipt: None,
            badge: None,
            is_mutual: false,
            is_blocked: false,
            revoked_at: None,
            created_at: 2000,
            updated_at: 2000,
        }
    }

    /// A real, well-formed Ed25519 `did:key` (the deterministic test identity
    /// from the vault derivation path, index 1 = L1 public persona).
    fn valid_sponsor_did() -> String {
        crate::vault::derive_deterministic_keypair(&[0x5e; 32], 1).did
    }

    #[test]
    fn test_trust_level_badges_and_defaults() {
        assert_eq!(TrustLevel::default(), TrustLevel::Level1);
        assert_eq!(TrustLevel::Level0.badge(), "Inner Circle · 0");
        assert_eq!(TrustLevel::Level0_5.badge(), "Trusted Alliance · 0.5");
        assert_eq!(TrustLevel::Level1.badge(), "Peer · 1");

        // Wire values are variant names verbatim per RFC-007 / trust_lens.js contract.
        assert_eq!(serde_json::to_value(TrustLevel::Level0).unwrap(), "Level0");
        assert_eq!(serde_json::to_value(TrustLevel::Level0_5).unwrap(), "Level0_5");
        assert_eq!(serde_json::to_value(TrustLevel::Level1).unwrap(), "Level1");
    }

    #[test]
    fn test_alias_resolution_matches_primary_and_disclosed() {
        let store = ContactStore {
            contacts: vec![alice(), bob()],
        };

        let resolution = resolve_peer_aliases_in_store(
            &store,
            &[
                "did:key:z6MkAliceMain".to_string(),
                // Disclosed alias (hex form, mixed case) resolves too.
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                "did:key:z6MkAliceSock".to_string(),
                "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_string(),
            ],
        );

        assert_eq!(resolution.matches.len(), 4);
        assert!(resolution.unknown.is_empty());

        let via_alias = resolution
            .matches
            .get("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .expect("Disclosed hex alias should resolve");
        assert_eq!(via_alias.nickname, "Alice");
        assert_eq!(via_alias.trust_level, TrustLevel::Level0);
        assert_eq!(via_alias.badge, "Inner Circle · 0");
        assert!(!via_alias.is_blocked);

        let bob_hit = resolution.matches.values().find(|p| p.nickname == "Bob");
        assert_eq!(bob_hit.map(|p| p.badge), Some("Trusted Alliance · 0.5"));
        assert_eq!(bob_hit.map(|p| p.is_blocked), Some(false));
    }

    #[test]
    fn test_resolution_normalizes_hex_case_and_reports_unknown() {
        let store = ContactStore { contacts: vec![bob()] };

        let resolution = resolve_peer_aliases_in_store(
            &store,
            &[
                // Hex queries are case-insensitive.
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbBBBB".to_string(),
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string(),
            ],
        );

        assert_eq!(resolution.matches.len(), 1);
        assert!(resolution.matches.contains_key(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        ));
        assert_eq!(resolution.unknown.len(), 1);

        // DID identifiers are case-sensitive: a case-mangled DID must NOT match.
        let mangled = resolve_peer_aliases_in_store(
            &store,
            &["did:key:Z6MKALICEMAIN".to_string()],
        );
        assert!(mangled.matches.is_empty());
        assert_eq!(mangled.unknown.len(), 1);

        // Wire frame shape check.
        let frame = resolution_json(&store, &[
            "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_string(),
        ]);
        assert_eq!(frame["type"], "peer_aliases_resolved");
        assert_eq!(frame["matches"].as_object().unwrap().len(), 1);
        let entry = frame["matches"]
            .get("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
            .unwrap();
        assert_eq!(entry["nickname"], "Bob");
        assert_eq!(entry["trust_level"], "Level0_5");
        assert_eq!(entry["badge"], "Trusted Alliance · 0.5");
        assert_eq!(entry["is_blocked"], false);
        // Minimal projection (RFC-007 §7.3): strictly 4 keys, no internal fields leak.
        assert_eq!(entry.as_object().unwrap().len(), 4);
        assert!(entry.get("peer_id").is_none());
        assert!(entry.get("disclosed_aliases").is_none());
        assert!(frame.get("contacts").is_none());
    }

    #[test]
    fn test_resolution_projects_is_blocked_and_never_leaks_unqueried_aliases() {
        let mut blocked_alice = alice();
        blocked_alice.is_blocked = true;
        let mut revoked_bob = bob();
        revoked_bob.revoked_at = Some(1_700_000_000);

        let store = ContactStore {
            contacts: vec![blocked_alice, revoked_bob],
        };

        // Query only one disclosed alias of Alice and Bob's primary key.
        let frame = resolution_json(
            &store,
            &[
                "did:key:z6MkAliceSock".to_string(),
                "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_string(),
            ],
        );

        let matches = frame["matches"].as_object().unwrap();
        assert_eq!(matches.len(), 2);
        // Unqueried aliases of Alice must never appear in the response.
        assert!(!matches.contains_key("did:key:z6MkAliceMain"));
        assert!(!matches.contains_key("@alice:example.org"));

        let alice_entry = &matches["did:key:z6MkAliceSock"];
        assert_eq!(alice_entry["nickname"], "Alice");
        assert_eq!(alice_entry["trust_level"], "Level0");
        assert_eq!(alice_entry["badge"], "Inner Circle · 0");
        assert_eq!(alice_entry["is_blocked"], true);
        assert_eq!(alice_entry.as_object().unwrap().len(), 4);

        let bob_entry =
            &matches["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"];
        assert_eq!(bob_entry["nickname"], "Bob");
        assert_eq!(bob_entry["trust_level"], "Level0_5");
        assert_eq!(bob_entry["badge"], "Trusted Alliance · 0.5");
        assert_eq!(bob_entry["is_blocked"], true);
        assert_eq!(bob_entry.as_object().unwrap().len(), 4);
    }

    #[test]
    fn test_contact_round_trip_persistence() {
        let dir = temp_dir();
        let path = dir.join(format!(
            "test_contacts_roundtrip_{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);

        // Missing file → empty store, no error.
        let fresh = load_contact_store_from_path(&path).expect("Missing store loads empty");
        assert!(fresh.contacts.is_empty());

        let store = ContactStore {
            contacts: vec![alice(), bob()],
        };
        save_contact_store_to_path(&path, &store).expect("Should save contacts");

        let loaded = load_contact_store_from_path(&path).expect("Should reload contacts");
        assert_eq!(loaded.contacts.len(), 2);
        assert_eq!(loaded.contacts[0].peer_id, alice().peer_id);
        assert_eq!(loaded.contacts[0].disclosed_aliases.len(), 3);
        assert_eq!(loaded.contacts[1].trust_level, TrustLevel::Level0_5);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_upsert_preserves_created_at_and_dedupes_aliases() {
        let mut store = ContactStore { contacts: vec![alice()] };
        let original_created = store.contacts[0].created_at;

        let mut updated = alice();
        updated.display_name = "Alice Prime".to_string();
        updated.trust_level = TrustLevel::Level1;
        // Duplicates, whitespace padding, self-reference, and empties all collapse.
        updated.disclosed_aliases = vec![
            "  did:key:z6MkAliceSock  ".to_string(),
            "did:key:z6MkAliceSock".to_string(),
            "did:key:z6MkNewSock".to_string(),
            "did:key:z6MkAliceMain".to_string(),
            "   ".to_string(),
        ];

        let stored = upsert_contact(&mut store, updated).expect("Upsert should succeed");
        assert_eq!(store.contacts.len(), 1, "Upsert must replace, not append");
        assert_eq!(stored.display_name, "Alice Prime");
        assert_eq!(stored.trust_level, TrustLevel::Level1);
        assert_eq!(stored.created_at, original_created, "created_at preserved");
        assert!(stored.updated_at >= stored.created_at);
        assert_eq!(
            stored.disclosed_aliases,
            vec!["did:key:z6MkAliceSock".to_string(), "did:key:z6MkNewSock".to_string()]
        );

        assert!(upsert_contact(&mut store, alice_with_empty_id()).is_err());
        assert!(upsert_contact(&mut store, alice_with_blank_name()).is_err());
    }

    fn alice_with_empty_id() -> PeerContact {
        let mut c = alice();
        c.peer_id = "   ".to_string();
        c
    }

    fn alice_with_blank_name() -> PeerContact {
        let mut c = alice();
        c.display_name = "  ".to_string();
        c
    }

    #[test]
    fn test_remove_contact_errors_on_missing() {
        // Seed through the real write path so peer_id is normalized
        // exactly as it would be in production.
        let mut store = ContactStore::default();
        upsert_contact(&mut store, bob()).expect("Seed contact");

        remove_contact(&mut store, "did:key:zUnknown").expect_err("Missing contact must error");
        assert_eq!(store.contacts.len(), 1);

        remove_contact(&mut store, &bob().peer_id).expect("Existing contact should delete");
        assert!(store.contacts.is_empty());
    }

    // ---------- Sponsor auto-peering ----------

    #[test]
    fn test_bootstrap_sponsor_creates_a_valid_contact_entry() {
        let mut store = ContactStore::default();
        let sponsor = valid_sponsor_did();

        let stored = bootstrap_sponsor_contact_in_store(&mut store, &sponsor, None)
            .expect("A well-formed sponsor DID must be accepted");

        // The spec's default label and the full sponsor provenance.
        assert_eq!(stored.peer_id, sponsor);
        assert_eq!(stored.display_name, SPONSOR_DEFAULT_LABEL);
        assert_eq!(stored.trust_level, TrustLevel::Level0_5);
        assert_eq!(stored.badge.as_deref(), Some(SPONSOR_BADGE));
        assert!(stored.is_mutual, "an auto-peered sponsor is reciprocal");
        // Timestamps stamped from the clock, not left at zero.
        assert!(stored.created_at > 0, "created_at must be stamped");
        assert_eq!(stored.updated_at, stored.created_at);
        // Nothing else is invented.
        assert!(stored.disclosed_aliases.is_empty());
        assert!(stored.attestation_receipt.is_none());

        // Exactly one record, and it is discoverable through the alias lens.
        assert_eq!(store.contacts.len(), 1);
        let resolved =
            resolve_peer_aliases_in_store(&store, &[sponsor.clone()]);
        assert_eq!(resolved.matches.len(), 1);
        let hit = resolved.matches.get(&sponsor).expect("sponsor resolves");
        assert_eq!(hit.nickname, SPONSOR_DEFAULT_LABEL);
        assert_eq!(hit.trust_level, TrustLevel::Level0_5);
        assert_eq!(hit.badge, "Trusted Alliance · 0.5");
        assert!(!hit.is_blocked);

        // An explicit label wins over the default.
        let mut named = ContactStore::default();
        let labeled = bootstrap_sponsor_contact_in_store(
            &mut named,
            &sponsor,
            Some("Campus Admin".to_string()),
        )
        .expect("labelled bootstrap");
        assert_eq!(labeled.display_name, "Campus Admin");
        // ...but a blank or whitespace-only label falls back rather than
        // producing an unnamed contact that `upsert_contact` would reject.
        let mut blank = ContactStore::default();
        let fallback = bootstrap_sponsor_contact_in_store(&mut blank, &sponsor, Some("   ".to_string()))
            .expect("blank label falls back");
        assert_eq!(fallback.display_name, SPONSOR_DEFAULT_LABEL);
    }

    #[test]
    fn test_bootstrap_sponsor_is_idempotent_and_preserves_custom_nickname() {
        let mut store = ContactStore::default();
        let sponsor = valid_sponsor_did();

        bootstrap_sponsor_contact_in_store(&mut store, &sponsor, None).expect("first bootstrap");
        let original_created = store.contacts[0].created_at;

        // The invitee renames the sponsor and promotes them by hand, replacing
        // the bootstrap record wholesale (as a manual edit would).
        let mut renamed = store
            .contacts
            .iter()
            .find(|c| c.peer_id == sponsor)
            .expect("sponsor present")
            .clone();
        renamed.display_name = "Dr. Vasquez".to_string();
        renamed.trust_level = TrustLevel::Level0;
        renamed.disclosed_aliases = vec!["did:key:z6MkVasquezSock".to_string()];
        upsert_contact(&mut store, renamed).expect("manual rename");

        // Re-bootstrapping (second invite redemption, or a retried write)
        // must not clobber any of that.
        let again = bootstrap_sponsor_contact_in_store(
            &mut store,
            &sponsor,
            Some("Should Not Apply".to_string()),
        )
        .expect("second bootstrap is a no-op");

        assert_eq!(store.contacts.len(), 1, "must never append a duplicate");
        assert_eq!(again.display_name, "Dr. Vasquez", "custom nickname preserved");
        assert_eq!(again.trust_level, TrustLevel::Level0, "manual trust tier preserved");
        assert_eq!(
            again.disclosed_aliases,
            vec!["did:key:z6MkVasquezSock".to_string()],
            "manually added aliases preserved"
        );
        assert_eq!(again.created_at, original_created, "created_at preserved");
        // Provenance is backfilled because the manual upsert cleared it.
        assert_eq!(again.badge.as_deref(), Some(SPONSOR_BADGE));
        assert!(again.is_mutual);
        // The store on disk holds the same preserved record.
        assert_eq!(store.contacts[0].display_name, "Dr. Vasquez");

        // A third call is equally inert, and never overwrites the badge either.
        let third = bootstrap_sponsor_contact_in_store(&mut store, &sponsor, None)
            .expect("third bootstrap is a no-op");
        assert_eq!(third.display_name, "Dr. Vasquez");
        assert_eq!(third.badge.as_deref(), Some(SPONSOR_BADGE));
        assert_eq!(store.contacts.len(), 1);
    }

    #[test]
    fn test_bootstrap_sponsor_stamps_level0_5_trust() {
        let mut store = ContactStore::default();
        let sponsor = valid_sponsor_did();

        let stored =
            bootstrap_sponsor_contact_in_store(&mut store, &sponsor, None).expect("bootstrap");

        // "Trusted Alliance" — not Inner Circle. A sponsor vouched for the
        // invitee; that is a weaker claim than chosen trust, and the tier must
        // be able to move up later.
        assert_eq!(stored.trust_level, TrustLevel::Level0_5);
        assert_ne!(stored.trust_level, TrustLevel::Level0);
        assert_eq!(stored.trust_level.badge(), "Trusted Alliance · 0.5");

        // The wire/storage value is the variant name verbatim.
        let json = serde_json::to_value(&stored).expect("serialize");
        assert_eq!(json["trust_level"], "Level0_5");
        assert_eq!(json["badge"], SPONSOR_BADGE);
        assert_eq!(json["is_mutual"], true);
        assert_eq!(json["display_name"], SPONSOR_DEFAULT_LABEL);
    }

    #[test]
    fn test_bootstrap_sponsor_rejects_malformed_dids_without_mutating_the_store() {
        let sponsor = valid_sponsor_did();

        // Rejected: wrong scheme, wrong key type, truncated, empty, non-base58.
        for bad in [
            "not-a-did",
            "did:web:example.org",
            "",
            "   ",
            "did:key:",
            "did:key:z6MkTooShort",
            "did:key:zzzz!!!not-base58!!!",
            // secp256k1 did:key (0xe7 0x01) — the invite chain is Ed25519-only.
            "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCJvUV4h8z55xBGaSsfpQZXCr7E1of3MdSxDhkmS3goGgC1aL51WyxQDCkB5dW4c8nRSLnEWkVJTFvpAqh2Vs4z8xw",
        ] {
            let mut store = ContactStore::default();
            let err = bootstrap_sponsor_contact_in_store(&mut store, bad, None)
                .expect_err("malformed sponsor DID must be rejected");
            assert!(
                err.contains("sponsor_did"),
                "error should name the field for '{}': {}",
                bad,
                err
            );
            assert!(
                store.contacts.is_empty(),
                "rejected bootstrap must not write a record for '{}'",
                bad
            );
        }

        // A valid DID is still accepted after all those rejections — the
        // validator is not left in a poisoned state.
        let mut store = ContactStore::default();
        assert!(bootstrap_sponsor_contact_in_store(&mut store, &sponsor, None).is_ok());
        assert_eq!(store.contacts.len(), 1);

        // Surrounding whitespace is trimmed, and the trimmed form is stored
        // so a padded caller cannot create a second, distinct record.
        let mut padded = ContactStore::default();
        let trimmed = bootstrap_sponsor_contact_in_store(
            &mut padded,
            &format!("  {}  ", sponsor),
            None,
        )
        .expect("whitespace-padded DID is normalized");
        assert_eq!(trimmed.peer_id, sponsor);
        bootstrap_sponsor_contact_in_store(&mut padded, &sponsor, None).expect("idempotent");
        assert_eq!(padded.contacts.len(), 1, "padding must not fork the record");
    }

    #[test]
    fn test_bootstrap_sponsor_persists_and_preserves_other_contacts() {
        let dir = temp_dir();
        let path = dir.join(format!("test_contacts_sponsor_{}.json", std::process::id()));
        let _ = fs::remove_file(&path);
        let sponsor = valid_sponsor_did();

        // A pre-existing contact must survive the sponsor write.
        let mut store = ContactStore::default();
        upsert_contact(&mut store, alice()).expect("seed alice");
        save_contact_store_to_path(&path, &store).expect("seed save");

        let mut loaded = load_contact_store_from_path(&path).expect("reload");
        bootstrap_sponsor_contact_in_store(&mut loaded, &sponsor, Some("Inviter".into()))
            .expect("bootstrap");
        save_contact_store_to_path(&path, &loaded).expect("save");

        let reloaded = load_contact_store_from_path(&path).expect("reload after save");
        assert_eq!(reloaded.contacts.len(), 2);
        assert_eq!(reloaded.contacts[0].peer_id, alice().peer_id);

        let found = reloaded
            .contacts
            .iter()
            .find(|c| c.peer_id == sponsor)
            .expect("sponsor persisted");
        assert_eq!(found.display_name, "Inviter");
        assert_eq!(found.trust_level, TrustLevel::Level0_5);
        assert_eq!(found.badge.as_deref(), Some(SPONSOR_BADGE));
        assert!(found.is_mutual);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_legacy_contacts_json_without_new_fields_still_parses() {
        // Older `contacts.json` files have no `badge` / `is_mutual` keys. The
        // `#[serde(default)]` on both must make them deserialize as
        // "no provenance, not mutual" rather than failing and quarantining a
        // user's whole contact book.
        let dir = temp_dir();
        let path = dir.join(format!("test_contacts_legacy_{}.json", std::process::id()));
        let legacy = r#"{
          "contacts": [
            {
              "peer_id": "did:key:z6MkLegacyPeer",
              "display_name": "Legacy",
              "trust_level": "Level1",
              "disclosed_aliases": ["@legacy:example.org"],
              "created_at": 42,
              "updated_at": 42
            }
          ]
        }"#;
        fs::write(&path, legacy).expect("write legacy store");

        let store = load_contact_store_from_path(&path).expect("legacy store must parse");
        assert_eq!(store.contacts.len(), 1);
        assert_eq!(store.contacts[0].display_name, "Legacy");
        assert_eq!(store.contacts[0].badge, None);
        assert!(!store.contacts[0].is_mutual);
        assert!(path.exists(), "a parseable legacy file must not be quarantined");

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_corrupt_contacts_quarantines_and_errors() {
        let dir = temp_dir();
        let path = dir.join(format!(
            "test_contacts_corrupt_{}.json",
            std::process::id()
        ));
        let garbage: &[u8] = &[0x00, 0xFF, 0xDE, 0xAD];
        fs::write(&path, garbage).expect("Should write garbage");

        let err = load_contact_store_from_path(&path)
            .err()
            .expect("Corrupt store must fail");
        assert!(err.contains("Contacts corrupt"), "Got: {}", err);
        assert!(err.contains("quarantined"), "Got: {}", err);

        assert!(!path.exists(), "Original corrupt file must be renamed away");

        let backups = vault::existing_corrupt_backups(&dir, path.file_name().unwrap().to_str().unwrap());
        assert!(!backups.is_empty(), "Quarantine backup must exist");
        for backup in backups {
            let _ = fs::remove_file(backup);
        }
    }
}
