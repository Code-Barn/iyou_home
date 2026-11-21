# iyou_home v0.3.0 Architecture & Enclave Lock Hardening Specification

**Status:** Implemented & Verified  
**Canonical Benchmarks:** `SOVEREIGN_ENCLAVE_CORE_SPEC.md` (`OMNI-ENCLAVE-SPEC-V1`) & `ENCLAVE_VISUAL_LANGUAGE_SPEC.md` (`OMNI-ENCLAVE-UI-V1`)  
**Brand Compliance:** Strictly all-lowercase `iyou`, `iyou_`, `iyou.me` across all code, identifiers, comments, and UI strings.

---

## 1. Executive Summary

`iyou_home` v0.3.0 elevates the desktop application from a sprawling multi-tab admin panel into a consolidated, hardened Sovereign Cockpit. This release achieves strict parity with the mobile sovereign enclaves (`iyou_mobile_swift` and `iyou_mobile_kotlin`), establishes a fail-closed Rust cryptographic gate for all signing operations, enforces anti-coercion unlocking policies, introduces a zero-secret cold-boot persona cache, and consolidates the primary workstation interface into three core tabs.

```
+---------------------------------------------------------------------------------------------------+
|  iyou_home v0.3.0   ·   [🟢 Enclave Active (15m grace) | 🔒 Lock]   ·   [🚀 Update]   [✍ Dispatch]   [👤 L1 did:key...]  |
+---------------------------------------------------------------------------------------------------+
|  [🛡️ Enclave]                     |  [🔑 Vault & Security]              |  [🖥️ Node Services]           |
|  - Project Zero Hero              |  - Companion Device Pairing (Top)   |  - Sovereignty Health HUD     |
|  - Persona Matrix (L0-L4)         |  - Anti-Coercion Security Posture   |  - Sovereign Footprint Matrix |
|  - Contact Enclave                |  - Family Delegation                |  - Daemons & Sync Engine      |
|  - Sovereign Credentials          |  - Sovereign Backup & Disaster Rec. |  - Media Vault (Blossom)      |
|                                   |  - Appearance (Daylight / Obsidian) |  - Community & Audit Hub      |
+---------------------------------------------------------------------------------------------------+
```

---

## 2. Part A: Backend Cryptographic & Enclave Lock Hardening

### 2.1 Default-Locked Startup & Atomic Enclave State
- **State Definition (`src-tauri/src/lib.rs`):**
  - `enclave_locked: Arc<AtomicBool>`
  - `secure_seed_buffer: Arc<Mutex<Option<Zeroizing<[u8; 32]>>>>`
  - `last_unlocked_at: Arc<Mutex<Option<u64>>>`
- **Boot Posture:** Whenever a ready vault exists on disk, `enclave_locked` initializes to `true`. Keys remain sealed on disk and in-memory seed buffers are strictly `None`. Greenfield vaults initialize in an unsealed state solely to complete the interactive onboarding and seed generation ceremony.
- **Fail-Closed Locking (`enclave_lock`):** Zeroizes and drops the in-memory `secure_seed_buffer`, sets `enclave_locked = true`, and emits `enclave-locked` to the frontend.

### 2.2 Anti-Coercion Unlock Modes & Verification Flow
Three anti-coercion unlock policies are supported:
1. `biometric_only`: Requires biometric Touch ID / Windows Hello or WebAuthn PRF.
2. `passphrase_only`: Anti-coercion mode protecting against passive facial capture or forced physical biometric contact. OS biometrics are strictly disabled and blocked on the lock screen.
3. `biometric_plus_passphrase`: True two-factor authentication requiring successful biometric verification before PIN or passphrase entry is permitted.

### 2.3 Local Gate Cryptographic Envelope (`src-tauri/src/local_gate_crypto.rs`)
To protect against cold-storage offline brute-force attacks, the local gate wraps vault root material in a canonical `v2` authenticated envelope:
- **KDF:** Argon2id (`m_cost = 65536` KiB / 64 MiB, `t_cost = 3`, `p_cost = 1`).
- **Key Expansion:** HKDF-SHA256 (`info = b"iyou-mobile/local-gate/v1"`, `salt = salt_bytes`).
- **Authenticated Encryption:** AES-256-GCM (`aad = format!("iyou-gate/v2/{}", mode)`).
- **Format:**
  ```json
  {
    "ver": 2,
    "kdf": "argon2id",
    "m_cost": 65536,
    "t_cost": 3,
    "p_cost": 1,
    "salt_b64": "...",
    "iv_b64": "...",
    "ciphertext_b64": "..."
  }
  ```
- **Backward Compatibility:** Seamless fallback to `v1` envelopes and legacy plaintext/base64 records during startup migration.

### 2.4 Cold-Boot Public Persona Cache (`persona_cache.json`)
- **Location:** `{app_data}/persona_cache.json` (`0600` permissions on Unix).
- **Contents:** Public descriptors (`profile_id`, `name`, `level`, `derivation_index`, `did`, `nostr_pubkey_hex`, `is_dependent_leaf`, `active`). Contains zero private keys or seed material.
- **Enclave Gate Bypass:** When `enclave_locked == true`, `list_profiles` and `get_active_profile` read from `persona_cache.json`, enabling rich UI rendering and contact resolution without unsealing the master seed.

### 2.5 Bridge & IPC Fail-Closed Gate
- **SigBridge (`:9001` in `src-tauri/src/bridge.rs`):** Mutating frames (`SIGN_EVENT`, `NIP44_ENCRYPT`, `NIP44_DECRYPT`, `OFFLINE_CHALLENGE_VERIFY`) fail closed before popup rendering with `ERR_ENCLAVE_LOCKED` whenever the enclave is locked.
- **Read-Only Surface:** Blossom blob GET (`:9002`), Nostr feed read (`:9003`), protocol capability probes, and `RESOLVE_PEER_ALIASES` remain operational while locked.
- **Tauri IPC:** `reveal_master_seed`, `create_vault_backup`, `pair_begin`, `pair_seal_seed_for_device`, and `generate_disclosure_card` return `ERR_ENCLAVE_LOCKED` immediately if invoked while locked.

### 2.6 Project Zero Air-Gap & Revocation Propagation
- **Level 0 Air-Gap Invariant:** `generate_disclosure_card` returns `ERR_ANCHOR_AIRGAPPED` if a Level 0.5 card discloses the Level 0 Anchor DID or attempts to sign with Level 0 keys.
- **Nostr Kind 9113 Revocation:** Ingests Kind 9113 attestations from the relay mesh, verifies Ed25519 signatures from the issuing authority, marks `revoked_at: Some(timestamp)` in `contacts.json`, and emits `contact://revoked`.
- **Dependent Leaf Attestation:** `PairingManifestPersona` explicitly carries `is_dependent_leaf: bool` to enforce custodial boundaries on paired companion devices.

---

## 3. Part B: Frontend Cockpit Consolidation & UI Polish

### 3.1 Three Core Primary Tabs
Primary navigation is consolidated into three cohesive tabs:
1. `🛡️ Enclave`:
   - Project Zero hero banner with quick actions (`📷 Scan QR`, `🪪 My Contact QR`, `📱 Pair Phone`).
   - Persona Matrix: Visual tier hierarchy (L0 Anchor, L1 Public, L2 Burner, L3 Collapsed Roles, L4 Collapsed Businesses).
   - Contact Enclave: Verified sovereign peers with trust badges and attestation statuses.
   - Sovereign Credentials / Trust Assets: Verified credentials repository and selective disclosure engine.
2. `🔑 Vault & Security`:
   - Mobile Device Pairing promoted to the top of the view.
   - Anti-Coercion Security Posture selector with high-contrast `EnclaveSegmentedPill`.
   - Family Delegation & Guardian Recovery.
   - Disaster Recovery & Encrypted Sovereign Backup (`.iyoubackup`).
   - Simple Mode toggle (streamlined view for non-technical users).
   - Appearance toggle (`Daylight` slate workstation default vs `Obsidian Dark` `#0B0F19`).
   - Developer Mode toggle.
3. `🖥️ Node Services`:
   - Sovereignty Health HUD (collapsed by default into an ambient status indicator).
   - Sovereign Footprint Matrix & Satellite Ledger state.
   - Background Daemons (`SigBridge`, `Blossom`, `Nostr`, `Chat`) & Peer Sync Engine.
   - Media Vault (Blossom blob explorer).
   - Community & Audit Hub (incorporating Civic Governance, Invites & Airlock Vetting, and Node Administration).
   - Developer Tools (Sovereign Signer and Local XMPP Loopback Harness).

### 3.2 Global Header Refinements
- **Wordmark:** `iyou_home` brand lockup and version badge (`v0.2.3 · Enclave Active`).
- **Lock Posture Pulse:** Center pulse indicator with Emerald/Amber dot and grace timer (`Enclave Active (15m grace)` vs `Enclave Locked`).
- **Instant Lock:** One-click `🔒 Lock` button immediately zeroizes in-memory secrets.
- **Actions:** Update Vetting pill (`🚀 Update Available`), Quick Dispatch trigger (`✍ Dispatch`), and Active Persona pill with monospace DID representation (`font-mono`).

---

## 4. Verification & Regression Metrics

- **Vitest (Frontend):** 25 test files passed, 254 unit tests passed, 0 failed.
- **Cargo (Rust Backend):** 236 unit tests passed, 0 failed.
- **TypeScript:** Strict typecheck (`tsc --noEmit`) clean, 0 errors.
- **Production Build:** Vite bundle built in 5.48s, producing optimized assets in `dist/`.
- **Data Continuity:** All 38 existing Tauri IPC commands and background daemons (`:9001`, `:9002`, `:9003`, `:5222`) preserved without regression.
