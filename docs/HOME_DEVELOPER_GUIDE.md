# Developer Guide — iyou_home

`iyou_home` is the desktop sovereign identity enclave and Personal Data Store (PDS) for the `iyou` ecosystem (`iyou.me`). Built on **Tauri v2**, **Rust (`src-tauri/`)**, **`libs/did_rust`**, and **React 19 + TypeScript (`src/`)**, it keeps all cryptographic key custody, signing, local storage, and satellite bridging strictly under user control on explicit dual-loopback (`127.0.0.1` + `[::1]`).

- **Operational & IPC Registry:** [`AGENT.md`](../AGENT.md)
- **RFC Specifications (`RFC-001`–`RFC-006`):** [`docs/specs/`](specs/)
- **Canonical Ecosystem Specs:** [`docs/ecosystem_shared/SOVEREIGN_ENCLAVE_CORE_SPEC.md`](ecosystem_shared/SOVEREIGN_ENCLAVE_CORE_SPEC.md) (`OMNI-ENCLAVE-SPEC-V1`), [`docs/ecosystem_shared/ENCLAVE_VISUAL_LANGUAGE_SPEC.md`](ecosystem_shared/ENCLAVE_VISUAL_LANGUAGE_SPEC.md) (`OMNI-ENCLAVE-UI-V1`), [`docs/ecosystem_shared/SECURITY_HARDENING.md`](ecosystem_shared/SECURITY_HARDENING.md), and [`docs/ecosystem_shared/DEVELOPER_TRANSLATION_MANUAL.md`](ecosystem_shared/DEVELOPER_TRANSLATION_MANUAL.md)
- **End-User / Beta Onboarding:** [`docs/BETA_TESTER_GUIDE.md`](BETA_TESTER_GUIDE.md)

---

## 1. Quick Start & Verification Gates

### 1.1 Prerequisites
- **Rust & Cargo:** `>= 1.78.0`
- **Node.js & npm:** `>= 20.x`
- **Tauri v2 CLI & native toolchain:** macOS Xcode CLT, Linux WebKitGTK / GTK3, or Windows MSVC + WebView2

### 1.2 Local Development
```bash
# Install frontend dependencies (includes jsqr for desktop QR image decoding)
npm install

# Launch Tauri v2 desktop application with live reload
npm run tauri dev
```

### 1.3 Verification Commands
```bash
# 1. Rust backend unit & integration tests (323 tests)
cargo test --manifest-path src-tauri/Cargo.toml

# 2. TypeScript type checking
npx tsc --noEmit

# 3. Frontend unit & integration tests (359 tests across 39 files)
npx vitest run --testTimeout=15000

# 4. Production frontend bundle
npm run build
```

---

## 2. Architecture Overview

### 2.1 Codebase Layout

```text
iyou_home/
├── libs/did_rust/               # Shared W3C did:key, JCS, and Ed25519 verification primitives
├── src-tauri/                   # Rust Tauri v2 core (fail-closed enclave & local daemons)
│   └── src/
│       ├── lib.rs               # Tauri command registry, tray lifecycle, enclave lock state
│       ├── vault.rs             # Hierarchical key derivation, dependents, graduation, leaf import
│       ├── grace.rs             # Rust-authoritative GraceSession, origin policy, macOS sleep observer
│       ├── biometrics.rs        # Native biometric verification bridge (fail-closed off macOS)
│       ├── biometrics_macos.m   # macOS LocalAuthentication (LAContext) with password failover
│       ├── local_gate_crypto.rs # Argon2id + AES-256-GCM Local Gate v2 authenticated envelope
│       ├── bridge.rs            # WSS Signature Bridge (:9001), Host/Origin checks, BRIDGE_HELLO, push frames
│       ├── blossom.rs           # Local BUD-01 SHA-256 media store (:9002), NIP-98/BUD-01 write auth
│       ├── nostr_relay.rs       # Local SQLite NIP-01 relay (:9003) & own-author self-healing mirror
│       ├── prosody.rs           # Local XMPP-over-WS daemon (:5222) with OMEMO signaling
│       ├── certs.rs             # SEC-002 LocalCaManager, LiveTlsState hot-reload, OTA bundle verifier
│       ├── network.rs           # SOCKS5 / Tor outbound federation dispatcher (loopback always exempt)
│       ├── file_share.rs        # Encrypted file/folder share: IYOUFILE v1 + IYOUFILE_CHUNKED_V2 streaming
│       ├── tray.rs              # System tray + native app menu (incl. Encrypted Share quick action)
│       ├── pairing.rs           # X25519 pairing frames, PairingManifestV2, ManifestSyncEnvelope
│       ├── pairing_transport.rs # Dual-path (Path R / Path S) delta sync & kind:30078 manifest publisher
│       ├── contacts.rs          # Peer contact petname SSOT & trust tiers
│       ├── invites.rs           # RFC-002 capability tokens, genesis standing & rolling quotas
│       ├── moderation.rs        # RFC-003 satellite admin bans, severing & audit ledger
│       ├── compliance.rs        # RFC-004 neutral age gate & append-only disclaimer audit
│       ├── family_enclave.rs    # RFC-005 2-of-3 Shamir edge child pods & graduation transit
│       └── updater.rs           # Minisign-verified tauri-plugin-updater vetting & rollback staging
└── src/                         # React 19 + TypeScript UI (OMNI-ENCLAVE-UI-V1)
    ├── App.tsx                  # Boot lifecycle, resettable inactivity timer, 3-tab cockpit, lock gate
    ├── App.css                  # Obsidian Slate + Daylight Workstation CSS custom properties
    ├── context/SimpleModeContext.tsx
    ├── lib/                     # Types, appLock helpers, authBridge, externalLauncher, chatAddress
    └── components/
        ├── GlobalStatusBar.tsx  # Push-driven posture bar (enclave://status-changed, local grace tick)
        ├── QuickDispatchModal.tsx
        ├── KeysManager.tsx      # Vault & Security 3-Column Collapsible Pillar Deck + Factory Wipe
        ├── DependentsManager.tsx# Stewarded dependents, inline revocation & Stage 3 Graduation modal
        ├── ServiceSwitchPanel.tsx # 3 consolidated sub-tabs: Services & Sync, Media & Audit, Invites & Admin
        ├── onboarding/          # FirstRunGateway (create / .iyoubackup / seed / leaf bundle), NeutralAgeGate
        ├── enclave/             # ProjectZero, PersonaMatrix, ContactList, MyContactQrModal, ScanQrModal, DisclosureModal
        ├── invites/             # InviteManager, IssueInviteModal
        ├── admin/               # AdminPanel, BanModal
        ├── updater/             # UpdateVettingModal, WhatsNewBanner
        └── ui/                  # EnclaveSegmentedPill, InfoTooltip
```

### 2.2 Three-Tab Sovereign Cockpit & Sticky Two-Row Shell

`App.tsx` wraps the navigation chrome inside `<header className="sticky-nav-shell">`:

1. **Row 1 — Global Posture Bar (`.global-status-bar`):**
   - **Left:** `iyou` Triskelion logo, lowercase `iyou_home` wordmark, and `v{appVersion}` pill.
   - **Center:** Push-driven lock posture indicator (`enclave://status-changed`; zero 10s polling) showing `Enclave Active` / `Safe Active` (with local minute countdown while `grace_expires_at_unix` is active) or clickable `Enclave Locked · Unlock`, plus instant `Lock`.
   - **Right:** `Simple` / `Tech` toggle, `Dark` / `Light` theme toggle, optional `Update` badge, `Dispatch` button, and active persona pill (`<label> · @<handle>`).
2. **Row 2 — Segmented Navigation (`.tabs-nav-bar`):**
   - **🛡️ Enclave (`ProjectZero` + `TrustAssets`):** 5-tier Persona Matrix (`L0`–`L4`), Contact Enclave (`My Contact Card` QR, `Scan / Add Contact` with `jsqr` image decoding, `Issue Card`), and Sovereign Credentials (`TrustAssets`).
   - **🔑 Vault & Security (`KeysManager`):** 3-Column Collapsible Pillar Deck:
     - *Pillar 1 — Family & Companion Devices:* `DevicePairing`, `DependentsManager` (with Stage 3 Graduation ceremony & inline revocation), **Import Leaf Provisioning Bundle**, and collapsible `RFC-005` Shamir Edge Child Pods (`FamilyEnclave`).
     - *Pillar 2 — Enclave Security & Access:* App Lock, resettable-timeout inactivity auto-lock, Anti-Coercion Unlock Mode (`biometric_only`, `passphrase_only`, `biometric_plus_passphrase`), Rust-authoritative Signing Grace Window (`0 | 15 | 30 | 60m`), hardened Master Root Seed reveal, and Active Web Sessions kill-switch.
     - *Pillar 3 — Redundancy, Storage & Updates:* `.iyoubackup` export/restore, `tauri-plugin-updater` vetting + binary rollback, and Danger Zone **Factory Wipe Vault** (leaves vault `Uninitialized` and returns cleanly to `FirstRunGateway`).
   - **🖥️ Node Services (`ServiceSwitchPanel`):** 3 consolidated intent-based sub-views:
     - `⚙️ Services & Sync`: Collapsible `SovereigntyStatusPanel`, `SovereignFootprint`, daemon switchboard (`:9001`, `:9002`, `:9003`, `:5222`), SigBridge TLS CA / OTA refresh controls, Sync to Home, and **Own-Author Relay Mirror**.
     - `🗄️ Media & Audit`: `BlossomBrowser` + collapsible `GovernanceAuditor`.
     - `📨 Invites & Admin`: `InviteManager` + collapsible `AdminPanel`.
   - *(Optional `🛠️ Developer Tools` tab gated by the footer Developer Mode toggle: raw `SovereignSigner` and Local XMPP Loopback Harness `:5222`.)*

---

## 3. Security & Cryptographic Posture

### 3.1 Hierarchical Deterministic Derivation (`src-tauri/src/vault.rs`)

All standard keys derive deterministically from a 32-byte master root seed stored in `vault.json`. **Raw private key bytes never cross the Tauri IPC boundary into JavaScript.**

- **Ed25519 (W3C `did:key`):** `SHA-256(root_seed || LE32(index))`
- **secp256k1 (Nostr NIP-01 / BIP-340 Schnorr):** `SHA-256("secp256k1-nostr" || root_seed || LE32(index))`

| Tier | Entity | Index / Namespace | Security & Exposure Posture |
|---|---|---|---|
| **Level 0** | **Master Root Anchor** (`anchor`) | `index: 0`, `is_system_reserved: true` | **Strict Air-Gap.** Excluded from Port `9001` signing, `sign_event_in_vault_for_profile`, `collect_mirrorable_nostr_pubkeys`, `MyContactQrModal`, `DisclosureModal`, `PairingManifestV2`, handle editing (`ERR_AIR_GAP_VIOLATION`), and deletion. |
| **Level 1** | **Primary Public Persona** (`primary`) | `index: 1` (advances on rotation; supports imported leaf keys post-graduation) | Default active signer for OIDC challenges, Nostr notes/polls, W3C VCs, `BRIDGE_HELLO` attestation, and `iyou` satellites. Supports `@handle` + `<handle>@iyou.me` `nip05`. |
| **Level 2+** | **Disposable / Contextual Burners** | `index: 2+` | Cryptographically isolated from L0/L1. Dynamically created/deleted; supports `@handle`, bidirectional mobile sync, and own-author relay mirroring. |
| **Level 3** | **Accredited Roles** (`vault.roles`) | Decoupled role index | Organization-scoped delegated roles; excluded from personal bridge signing and own-author relay mirror. |
| **Level 4** | **Commerce Entities** (`vault.businesses`) | Decoupled business index | Jurisdiction, operating currency, and merchant endpoints; segregated from personal signing tiers. |
| **Dependents** | **Supervised Child Identities** (`vault.dependents`) | `m/iyou/dependent/<index>` | Monotonic domain-separated derivation, leaf-only provisioning bundles, Stage 3 sovereign graduation at age 18+. |

### 3.2 Vault Lifecycle, Factory Wipe & Mobile-First Onboarding (`RFC-001`)

| Canonical State | `get_vault_status` IPC | `seed_backup_confirmed` | Behavior |
|---|---|---|---|
| `Uninitialized` | `"Uninitialized"` | n/a | `FirstRunGateway` renders; zero daemons bind. Offers **Create Sovereign Identity** or **I Already Have an Identity** (`.iyoubackup` from `iyou_mobile` / Master Seed / Dependent or Graduated Leaf Bundle). |
| `Provisioning` | `"Ready"` | `false` | Seed ceremony (`FirstRunGateway` / `FirstRunSeedGate`) completes before daemons start. |
| `Ready` | `"Ready"` | `true` | `start_ready_services` spawns SigBridge (`:9001`), auto-start daemons, `PairingMesh`, and `AuthorMirror`. |
| `Quarantined` | `"Corrupt"` | n/a | Corrupt vault moved aside to `vault.json.corrupt_<ts>.bak`; terminal recovery screen (never auto-regenerated). |

**Factory Wipe (`wipe_and_regenerate_vault`):** Requires an unlocked enclave (`ERR_ENCLAVE_LOCKED` when locked), zeroizes in-memory secrets/grace, stops `AuthorMirror`, deletes `vault.json`, `contacts.json`, `paired_devices.json`, `pairing.json`, and `persona_cache.json`, resets lock/onboarding flags while preserving theme & Simple Mode, emits `vault://wiped` + `profile://changed` (`null`), and leaves the vault `Uninitialized` so `App.tsx` routes directly back to `FirstRunGateway`.

### 3.3 Rust-Authoritative Lock Gate, `GraceSession` & Push Events (`SEC-005`)

- **Backend State (`src-tauri/src/lib.rs`, `src-tauri/src/grace.rs`):** `enclave_locked: Arc<AtomicBool>`, `secure_seed_buffer: Arc<Mutex<Option<Zeroizing<[u8; 32]>>>>`, `grace_session: Arc<Mutex<Option<GraceSession>>>`, and single-use Rust biometric proofs (native `LAContext` invoked directly in Rust—never a spoofable frontend boolean; empty PIN hash always fails closed).
- **`GraceSession` Policy (`0 | 15 | 30 | 60m`, default `0`):** Stored strictly in memory with monotonic `Instant` + wall-clock `SystemTime` drift detection (`> 30s` drift invalidates immediately). Cleared on manual lock, inactivity timeout, preference reduction, app exit (`RunEvent::Exit`), and macOS sleep/screen-lock/session-resign notifications (`NSWorkspaceWillSleepNotification`, `NSWorkspaceScreensDidSleepNotification`, `NSWorkspaceSessionDidResignActiveNotification`).
- **Origin-Bound Auto-Approve:** Only routine requests (`sign`/`sign_raw` passing high-risk keyword denylist, `OFFLINE_CHALLENGE_VERIFY <= 300s`, Nostr `sign_event` kinds `1`/`7`, `SIGN_HANDLE_CLAIM`) from verified `https://*.iyou.me` origins targeting L1/L2 personas auto-sign (emitting `enclave://auto-signed`). Governance ballots (`OMNI_SIGN_REQUEST`), credentials, sensitive Nostr kinds, and non-`*.iyou.me` origins always prompt via `WsSignPopup` and immediately emit `{ type: "signing_pending", req_id, requires_approval: true }` to the requesting `conn_id`.
- **Zero Idle Polling (`SEC-005`):** Lock/unlock/grace transitions emit `enclave://status-changed` to `GlobalStatusBar` (replacing the 10s poll) and broadcast `enclave_lock_state` to Port `9001` clients; `App.tsx` uses a single resettable `setTimeout` for inactivity lock instead of a 5s `setInterval`.

---

## 4. Bidirectional Mobile Sync Protocol (`pairing.rs`, `pairing_transport.rs`)

### 4.1 Initial Pairing (`PairingManifestV2`)
- `pair_begin` generates an ephemeral X25519 keypair and renders an `iyouhome://pair` QR deep link.
- `pair_seal_seed_for_device` seals the root seed, contacts, and non-L0 personas (`handle` + enclave-derived `nip05`) in `PairingManifestV2` using X25519 ECDH → `HKDF-SHA256` (`b"iyou-home/pair/v1"`) → `AES-256-GCM`, and records the companion in `pairing.json`.

### 4.2 Mobile → Desktop Delta Sync (`PendingSyncItem` & Dual-Path Authorization)
- Mobile companions publish signed `kind: 24133` events tagged `["t", "iyou-sync-delta"]` (or export offline `iyouhome://sync?delta=...` URIs for `pair_import_mobile_delta_uri`).
- Every inbound delta passes through the single unified gate **`authorize_sync_delta`** (`src-tauri/src/pairing_transport.rs`):
  - **Path R (Registered Pre-Pairing / Dependent-Leaf DID):** Matches an active (`revoked_at.is_none()`) `PairedDeviceRecord` by `device_did`, verifies the inner Ed25519 signature (`verify_sync_item_signature`), enforces `event_pubkey == device_nostr_pubkey_hex` when both are present, and stamps `last_seen_at`.
  - **Path S (Shared-Seed Post-Pairing `L1 DID` Companion):** Matches `item.device_did == l1_did` **only when at least one non-revoked companion exists in `pairing.json`**, verifies the inner Ed25519 signature against `l1_did`, enforces `event_pubkey == l1_nostr_pubkey` on relay events, and stamps `last_seen_at` across active companions.
  - **Fail Closed:** Rejects `Level 0` anchor, `Level 2+` burner DIDs, revoked devices, and unknown DIDs. On relay rejection, `handle_sync_delta_event` publishes a signed `kind: 24133` `iyou-sync-delta-ack` with `success: false, error: Some(reason)`.
- **Concurrent `derivation_index` Collision Reallocation:** When an incoming mobile L2 persona (`profile_id` unseen on desktop) collides on an already-occupied `derivation_index` (e.g., desktop created indices `2, 3` while mobile created `2`), `apply_mobile_persona_delta` allocates `max(existing indices) + 1` (e.g., `4`), records `ReindexedPersona { profile_id, from_index, to_index }`, persists `vault.json`, broadcasts `profile_sync`, and triggers manifest pushback so mobile converges cleanly.

### 4.3 Desktop → Mobile Manifest Sync (`kind: 30078` & Offline QR)
- `publish_manifest_sync_to_devices` (`pair_publish_manifest_sync`) builds `ManifestSyncPayload` and seals a `ManifestSyncEnvelope` per target DID using `HKDF-SHA256` (`info = b"iyou-home/manifest-sync/v1"`) + `AES-256-GCM` with AAD `"{target_did}\0iyou-home-manifest-sync\0{exported_at}"`.
- Publishes addressable **`kind: 30078`** events signed by the L1 Nostr key (`derive_secp256k1_secret_key(&root_seed, 1)`) with `["d", "iyou-home-manifest-sync:<target_did>"]` and `["t", "iyou-manifest-sync"]`:
  - **Canonical `l1_did` envelope first** (what post-pairing mobile clients query via `#d: ["iyou-home-manifest-sync:<l1_did>"]`), followed by any distinct legacy registered `device_did` envelopes (with `["p", device_nostr_pubkey_hex]` when present).
- `pair_export_manifest_sync_qr` accepts a registered `device_did`, `"l1"`, `"canonical"`, or `l1_did` (gated on at least one non-revoked companion) and returns an offline `iyouhome://manifest-sync?payload=...` URI + PNG QR.

---

## 5. TLS Lifecycle, Local Root CA & OTA Bundle Refresh (`certs.rs`, `SEC-002`)

1. **`LocalCaManager` (`src-tauri/src/certs.rs`):**
   - On explicit opt-in (`provision_local_ca`), generates a per-device ECDSA P-256 Local Root CA (`iyou_home Local Enclave CA`, `BasicConstraints::Constrained(0)`) stored at `{app_data}/certs/local_ca.{crt,key}` (`0600` on Unix), installs system trust (macOS Keychain or Linux/Windows instructions), and mints 24-hour in-memory ephemeral leaf certificates with SANs `DNS:home.iyou.me`, `DNS:localhost`, `IP:127.0.0.1`, `IP:::1`.
   - `revoke_local_ca` removes OS trust, deletes local CA files, and hot-reloads back to ephemeral fallback.
2. **X.509 ASN.1 Inspection & `LiveTlsState` Hot-Reload:**
   - Pure ASN.1 DER parser extracts `notBefore`, `notAfter`, `SANs`, and `spki_sha256`. Expired `production.crt` never reports healthy—it surfaces a warning and falls back cleanly to Local CA or ephemeral TLS.
   - `LiveTlsState` (`Arc<RwLock<Option<Arc<TlsAcceptor>>>>`) is read per TCP connection by both `:9001` (`bridge.rs`) and `:5222` (`prosody.rs`). `reload_live_tls` swaps the acceptor atomically, updates `ACTIVE_LEAF_SNAPSHOTS` (so `BRIDGE_HELLO` `cert_spki_sha256` updates immediately), and emits `"tls://status-changed"`.
3. **Minisign-Verified OTA Certificate Bundle Refresh:**
   - `install_verified_cert_bundle_in_dir` validates fail-closed before writing: parses PEM via `rustls_pemfile`, enforces SPKI match via `CertifiedKey::keys_match()`, validates `!is_expired`, valid `notBefore`, `"home.iyou.me"` SAN, strictly newer `notAfter` (unless `force == true`), verifies Minisign (`"ED"` BLAKE2b-512 prehashed or `"Ed"` legacy) over `"{cert_pem}\0{key_pem}"` against updater key `A4A90C6E8E5ED7EA`, and atomically installs `production.{crt,key}` (`0600`) via `.tmp` + rename.
   - `start_ota_cert_refresh_loop` checks on startup and every 7 days while unlocked **only** when `production.crt` already exists and is expired or has `< 20` days (`OTA_CERT_RENEWAL_THRESHOLD_SECS`) remaining, fetching `ota_cert_bundle_url` (default `https://iyou.me/api/v1/enclave/cert-bundle/`). Manual refresh is exposed via `refresh_tls_cert_bundle(force: true)` and the **"↻ Refresh TLS Bundle"** button in `ServiceSwitchPanel.tsx`.

---

## 6. Dependent Stewardship & Stage 3 Sovereign Graduation (`OMNI-DEP-GRAD-SPEC-V1`)

1. **Monotonic Dependent Allocation (`vault::add_dependent_profile`):**
   - Allocates `dependent_index = max(dependents) + 1` starting at `0`, derives domain-separated Ed25519 + secp256k1 leaf keys under `m/iyou/dependent/<index>`, and signs an `AgeBracketCredential` VC with the guardian's L1 key.
2. **Leaf-Only Provisioning & Revocation (`revoke_dependent_profile`):**
   - `export_dependent_leaf_bundle` returns a `DependentProvisioningBundle` strictly verified to contain zero parent root seed or parent signing keys.
   - `revoke_dependent_profile` (enclave-lock gated) marks `dep.revoked = true`, emits `profile://changed`, and blocks subsequent export or graduation. Attempting to revoke a Stage 3 graduated identity fails closed (`"Cannot revoke a graduated sovereign identity"`).
3. **Stage 3 Majority Graduation (`graduate_dependent_to_sovereign`):**
   - Enclave-lock gated; requires `!dep.revoked`, `custody_stage < 3`, and age of majority (`current_utc_year >= birth_year + 18`).
   - Advances `custody_stage = 3`, stamps `graduated_at`, signs a `SovereignGraduationCredential` (`status: "GRADUATED"`, `controller: dep.did`, `graduated_at`), and returns the sealed Stage 3 bundle (presented in the portaled `GraduationCeremonyModal` with QR, `.json` download, and copy actions).
4. **Standalone Child Import-Not-Rederive Bootstrap (`import_graduated_dependent`):**
   - Decodes `ed25519_private_key_b58` and `nostr_private_key_hex` into `Zeroizing<[u8; 32]>` buffers, verifying both match `bundle.did` and `bundle.nostr_pubkey_hex` byte-for-byte.
   - Generates a **fresh independent 32-byte `OsRng` root seed** + new `Level 0` Anchor, installs the imported leaf keys directly onto `"primary"` (`imported_seed_b58`, `imported_nostr_sk_hex`)—honored by `vault::get_profile_keypair` and `sign_event_in_vault_for_profile`—so the child keeps their exact `did:key` and Nostr pubkey on an independent enclave. Accessible in both `FirstRunGateway` (*I Already Have an Identity → Import Dependent / Graduated Leaf Bundle*) and `KeysManager` Pillar 1.

---

## 7. Own-Author Relay & Blossom Self-Healing Mirror (`nostr_relay.rs`)

- **Air-Gapped Author Scope (`vault::collect_mirrorable_nostr_pubkeys`):** Collects deduplicated lowercase 64-hex Nostr pubkeys exclusively for `Level 1` and `Level 2+` personal profiles (`derivation_index >= 1`, `!is_system_reserved`, `!is_anchor()`). Strictly excludes `Level 0` Anchor, `Level 3` roles, `Level 4` businesses, and `dependents`.
- **Background Worker (`nostr_relay::start_own_author_mirror_loop`):** Spawned under `"AuthorMirror"` in `ServiceState.shutdown_signals` when the vault is `Ready` (and stopped on factory wipe). Connects to `custom_relay_url` or `wss://relay.iyou.me` (skipping loopback URLs) with bounded exponential backoff (`5s` → `60s`), subscribing via:
  ```json
  ["REQ", "iyou_own_author_mirror", {
    "authors": ["<l1_hex>", "<l2_hex>"],
    "kinds": [0, 1, 3, 7, 1063, 1111, 1112, 30023, 30078],
    "since": "<last_author_mirror_at - 300 or 0>"
  }]
  ```
- **Fail-Closed Verification & Media Mirroring:** Every incoming `"EVENT"` passes `ingest_mirrored_author_event` (verifying NIP-01 SHA-256 ID, BIP-340 Schnorr signature, and own-author allowlist before idempotent SQLite `INSERT OR IGNORE` into `:9003`). Referenced Blossom SHA-256 hashes (`["x", "<64_hex>"]`, `url`, `imeta`, `cdn.iyou.me` / `speed.iyou.me`) are fetched into local `:9002` storage via `blossom::mirror_blob_from_remote` with strict SHA-256 verification.
- **Telemetry & Manual Catch-Up:** Advances non-security `UserPreferences.last_author_mirror_at`, emits `"mirror://author-synced"` (`{ events_mirrored, blobs_mirrored, last_author_mirror_at }`), and exposes enclave-lock-gated `sync_own_author_events_now` (wired to **"↻ Mirror My Relay Posts"** in `ServiceSwitchPanel.tsx`).

---

## 8. SOCKS5 / Tor Outbound Federation Proxy (`network.rs`)

- **Preference Schema (`UserPreferences`, security-sensitive):** `tor_mode` (`"disabled"` default | `"auto"` | `"custom"`), `custom_socks_endpoint` (default `127.0.0.1:9050`; validated `host:port` with **no embedded credentials**, IPv6 literals bracketed), and `route_all_outbound` (default `false`). Changing any of the three requires fresh credential re-authentication via `verify_fresh_credentials`.
- **Non-Negotiable Loopback Exemption (`network::is_loopback_exempt`):** `127.0.0.1`, `localhost`, `[::1]` / `::1`, and `home.iyou.me` (case-insensitive, parsed from `ws://` / `wss://` / `http://` / `https://` URLs or bare `host:port`) **always** bypass SOCKS5 — local daemons `:9001`, `:9002`, `:9003`, `:5222`, and browser PNA handshakes never route through Tor.
- **Routing Decision (`network::should_use_socks5`):** `false` for exempt hosts or `"disabled"`; otherwise `true` for `.onion` destinations, and for clearnet only when `route_all_outbound == true`.
- **Endpoint Resolution (`network::resolve_active_socks5_endpoint`):** `"custom"` returns the validated configured endpoint (fallback `127.0.0.1:9050`); `"auto"` probes `127.0.0.1:9050` (system Tor) then `127.0.0.1:9150` (Tor Browser) with a `400ms` TCP connect timeout each, returning the first reachable endpoint or a clear error.
- **Unified Outbound Helpers:** `connect_outbound_ws` dials direct `TcpStream` or `tokio_socks::tcp::Socks5Stream` (remote DNS resolution, `socks5h` semantics) then upgrades via `client_async_tls`; `build_outbound_http_client` attaches `reqwest::Proxy::all("socks5h://<endpoint>")` when routed and forces `.no_proxy()` for exempt/direct targets. Consumers include the persistent/ephemeral pairing listeners, manifest sync and sync-delta acks, compromise broadcasts, the own-author mirror, Blossom mirroring, OTA certificate refresh, and the encrypted share pipeline.
- **Live Probe:** `probe_socks5_proxy` (`{ reachable, endpoint, latency_ms }`, `500ms` timeout) backs the **Network & Tor SOCKS5 Proxy** card in `ServiceSwitchPanel.tsx` (mode pill, custom endpoint input with `9050`/`9150` helper, route-all checkbox).

---

## 9. Encrypted File & Folder Share Pipeline (`file_share.rs`)

- **Entry Point:** `create_encrypted_file_share` → `create_encrypted_file_share_inner`, enclave-lock gated, resolving the signing persona via `resolve_authorized_share_profile` (Level 0 Anchor fails closed with `ERR_ANCHOR_AIRGAPPED`; dependents/roles/businesses are rejected from personal shares).
- **Format Selection (`should_use_chunked_v2`):** payloads `<= 8 MiB` (`8_388_608` bytes) use compact single-blob `IYOUFILE v1` (`format_version: "v1"`, 32-byte binary header, 4 MiB AES-256-GCM chunks with 14-byte per-chunk AAD). Payloads `> 8 MiB` (or `force_chunked == Some(true)`) use `IYOUFILE_CHUNKED_V2`.
- **`IYOUFILE_CHUNKED_V2` Streaming:** source files are read in `4_194_304`-byte segments (directory STORE ZIPs via cursor) and each chunk is independently AES-256-GCM sealed with the transfer DEK, a fresh `OsRng` 12-byte IV, and the exact 25-byte deterministic AAD `b"IYOUFILE_CHUNK_V2" || chunk_index_be32 || total_chunks_be32`. Each chunk's lowercase hex `SHA-256(iv || ciphertext_with_tag)` is pinned atomically to local Blossom (`{app_local_data_dir}/blobs/<chunk_sha256>`), so the full ciphertext is never held in one buffer.
- **Chunk Manifest:** plaintext JSON `{ format, payload_type, filename, mime, plaintext_size, chunk_size, chunks: [{ index, sha256, iv_b64u, cipher_size }] }`, itself encrypted as an `IYOUFILE v1` blob **under the same DEK** (`encrypt_iyoufile_v1_with_dek`); its SHA-256 becomes `blossom_sha256` for `https://file.iyou.me/d/<manifest_sha256>#<fragment>` and `POST /api/v1/enclave/shares/register/` with `chunk_count = chunks.len()`.
- **Upload Authorization (`BUD-02`):** every remote Blossom `PUT` (data chunks, manifest blob, or the v1 single blob) is authorized by a signed Nostr `kind: 24242` event (`["t","upload"]`, `["x", sha256]`, `["expiration", ...]`) from the active non-anchor persona, sent as `Authorization: Nostr <base64>`.
- **Registration (`iyou-file-enclave-v1`):** the gateway `POST` is signed over the canonical `iyou-file-enclave-v1\nregister\n<sender_did>\n<blossom_sha256>\n<timestamp>` message with the persona's Ed25519 `did:key`; the gateway receives only metadata (never the DEK, fragment, passphrase, or filename).
- **Zero-Knowledge DEK Boundary:** the decryption key lives strictly in the local URL `#fragment` (`#<base64url_dek>` or `#pw.<salt>.<wrapped_dek>`). Optional passphrase wrapping is PBKDF2-HMAC-SHA256 (600,000 iterations, 16-byte salt) + RFC 3394 AES-256-KW. Plaintext DEKs, passphrases, and fragments are never logged, persisted in SQLite, or transmitted.
- **Progress Telemetry:** `enclave://share-progress` (`{ chunk, total_chunks, bytes_processed, total_bytes }`) is emitted during chunked encryption and upload; `EncryptedFileSharePanel.tsx` renders it as `Chunk X / Y` with a progress bar. Native OS file/folder drag-and-drop is supported alongside the picker.

---

## 10. Design System (`OMNI-ENCLAVE-UI-V1`) & Multi-Platform Release Pipeline

- **Dual-Theme Token Parity (`src/App.css`):** Full CSS custom property parity across **Obsidian Slate** (`[data-theme="obsidian"]`) and **Daylight Workstation** (`[data-theme="daylight"]`), synchronized with `SimpleModeContext`.
- **Full-Viewport Modal Portals:** High-stakes modals (`QuickDispatchModal`, `UpdateVettingModal`, `GraduationCeremonyModal`, Factory Wipe modal, Leaf Import modal) render via `createPortal(..., document.body)` with zero `window.confirm` calls.
- **Strict Brand Compliance:** All identifiers, UI copy, docs, and wire protocols use strictly lowercase `iyou`, `iyou_`, and `iyou.me`.
- **Multi-Platform Release Pipeline (`scripts/release.sh`):** Synchronizes SemVer across `package.json`, `package-lock.json`, `src-tauri/Cargo.toml`, `src-tauri/Cargo.lock`, and `src-tauri/tauri.conf.json`, coordinates macOS `.dmg`, Linux `dc13` `.deb`/`.AppImage`, and Windows `.exe` builds (with SEC-002 binary scanning), generates `SHA256SUMS.txt` + Minisign signatures + `latest.json`, and syncs checksums/CIDs into `iyou_idp`.
