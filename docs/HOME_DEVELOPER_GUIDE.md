# Developer Guide — iyou_home (`v0.2.13`)

`iyou_home` is the desktop sovereign identity enclave and Personal Data Store (PDS) for the `iyou` ecosystem (`iyou.me`). Built on **Tauri v2**, **Rust (`src-tauri/`)**, **`libs/did_rust`**, and **React 19 + TypeScript (`src/`)**, it keeps all cryptographic key custody, signing, local storage, and satellite bridging strictly under user control on loopback `127.0.0.1`.

- **Operational & IPC Registry:** [`AGENT.md`](../AGENT.md)
- **RFC Specifications (`RFC-001`–`RFC-006`):** [`docs/specs/`](specs/)
- **Canonical Ecosystem Specs:** [`docs/ecosystem_shared/SOVEREIGN_ENCLAVE_CORE_SPEC.md`](ecosystem_shared/SOVEREIGN_ENCLAVE_CORE_SPEC.md) (`OMNI-ENCLAVE-SPEC-V1`), [`docs/ecosystem_shared/ENCLAVE_VISUAL_LANGUAGE_SPEC.md`](ecosystem_shared/ENCLAVE_VISUAL_LANGUAGE_SPEC.md) (`OMNI-ENCLAVE-UI-V1`), and [`docs/ecosystem_shared/DEVELOPER_TRANSLATION_MANUAL.md`](ecosystem_shared/DEVELOPER_TRANSLATION_MANUAL.md)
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
# 1. Rust backend unit tests (246+ tests across vault, bridge, pairing, invites, compliance, certs, etc.)
cargo test --manifest-path src-tauri/Cargo.toml

# 2. TypeScript type checking
npx tsc --noEmit

# 3. Frontend unit & integration tests (Vitest + Testing Library)
npx vitest run

# 4. Production frontend bundle
npm run build
```

---

## 2. Architecture Overview

### 2.1 Codebase Layout

```text
iyou_home/
├── libs/did_rust/              # Shared W3C did:key, JCS, and Ed25519 verification primitives
├── src-tauri/                  # Rust Tauri v2 core (fail-closed enclave & local daemons)
│   └── src/
│       ├── lib.rs              # Tauri command registry, tray lifecycle, enclave lock state
│       ├── vault.rs            # Hierarchical key derivation, vault persistence, RFC-006 metadata
│       ├── local_gate_crypto.rs# Argon2id + AES-256-GCM Local Gate v2 authenticated envelope
│       ├── bridge.rs           # WSS Signature Bridge (:9001), PNA headers, profile_sync fan-out
│       ├── blossom.rs          # Local BUD-01 SHA-256 media store (:9002)
│       ├── nostr.rs            # Local SQLite-backed NIP-01 relay (:9003)
│       ├── pairing.rs          # Offline X25519 pairing frames, QR PNG renderer, PairingManifestV2
│       ├── pairing_transport.rs# Relay + QR pairing transport & import_mobile_delta sync
│       ├── contacts.rs         # Peer contact petname SSOT & trust tiers
│       ├── invites.rs          # RFC-002 capability tokens, genesis standing & rolling quotas
│       ├── moderation.rs       # RFC-003 satellite admin bans, severing & audit ledger
│       ├── compliance.rs       # RFC-004 neutral age gate & append-only disclaimer audit
│       ├── family_enclave.rs   # RFC-005 2-of-3 Shamir edge child pods & graduation transit
│       ├── certs.rs            # SEC-002 runtime TLS cert loading / ephemeral in-memory fallback
│       └── updater.rs          # Cryptographic release vetting & rollback binary staging
└── src/                        # React 19 + TypeScript UI (OMNI-ENCLAVE-UI-V1)
    ├── App.tsx                 # Boot lifecycle, sticky two-row shell, 3-tab cockpit, lock gate
    ├── App.css                 # Obsidian Slate + Daylight Workstation CSS custom properties
    ├── context/SimpleModeContext.tsx
    ├── lib/                    # Types, appLock helpers, authBridge, externalLauncher, chatAddress
    └── components/
        ├── GlobalStatusBar.tsx # Row 1 posture bar (version, lock pulse, Simple/Tech, Dark/Light, Dispatch, Persona)
        ├── QuickDispatchModal.tsx
        ├── KeysManager.tsx     # Vault & Security 3-Column Collapsible Pillar Deck
        ├── ServiceSwitchPanel.tsx # Node Services 5 deduplicated sub-tabs
        ├── enclave/            # ProjectZero, PersonaMatrix, ContactList, MyContactQrModal, ScanQrModal, DisclosureModal
        ├── invites/            # InviteManager, IssueInviteModal
        ├── admin/              # AdminPanel, BanModal
        ├── updater/            # UpdateVettingModal
        └── ui/                 # EnclaveSegmentedPill, InfoTooltip
```

### 2.2 Three-Tab Sovereign Cockpit & Sticky Two-Row Shell

`App.tsx` wraps the navigation chrome inside `<header className="sticky-nav-shell">` with a clean `1px solid var(--border-subtle)` hairline separating two rows:

1. **Row 1 — Global Posture Bar (`.global-status-bar`):**
   - **Left:** `iyou` Triskelion logo, lowercase `iyou_home` wordmark, and compact `v{appVersion}` pill.
   - **Center:** Live lock posture indicator (`Enclave Active` / `Safe Active` + grace countdown, or clickable `Enclave Locked · Unlock`) and instant `Lock` button.
   - **Right:** `Simple` / `Tech` toggle, `Dark` / `Light` theme toggle, optional `Update` badge, `Dispatch` button, and active persona pill (`<label> · @<handle>` + truncated DID in Tech Mode).
2. **Row 2 — Segmented 3-Tab Navigation (`.tabs-nav-bar`):**
   - **🛡️ Enclave (`ProjectZero`):** Persona Matrix (`L0`–`L4`), Contact Enclave (`My Contact Card` QR, `Scan / Add Contact` modal with `jsqr` image decoding, `Issue Card` selective disclosure), and Sovereign Credentials (`TrustAssets`).
   - **🔑 Vault & Security (`KeysManager`):** 3-Column Collapsible Pillar Deck:
     - *Pillar 1 — Family & Companion Devices:* Mobile pairing (`DevicePairing`), supervised dependents (`DependentsManager`), and collapsible `RFC-005` Edge Child Pods & Shamir Escrow (`FamilyEnclave`).
     - *Pillar 2 — Enclave Security & Access:* App Lock enablement, Auto-Lock timeout, Anti-Coercion Unlock Mode (`EnclaveSegmentedPill`), Signing Grace Window (`EnclaveSegmentedPill`), Biometrics/PIN enrollment, hardened PIN-gated Master Root Seed reveal, and Active Web Sessions kill-switch.
     - *Pillar 3 — Redundancy, Storage & Updates:* Encrypted `.iyoubackup` export/restore, 3-path redundancy guarantees, and cryptographic software update policy + rollback.
   - **🖥️ Node Services (`ServiceSwitchPanel`):** 5 discrete, deduplicated sub-tabs:
     - `Daemons & Protocols` (Sovereignty Health HUD, Sovereign Footprint Matrix, local daemon controls, Sync to Home, `Open iyou_chat ↗`)
     - `Offline Media Vault` (`BlossomBrowser`)
     - `Governance & Audit` (`GovernanceAuditor` in isolation)
     - `Invites & Referrals` (`InviteManager`)
     - `Satellite Admin` (`AdminPanel`)
   - *(Optional `🛠️ Developer Tools` tab unlocked via the footer Developer Mode toggle: raw `SovereignSigner` and collapsible Local XMPP Loopback Harness `:5222`.)*

---

## 3. Security & Cryptographic Posture

### 3.1 Hierarchical Deterministic Derivation (`src-tauri/src/vault.rs`)

All identity keys derive deterministically from a single 32-byte master root seed stored inside `vault.json`. **Raw private key bytes never cross the Tauri IPC boundary into JavaScript.**

- **Ed25519 (W3C `did:key`):** `SHA-256(root_seed || LE32(index))`
- **secp256k1 (Nostr NIP-01 / BIP-340 Schnorr):** `SHA-256("secp256k1-nostr" || root_seed || LE32(index))`

| Tier | Entity | Index / Namespace | Security & Exposure Posture |
|---|---|---|---|
| **Level 0** | **Master Root Anchor** (`anchor`) | `index: 0`, `is_system_reserved: true` | **Strict Air-Gap.** Excluded from Port `9001` signing, `MyContactQrModal`, `DisclosureModal`, `PairingManifestV2`, handle editing (`ERR_AIR_GAP_VIOLATION`), and deletion. |
| **Level 1** | **Primary Public Persona** (`primary`) | `index: 1` (advances on Break-Glass rotation) | Default active signer for OIDC challenges, Nostr notes/polls, W3C VCs, and `iyou` satellites. Supports `@handle` + `<handle>@iyou.me` `nip05`. |
| **Level 2+** | **Disposable / Contextual Burners** | `index: 2+` | Cryptographically isolated from L0/L1. Dynamically created/deleted; supports `@handle` and bidirectional mobile delta sync (`import_mobile_delta`). |
| **Level 3** | **Accredited Roles** (`RoleProfile`) | Decoupled role index | Organization-scoped delegated roles linked to accreditation VCs. |
| **Level 4** | **Commerce Entities** (`BusinessProfile`) | Decoupled business index | Jurisdiction, operating currency, and merchant endpoints. |
| **Dependents** | **Supervised Child Identities** (`DependentProfile` & `RFC-005` Edge Pods) | Domain-separated dependent index | 2-of-3 Shamir escrow (`x=1` enclave, `x=2` satellite, `x=3` offline cold sheet) and age-18 sovereign graduation via X25519 transit encryption. |

### 3.2 Vault Lifecycle & Daemon Dormancy (`RFC-001`)

| Canonical State | `get_vault_status` IPC | `seed_backup_confirmed` | Behavior |
|---|---|---|---|
| `Uninitialized` | `"Uninitialized"` | n/a | `FirstRunGateway` renders; zero daemons bind. |
| `Provisioning` | `"Ready"` | `false` | Seed ceremony (`FirstRunGateway` / `FirstRunSeedGate`) completes before daemons start. |
| `Ready` | `"Ready"` | `true` | `start_ready_services` spawns SigBridge (`:9001`) and auto-start daemons. |
| `Quarantined` | `"Corrupt"` | n/a | Corrupt vault moved aside to `vault.json.corrupt_<ts>.bak`; terminal recovery screen (never auto-regenerated). |

### 3.3 Unified Lock State Machine, Anti-Coercion & Local Gate v2

- **Backend State (`src-tauri/src/lib.rs`):** `enclave_locked: Arc<AtomicBool>`, `secure_seed_buffer: Arc<Mutex<Option<Zeroizing<[u8; 32]>>>>`, and `last_unlocked_at: Arc<Mutex<Option<u64>>>`.
- **Unified Lock Enforcement:** Clicking `Lock` in `GlobalStatusBar`, triggering `Lock App` from the system tray (`app://lock`), or receiving `enclave-locked` from Rust immediately locks the backend (`enclave_lock`), zeroes in-memory seed buffers, closes active modals (e.g., `QuickDispatchModal`), and mounts the full-screen `AppLockOverlay` (`z-index: 9999`). All Port `9001` signing and `SET_PROFILE_METADATA` frames fail closed with `ERR_ENCLAVE_LOCKED`.
- **Anti-Coercion Unlock Modes (`enclave_lock_mode`):**
  1. `biometric_only` — OS biometrics / WebAuthn PRF for fastest daily unlock.
  2. `passphrase_only` — Disables OS biometrics completely on the lock screen to protect against coerced physical unlock.
  3. `biometric_plus_passphrase` — True 2FA requiring biometric verification followed by PIN/passphrase entry.
- **Signing Grace Window (`signing_grace_period_minutes`):** Configurable via a single canonical `<EnclaveSegmentedPill>` (`Always Prompt`, `15 min`, `1 hour`, `4 hours`).
- **Local Gate v2 (`src-tauri/src/local_gate_crypto.rs`):** Wraps cold-storage vault material in an **Argon2id + AES-256-GCM** authenticated envelope with AAD binding.

---

## 4. Universal Profile Metadata (`RFC-006`) & Cross-Device Sync

### 4.1 Handle Normalization & Enclave-Derived `nip05`
`Profile` (`src-tauri/src/vault.rs`, `src/lib/types.ts`) stores optional RFC-006 metadata (`handle`, `display_name`, `avatar_url`, `banner_url`, `bio`, `nip05`).
- `vault::normalize_profile_handle` trims whitespace, strips leading `@`, and enforces `^[a-zA-Z0-9_-]{3,30}$` (`ERR_INVALID_HANDLE` on failure).
- `nip05` is **always derived** by the enclave as `<handle>@iyou.me` — client-supplied domains are never trusted.
- Writing metadata to Level 0 fails closed with `ERR_AIR_GAP_VIOLATION`.

### 4.2 Desktop UI & Port `9001` Fan-Out
- **Inline Editor (`PersonaMatrix.tsx`):** Level 1 and Level 2+ persona cards render `@<handle>` badges (plus `<handle>@iyou.me` in Tech Mode) and an inline **Set @Handle / Edit @Handle** control calling `invoke("set_profile_metadata", { profileId, handle, displayName, avatarUrl, bio })`. Level 0 never renders handle controls.
- **Header & QR Propagation:** `GlobalStatusBar.tsx` appends `· @<handle>` to the active persona label for `level >= 1`, and `MyContactQrModal.tsx` displays `@<handle>` and includes `handle` in the `iyoucontact://add?...` deep link.
- **Bridge Broadcast:** `set_profile_metadata` (IPC) and `SET_PROFILE_METADATA` (Port `9001`) atomically persist `vault.json`, fan out `{"type": "profile_sync", "profile": PublicProfileProjection}` to all connected satellites, and emit `profile://changed` to the desktop UI.

### 4.3 Mobile Pairing Manifest (`PairingManifestV2`) & Delta Sync (`import_mobile_delta`)
- **Desktop → Mobile (`src-tauri/src/pairing.rs`):** `build_pairing_manifest_v2` seals the root seed, contacts, and all non-L0 personas (`level >= 1 && derivation_index >= 1 && !is_system_reserved`) inside `PairingManifestPersona` records carrying `handle` and derived `nip05`, encrypted under X25519 ECDH + HKDF-SHA256 (`iyou-home/pair/v1`) + AES-256-GCM for `iyou_mobile_swift` and `iyou_mobile_kotlin`.
- **Mobile → Desktop (`src-tauri/src/pairing_transport.rs`):** `import_mobile_delta` verifies paired non-revoked device standing and Ed25519 signatures, ingests new or updated `level >= 2, derivation_index >= 2` personas via `apply_mobile_persona_delta`, validates optional `handle`/`nip05` through `vault::normalize_profile_handle`, derives `<handle>@iyou.me`, persists `vault.json`, and calls `bridge::broadcast_profile_sync` + `profile://changed` so desktop web satellites reflect mobile L2 updates immediately.

---

## 5. Design System (`OMNI-ENCLAVE-UI-V1`) & UI Patterns

- **Dual-Theme Token Parity (`src/App.css`):**
  - **Obsidian Slate (default, `[data-theme="obsidian"]`):** `#0B0F19` canvas, `#111827` card, `#1E293B` subtle well, `#070A10` sunken input, `#334155` border, `#7C3AED` Sovereign Violet.
  - **Daylight Workstation (`[data-theme="daylight"]`):** `#F8FAFC` canvas, `#FFFFFF` card, `#F1F5F9` subtle well, `#E2E8F0` sunken input, `#CBD5E1` border, `#4F46E5` Indigo.
  - Global `input::placeholder, textarea::placeholder` contrast rules and translucent `rgba(...)` status wells ensure zero hardcoded light/dark clashes.
- **Simple Mode (`src/context/SimpleModeContext.tsx`):** Persists `simple_mode` cleanly in `preferences.json` and synchronizes across `GlobalStatusBar`, `ProjectZero`, `PersonaMatrix`, `KeysManager`, and modals.
- **Reusable Primitives (`src/components/ui/`):**
  - `EnclaveSegmentedPill.tsx`: High-contrast pill control bound to `--pill-*` CSS variables.
  - `InfoTooltip.tsx`: Accessible `?` inline help popovers (hover, click-to-pin, keyboard focus, Escape/outside-click dismissal) placed on Anti-Coercion Unlock Mode, Signing Grace Window, Master Root Seed, Shamir Edge Pods, Sovereign Data Redundancy, and Disposable Profiles (`L2+`).
- **Full-Viewport Modal Portals:** Modals mounted from inside `<header className="sticky-nav-shell">` (`QuickDispatchModal.tsx`, `UpdateVettingModal.tsx`) render via `createPortal(..., document.body)` so `position: fixed; inset: 0` always resolves against the full viewport rather than any sticky header container.
- **Strict Brand Compliance:** All brand references, identifiers, satellite badges, and UI strings use strictly lowercase `iyou`, `iyou_`, and `iyou.me`.

---

## 6. Local Daemons, QR Exchange & Satellite Routing

### 6.1 Loopback Service Matrix (`127.0.0.1` Only)

| Service | Port | Wire Protocol | Purpose |
|---|---|---|---|
| **Signature Bridge** | `9001` | WSS over TLS (`wss://home.iyou.me:9001`) | Cross-origin signing, PNA headers, `profile_sync`, `RESOLVE_PEER_ALIASES`, `SYNC_TO_HOME_REQUEST`, `ENCLAVE_DIAGNOSTIC_QUERY`. Uses SEC-002 runtime certs (`{app_data}/certs/production.{crt,key}`) or ephemeral in-memory TLS (zero compile-time keys). |
| **Blossom Media PDS** | `9002` | HTTP / BUD-01 (`http://127.0.0.1:9002`) | Local SHA-256 content-addressed media & file blob store. |
| **Nostr Ingress Relay** | `9003` | WS / NIP-01 (`ws://127.0.0.1:9003`) | Local SQLite-backed Nostr relay; Quick Dispatcher dual-broadcasts to `ws://127.0.0.1:9003` and `wss://relay.iyou.me`. |
| **Prosody XMPP Mesh** | `5222` | WSS / RFC 7395 (`wss://127.0.0.1:5222/xmpp-ws`) | Local P2P OMEMO messaging daemon; user-facing chat launches canonical `https://chat.iyou.me` (`externalLauncher.ts`), with a diagnostic loopback harness in Developer Tools. |

### 6.2 Contact QR Exchange & Desktop Image Decoding
- **Outbound (`MyContactQrModal.tsx`):** Calls Rust `render_qr_code` (`qrcode` crate, 4-module quiet zone PNG), strictly excludes Level 0, displays `@<handle>` when set, and centers the `200×200` QR inside a symmetric `inline-flex` white quiet-zone card with copy and PNG download actions.
- **Inbound (`ScanQrModal.tsx`):** Defaults to **📋 Paste URI / Card** (`iyoucontact://add?...`, `iyouhome://pair?...`, Disclosure Card JSON, or raw `did:`). Feature-detects `navigator.mediaDevices?.getUserMedia && "BarcodeDetector" in window` so the live Camera Scanner tab is cleanly hidden on macOS WKWebView, and provides **🖼️ Load QR Image** powered by an offscreen `<canvas>` + `jsqr` decoder for PNG/JPG/WebP screenshots.

---

## 7. Multi-Platform Release Pipeline (`scripts/release.sh`)

`./scripts/release.sh` orchestrates repeatable, verifiable sovereign releases without manual manifest edits:

1. **SemVer Bump:** Synchronizes versions across `package.json`, `package-lock.json`, `src-tauri/Cargo.toml`, `src-tauri/Cargo.lock`, and `src-tauri/tauri.conf.json` (do not manually bump version numbers in feature PRs).
2. **Multi-OS Builds:** Builds macOS `.dmg` locally, dispatches Linux `.deb`/`.AppImage` builds on the remote `dc13` runner, and coordinates/downloads the Windows NSIS `.exe` from GitHub Actions (`build-windows.yml`, which enforces SEC-002 private-key binary scanning).
3. **Integrity & P2P Distribution:** Stages all platform bundles under `release-artifacts/iyou_home_<version>/`, generates `SHA256SUMS.txt`, pins to IPFS, packages a `.torrent` + magnet URI, and seeds via SSH to the QNAP Transmission seed box (`--seed-qnap`).
4. **Publishing & `iyou_idp` Sync:** Publishes the tagged GitHub Release (`v<version>`) and runs `--patch-idp` to synchronize fallback tags, SHA-256 tables, IPFS CID/gateway URLs, and magnet URIs into `iyou_idp`.
5. **In-App Vetting:** Desktop users inspect release commits, SHA-256 checksums, and signatures in `UpdateVettingModal` before installing, with automatic rollback binary retention.
