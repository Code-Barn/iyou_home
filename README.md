# iyou_home: Sovereign Local Service Hub & Identity Enclave

`iyou_home` is a zero-custody, local-first sovereign identity enclave, Personal Data Store (PDS), and P2P service switchboard built on Tauri v2 and Rust. It secures cryptographic root seeds, derives multi-tier persona keys, orchestrates explicit dual-loopback microservices (`127.0.0.1` + `[::1]`), and serves authenticated cryptographic signatures to `*.iyou.me` satellite applications over a hardened local WebSocket bridge (`wss://home.iyou.me:9001`).

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                       iyou_home Desktop Node Architecture                   │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│   React 19 + TypeScript Frontend (Tauri v2 Desktop Shell & System Tray)      │
│   ├── 🚪 First-Run Gateway (New Identity / .iyoubackup / Seed / Leaf Import) │
│   ├── 🛡️ Enclave           (Project Zero Personas, Contacts & Credentials)  │
│   ├── 🔑 Vault & Security  (Lock Modes, Grace Window, Backup, Mobile Pair,  │
│   │                         Family/Dependents & Stage 3 Graduation)         │
│   ├── 🖥️ Node Services     (Sovereignty HUD, Footprint, Daemons, OTA TLS,   │
│   │                         Own-Author Mirror, Blossom Vault, Audit/Admin)  │
│   └── 🛠️ Developer Tools   (Cmd+Shift+D: Manual Signer & XMPP Loopback)     │
│                                                                             │
│   ────────── IPC Boundary (Zero Raw Key Leakage / Fail-Closed Gate) ─────── │
│                                                                             │
│   Rust Sovereign Enclave (Default-Locked, Memory-Zeroized Seed Vault)       │
│   ├── Dual Curve: Ed25519 (did:key) + secp256k1 (BIP-340 Schnorr)           │
│   ├── 5-Tier Isolation: L0 Air-Gapped Anchor, L1 Primary, L2+ Burners,      │
│   │   L3 Roles, L4 Businesses + Domain-Separated Dependents (Stage 1–3)     │
│   ├── Rust-Authoritative GraceSession (0/15/30/60m, *.iyou.me only, push)   │
│   ├── LiveTlsState Hot-Reload (Production OTA / Local Root CA / Ephemeral)  │
│   └── Bidirectional Mobile Sync (kind:24133 Path R/S + kind:30078 + QR)     │
│                                                                             │
│   ──── Explicit Dual-Loopback Switchboard (127.0.0.1 + [::1] Only) ──────── │
│                                                                             │
│   ├── :9001 Signature Bridge   (WSS / Host+Origin / BRIDGE_HELLO / Push)    │
│   ├── :9002 Blossom Media PDS  (HTTP BUD-01 / NIP-98 Write Auth)            │
│   ├── :9003 Nostr Ingress Relay(WS NIP-01 / SQLite + Own-Author Mirror)     │
│   └── :5222 Prosody XMPP Mesh  (WSS RFC 7395 / OMEMO Double Ratchet)        │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Key Capabilities

- **🚪 First-Run Gateway & Vault Lifecycle (RFC-001)**: Explicit four-state vault machine (`Uninitialized` → `Provisioning` → `Ready`, `Quarantined` on damage) with a mandatory cold-seed ceremony (`FirstRunSeedGate`), mobile-first `.iyoubackup` / Master Seed / Graduated Leaf Bundle onboarding, factory wipe return to `FirstRunGateway`, and daemon dormancy until `Ready`.
- **🔒 Fail-Closed Enclave Lock & Rust-Authoritative Grace Window (`SEC-005`)**: Ready vaults boot locked (`ERR_ENCLAVE_LOCKED`) with three anti-coercion postures (`biometric_only`, `passphrase_only`, `biometric_plus_passphrase`) backed by Argon2id (`64 MiB`) + HKDF-SHA256 + AES-256-GCM. Optional opt-in `GraceSession` (`0 | 15 | 30 | 60m`) lives strictly in Rust memory, clears on lock/sleep/exit/clock-jump, auto-approves only routine actions from verified `https://*.iyou.me` origins, and broadcasts real-time push events (`enclave://status-changed`, `enclave_lock_state`, `signing_pending`) with zero UI polling loops.
- **🔐 Zero-Bundled-Key TLS, Per-Device Local CA & OTA Hot-Reload (`SEC-002`)**: Release builds ship with zero embedded TLS private keys. `certs.rs` resolves runtime `production.{crt,key}` (`0600`), a user-provisioned per-device Local Root CA (`local_ca.{crt,key}`) minting 24h in-memory leaf certificates, or zero-disk `rcgen` self-signed certificates—hot-reloading `LiveTlsState` across `:9001` and `:5222` without restarting daemons. Includes Minisign-verified OTA certificate bundle refresh (`< 20` days remaining threshold).
- **🛡️ Project Zero Enclave & 5-Tier Isolation**:
  - **Level 0 (Anchor Sanctum)**: Air-gapped immutable identity strictly blocked from Port `9001` signing (`ERR_ANCHOR_AIRGAPPED`).
  - **Level 1 (Primary Identity)**: Default active persona for social publishing, satellite authentication, and canonical sync, with Break-Glass emergency rotation.
  - **Level 2+ (Contextual Burners)**: Disposable, topic-specific identities with deterministic collision-safe sync.
  - **Level 3 Roles & Level 4 Businesses**: Segregated organizational entities kept outside personal signing indices.
  - **Contact Enclave & Credentials**: 3-tier trust badges (`Inner Circle`, `Trusted Alliance`, `Peer`), Selective Disclosure cards, and W3C Verifiable Credential repository (`TrustAssets`).
- **👨‍👩‍👧 Family & Dependent Stewardship + Stage 3 Sovereign Graduation (`RFC-005` / `OMNI-DEP-GRAD-SPEC-V1`)**: Domain-separated dependent derivation (`m/iyou/dependent/<index>`), supervisory capability grants (`kind:9114`), 2-of-3 Shamir threshold escrow, guardian revocation (`revoke_dependent_profile`), majority-enforced (18+) Stage 3 sovereign graduation (`graduate_dependent_to_sovereign`), and standalone import-not-rederive onboarding (`import_graduated_dependent`).
- **📱 Mobile QR Pairing & Bidirectional Companion Sync**: ECDH X25519 sealed seed transfer (`iyouhome://pair`), dual-path inbound delta sync (`kind: 24133` supporting both `Path R` registered device DIDs and `Path S` shared-seed `L1 DID`), concurrent burner `derivation_index` collision reallocation (`max + 1`), and canonical `L1 DID` `kind: 30078` + `iyouhome://manifest-sync` QR snapshots.
- **🔄 Own-Author Relay & Blossom Self-Healing Mirror**: Background worker mirroring the user's own `L1` and `L2+` Nostr events (BIP-340 verified, strictly excluding `L0`/roles/businesses/dependents) into local SQLite (`:9003`) and SHA-256-verifying referenced Blossom blobs into local `:9002` storage, with manual `sync_own_author_events_now` catch-up.
- **🔑 Invite Capability Tokens (`RFC-002`), Age Gate (`RFC-004`) & Operator Admin (`RFC-003`)**: L1-signed admission tokens, month+year-only local age gating with append-only legal audit logs, and self-hosted satellite moderation controls.
- **📊 Governance Auditor & Quick Dispatcher**: Cold poll integrity verification with local SHA-256 Merkle root computation over Blossom BUD-01 snapshots / IPFS CIDs, plus top-bar Quick Dispatch for Kind 1 notes, Kind 1063 Blossom media, and Kind 30023 civic polls.
- **🖥️ Sovereign Auto-Updater & System Tray**: `tauri-plugin-updater` with Minisign pre-install vetting modal, one-click binary rollback staging, and macOS monochrome menu bar tray persistence.

---

## Prerequisites

- **Rust & Cargo**: `>= 1.78.0`
- **Node.js & npm**: `>= 20.x`
- **Tauri v2 CLI**: System build tools (Xcode Command Line Tools on macOS, `build-essential` / `webkit2gtk` on Linux)

---

## Getting Started

```bash
# 1. Clone the repository (with did_rust submodule)
git clone --recurse-submodules https://github.com/Code-Barn/iyou_home.git
cd iyou_home

# 2. Install frontend dependencies
npm install

# 3. Launch the Tauri desktop application in development mode
npm run tauri dev
```

---

## Production Build & Packaging

```bash
# Compile and package native release bundle (.dmg, .AppImage, .deb, or .msi)
npm run tauri build

# macOS architecture-specific / universal helpers
npm run tauri:build:arm64
npm run tauri:build:x64
npm run tauri:build:universal
```

---

## Verification & Test Suites

```bash
# Execute backend Rust unit and integration test suite (300 tests)
cargo test --manifest-path src-tauri/Cargo.toml

# Run TypeScript typechecking, Vitest frontend suite (341 tests across 37 files), and Vite production build
npx tsc --noEmit && npx vitest run --testTimeout=15000 && npm run build
```

---

## Network Architecture & Transport Invariants (`SEC-006`)

All local daemons bind strictly to explicit dual-loopback addresses (`127.0.0.1` + `[::1]` with `IPV6_V6ONLY`) only after the vault reaches `Ready`. No service ever binds wildcard `0.0.0.0` or `[::]`. Every endpoint enforces strict `Host` validation (DNS rebinding defense) and `*.iyou.me` `Origin` allowlisting (with plaintext `http://localhost:*` disabled in release builds unless `allow_localhost_dev_origins` is explicitly enabled).

| Service | Port | Wire Protocol | Loopback Binding | Security & Purpose |
|---|---|---|---|---|
| **Signature Bridge** | `9001` | WSS (RFC 6455 over TLS) | `127.0.0.1` + `[::1]` | Cross-origin signing, `Host` + `Origin` guard, 5s TLS timeout, signed `BRIDGE_HELLO` attestation, push lifecycle frames |
| **Blossom Server** | `9002` | HTTP / BUD-01 | `127.0.0.1` + `[::1]` | Local SHA-256 blob store; `GET`/`HEAD` readable while locked; `PUT`/`DELETE` require NIP-98/BUD-01 Schnorr auth |
| **Nostr Relay** | `9003` | WS / NIP-01 | `127.0.0.1` + `[::1]` | Local SQLite Nostr relay + background own-author mirror; `Origin` + `Host` verified on upgrade |
| **Prosody XMPP Mesh** | `5222` | WSS (RFC 7395) | `127.0.0.1` + `[::1]` | P2P mesh signaling & OMEMO Double Ratchet; shares `LiveTlsState` and strict `Host` + `Origin` checks |

---

## Documentation

- [AGENT.md](./AGENT.md) — Root operational contract, security invariants (`SEC-002` / `SEC-005` / `SEC-006`), UI architecture, and complete Tauri IPC command registry.
- [HOME_DEVELOPER_GUIDE.md](./docs/HOME_DEVELOPER_GUIDE.md) — Technical reference: cryptographic derivation engine, vault lifecycle (`RFC-001`…`RFC-006`), bidirectional mobile sync, TLS lifecycle & OTA hot-reload, Stage 3 dependent graduation (`OMNI-DEP-GRAD-SPEC-V1`), and own-author relay/Blossom mirroring.
- [RELEASE_SPEC_V2.md](./docs/RELEASE_SPEC_V2.md) — V2.0 sovereign release baseline and subsystem specifications.
- [TODO.md](./TODO.md) — Roadmap tracking completed Phases 1–17, completed security milestones, and unbuilt backlog items.
