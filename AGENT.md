# AGENT.md — Project Zero Architecture & Invariants (Sovereign Release)

This document serves as the canonical system reference, architecture specification, and root operational contract for the `iyou_home` sovereign identity hub and Personal Data Store (PDS) enclave.

---

## 1. System Role & Core Invariants

`iyou_home` is a zero-custody, local-first identity enclave and background service switchboard built on Tauri v2 and Rust. It secures private key seeds, manages hierarchical persona derivations, orchestrates local loopback microservices, and serves cryptographic signatures over a hardened local WebSocket bridge (`wss://home.iyou.me:9001`).

### 1.1 Non-Negotiable Core Invariants

1. **Zero Raw Key Leakage & Zero Bundled Private Keys (`SEC-002`)**:
   - Private keys and root seed entropy never cross the Tauri IPC boundary into React/JavaScript (only high-assurance typed-confirmation `reveal_master_seed` and encrypted backups expose seed material explicitly to the operator).
   - Release binaries ship with **zero embedded TLS private keys** (`include_bytes!` / `include_str!` key embedding is forbidden). At runtime, `certs.rs` resolves TLS assets strictly in priority order:
     1. Valid, unexpired `{app_data}/certs/production.{crt,key}` (`0600` key permissions enforced on Unix; refreshed via Minisign-verified OTA bundles when `< 20` days remain).
     2. Opt-in per-device Local Root CA (`{app_data}/certs/local_ca.{crt,key}`) minting 24-hour in-memory ephemeral leaf certificates (`home.iyou.me`, `localhost`, `127.0.0.1`, `::1`).
     3. Zero-disk `rcgen` in-memory self-signed TLS fallback.
   - `LiveTlsState` (`Arc<RwLock<Option<Arc<TlsAcceptor>>>>`) is shared by both SigBridge (`:9001`) and Prosody XMPP (`:5222`), enabling live hot-reload without restarting listeners or dropping active sockets.
2. **Explicit Dual-Loopback Binding & Transport Hardening (`SEC-006`)**:
   - All four local daemons (`:9001` Signature Bridge, `:9002` Blossom Media PDS, `:9003` Nostr Relay, `:5222` Prosody XMPP) bind strictly to explicit IPv4 `127.0.0.1` + IPv6 `[::1]` (`IPV6_V6ONLY`) sockets—never wildcard `0.0.0.0` or `[::]`.
   - Every HTTP probe, PNA pre-flight, and WebSocket upgrade enforces strict `Host` validation (`home.iyou.me:<port>`, `127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`) and the strict `*.iyou.me` `Origin` allowlist (`https://iyou.me`, `https://*.iyou.me`, `tauri://localhost`, `https://tauri.localhost`, plus optional `custom_origin`). Plaintext `http://localhost:*` / `127.0.0.1:*` / `[::1]:*` origins are gated to debug builds or explicit `allow_localhost_dev_origins` opt-in (default `false` in release).
   - Port `9001` supports `ENCLAVE_ATTESTATION_REQUEST` → signed `BRIDGE_HELLO` attestation (L1 Ed25519 signature over canonical `"{nonce}\0{enclave_did}\0{cert_spki_sha256}\0{issued_at}"`) to defeat local port-squatting, enforces a `5s` TLS handshake timeout, and uses narrowed `Access-Control-Allow-Headers`.
   - Blossom (`:9002`) requires BIP-340 Schnorr NIP-98 (`kind: 27235`, `±300s` window) or BUD-01 (`kind: 24242`) `Authorization: Nostr <base64>` signed by an active non-anchor persona on `PUT` and `DELETE`, while keeping `GET` and `HEAD` readable even when locked.
3. **Fail-Closed Rust Lock Gate, Anti-Coercion & Push Lifecycle (`SEC-005`)**:
   - Ready vaults initialize in a locked posture (`enclave_locked = true`), zeroizing `secure_seed_buffer` and clearing `GraceSession` immediately on lock, macOS sleep/screen-lock/session-resign (`NSWorkspace*`), clock-jump/drift (`> 30s`), or app exit (`RunEvent::Exit`).
   - `GraceSession` (`0 | 15 | 30 | 60m`, default `0` = Always Prompt) lives strictly in Rust memory, never persists to disk, and auto-approves **only** routine requests from verified `https://*.iyou.me` origins targeting `Level 1` or `Level 2+` personas. High-risk operations (`OMNI_SIGN_REQUEST` governance ballots, credentials, sensitive Nostr kinds, non-`*.iyou.me` origins) always require explicit `WsSignPopup` confirmation.
   - Lock/grace/status transitions push directly via Tauri `enclave://status-changed` and `enclave://auto-signed` events and Port `9001` `enclave_lock_state` / `signing_pending` frames, replacing periodic status and inactivity polling loops.
4. **BIP-340 Nostr Signing (`sign_raw`)**:
   - Nostr event IDs are already single SHA-256 hashes of the serialized event. Secp256k1 signing invokes `k256::schnorr::SigningKey::sign_raw` to prevent double-hashing bugs and honors `imported_nostr_sk_hex` / `imported_seed_b58` on graduated sovereign personas.
5. **5-Tier Enclave & Dependent Isolation (`ERR_AIR_GAP_VIOLATION`)**:
   - **Level 0 Anchor** (`index == 0`, `is_system_reserved: true`) is permanently air-gapped from browser-initiated signing, Nostr relay mirroring, public UI pickers, chat JID bindings, and public profile metadata (RFC-006).
   - **Level 1 Primary** (`index 1`, advancing on break-glass rotation) and **Level 2+ Burners** (`index >= 2`) are the only bridge-exposable personal tiers.
   - **Level 3 Roles** (`roles`), **Level 4 Businesses** (`businesses`), and domain-separated **Dependents** (`dependents` under `m/iyou/dependent/<index>`) are segregated from personal signing tiers and never expose parent root seeds.
6. **Fail-Closed File Quarantine**:
   - Store files (`vault.json`, `contacts.json`, `preferences.json`, `auto_start.json`, `pairing.json`, `ledgers/`) write atomically via staging files (`.tmp`) and `sync_all()`.
   - Corrupt files are never silently overwritten or auto-healed; they are quarantined to `{filename}.corrupt_{timestamp}.bak` (retaining the 5 most recent backups) and place the application into the terminal `Corrupt` / `Quarantined` recovery screen.
7. **First-Run Gateway, Neutral Age Gate & Daemon Dormancy (`RFC-001` & `RFC-004`)**:
   - Greenfield and factory-wiped vaults remain `Uninitialized` with zero bound daemons until onboarding completes via `FirstRunGateway` and invokes `start_ready_services`.
   - New-identity creation routes through `NeutralAgeGate.tsx`, computing a sealed `AgeTier` (`child`, `teen`, `adult`) from birth month/year only without leaking raw birth dates over IPC. Teen brackets automatically enable protective defaults (`mutual_contacts_only_dm: true`, `restricted_feed_indexing: true`, `public_persona_broadcast: false`).
8. **Zero-Custody Escrow & Shamir Secrecy (`RFC-005`)**:
   - Child pod root seeds are minted in-enclave, split into 3 Shamir shares over GF(2⁸), and immediately zeroized. Only share `x=1` is retained in `escrow_store.json`.
9. **Sovereign Capabilities & Denial Codes (`RFC-002`)**:
   - Invites are L1-signed `InviteCapabilityToken` records evaluated fail-closed (schema → expiry → signature → revocation → budget → replay), returning canonical denial codes (`INVALID`, `EXPIRED`, `USED`, `REVOKED`). Genesis/Operator and `Admin` issuers bypass the anti-Sybil mutual-contact gate and rolling 30-day quota; revoking an unredeemed token (`uses_count == 0`) refunds its quota slot.
10. **Operator Moderation & Live Severing (`RFC-003`)**:
    - Operator actions persist to an append-only `moderation.db` ledger. Ban enforcement severs live connections, blocks event ingestion at `:9003`, and cascades tombstones (T1 events, T2 media blobs, T3 `kind: 1605` broadcasts).
11. **SOCKS5 / Tor Outbound Federation Proxy & Encrypted Share Streaming (`network.rs`, `file_share.rs`)**:
    - `src-tauri/src/network.rs` is the single outbound federation dispatcher: `tor_mode` (`disabled` | `auto` | `custom`), `custom_socks_endpoint` (`host:port`, no embedded credentials), and `route_all_outbound` decide SOCKS5 routing for relay WebSockets and federated HTTP, always with `socks5h://` remote DNS resolution. The loopback exemption is unconditional: `127.0.0.1`, `localhost`, `[::1]` / `::1`, and `home.iyou.me` never traverse the proxy, so `:9001`, `:9002`, `:9003`, `:5222`, and browser PNA handshakes stay local. The proxy fields are security-sensitive preferences (fresh credential re-auth on change).
    - `src-tauri/src/file_share.rs` implements encrypted file/folder sharing parity with `iyou_file` (`file.iyou.me`): compact `IYOUFILE v1` framing for payloads `<= 8 MiB` and `IYOUFILE_CHUNKED_V2` streaming (independent 4 MiB AES-256-GCM chunks with the deterministic 25-byte `IYOUFILE_CHUNK_V2 || index_be32 || total_be32` AAD, a shared-DEK-sealed JSON chunk manifest, and per-chunk Blossom pinning) for payloads `> 8 MiB`; optional passphrase wrapping uses PBKDF2-HMAC-SHA256 (600,000 iterations) + RFC 3394 AES-256-KW. DEKs, passphrases, and `#fragment` material are never logged, persisted in SQLite, or transmitted.

---

## 2. Daemon Matrix & Port Registry

All daemons are orchestrated within the native Tauri process, managed via `ServiceState`, and bound exclusively to explicit dual-loopback (`127.0.0.1` + `[::1]`).

| Service | Port | Wire Protocol | Dual-Loopback Binding | Security & Feature Capabilities |
|---|---|---|---|---|
| **Signature Bridge** | `:9001` | WSS (RFC 6455 over TLS) | `127.0.0.1:9001` + `[::1]:9001` (`wss://home.iyou.me:9001`) | `LiveTlsState` hot-reload, strict `Host` + `Origin` allowlist, PNA headers, `BRIDGE_HELLO` attestation, Rust-authoritative `GraceSession`, `enclave_lock_state` / `signing_pending` push frames, multi-client `profile_sync` fan-out. |
| **Blossom Server** | `:9002` | HTTP / BUD-01 | `127.0.0.1:9002` + `[::1]:9002` | SHA-256 content-addressed media store, strict `Host` + `Origin` + PNA middleware, NIP-98 (`kind: 27235`) / BUD-01 (`kind: 24242`) auth on `PUT`/`DELETE`, lock-tolerant `GET`/`HEAD` and `/health` probes. |
| **Nostr Relay** | `:9003` | WS / NIP-01 | `127.0.0.1:9003` + `[::1]:9003` | Embedded SQLite relay (`nostr_events.db`), strict WS upgrade `Host` + `Origin` validation, RFC-003 ban-gate filtering, background `AuthorMirror` self-healing subscription for L1/L2+ own-author events. |
| **Prosody XMPP-over-WS** | `:5222` | WSS (RFC 7395) | `127.0.0.1:5222` + `[::1]:5222` | `LiveTlsState` hot-reload, strict `Host` + `Origin` checks, `5s` TLS timeout, OMEMO Double Ratchet signaling, SASL PLAIN bound to L1 persona hex key (`{nostr_pubkey_hex}@127.0.0.1`). |

---

## 3. Identity Derivation Hierarchy & Persona Matrix

Identity keys are derived deterministically from a single 32-byte cryptographic root seed (except graduated sovereign personas imported via `import_graduated_dependent`, which preserve their leaf keys on `"primary"` via `imported_seed_b58` / `imported_nostr_sk_hex` atop an independent `Level 0` root seed):

- **Ed25519 DID Key**: `SHA-256(root_seed || LE32(derivation_index))`
- **Nostr secp256k1 Key**: `SHA-256("secp256k1-nostr" || root_seed || LE32(derivation_index))`
- **Dependent Leaf Subkeys**: domain-separated derivation under `m/iyou/dependent/<dependent_index>`

```
                     ┌────────────────────────────────┐
                     │   32-byte Root Master Seed     │
                     └───────────────┬────────────────┘
                                     │
      ┌──────────────────────────────┼──────────────────────────────┐
      ▼                              ▼                              ▼
Derivation Index #0         Derivation Index #1           Derivation Index #2+
┌───────────────────────┐   ┌───────────────────────┐     ┌───────────────────────┐
│ Level 0: Anchor       │   │ Level 1: Primary      │     │ Level 2+: Burners     │
│ profile_id: "anchor"  │   │ profile_id: "primary" │     │ Contextual / Sockets  │
│ 🛡️ Air-Gapped Sanctum │   │ 👤 Public Persona     │     │ 🎭 Disposable Anons   │
│ is_system_reserved    │   │ Default Active Signer │     │ Deletable / Syncable  │
└───────────────────────┘   └───────────────────────┘     └───────────────────────┘
      │ (Segregated Collections)
      ├── Level 3: Accredited Roles (`vault.roles`)
      ├── Level 4: Commerce Businesses (`vault.businesses`)
      └── Dependents (`vault.dependents` — Stage 1/2 Stewarded → Stage 3 Graduated)
```

---

## 4. UI Navigation, Onboarding & Subsystems

### 4.1 Onboarding & Factory Wipe Lifecycle (`FirstRunGateway.tsx`, `FirstRunSeedGate.tsx`)
- **`FirstRunGateway.tsx`** renders full-screen whenever `get_vault_status` returns `"Uninitialized"` (fresh install or after **Factory Wipe Vault**):
  1. **Create Sovereign Identity** → `NeutralAgeGate` (`RFC-004`) → `generate_did` → mandatory write-down seed challenge / acknowledgment ceremony → `start_ready_services`.
  2. **I Already Have an Identity** (*"Started on iyou_mobile, or restoring an encrypted `.iyoubackup` or Master Seed"*):
     - **Restore `.iyoubackup` Archive (Recommended from Mobile)** (`restore_vault_backup`)
     - **Enter Master Seed (64-char Hex or Base58)** (`bootstrap_from_seed`)
     - **Import Dependent / Graduated Leaf Bundle** (`import_graduated_dependent` — standalone import-not-rederive bootstrap preserving exact `did:key` + Nostr pubkey on an independent root seed)
- **`FirstRunSeedGate.tsx`** gates legacy vaults that exist on disk (`Ready`) without `seed_backup_confirmed`.
- **`SimpleModeContext.tsx`** synchronizes accessible plain-language labels (`Simple` vs. `Tech`) alongside dual theme parity (`Obsidian Slate` / `Daylight Workstation`) across the entire cockpit.

### 4.2 Primary Navigation Cockpit (`App.tsx`)

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ iyou_home v0.2.x · Enclave Active 🔒  [☀️/🌙] [⚙️ Tech] [✍️] [👤 Primary] │
├─────────────────────────────────────────────────────────────────────────────┤
│ [🛡️ Enclave]     [🔑 Vault & Security]     [🖥️ Node Services]     [🛠️ Dev] │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  1. 🛡️ Enclave: Persona Matrix (L0–L4), Contact Enclave & Credentials (VCs) │
│  2. 🔑 Vault & Security (Vault & Recovery): Pairing, Dependents, Lock,      │
│     Seed Reveal, .iyoubackup, Updates, Factory Wipe & Rollback              │
│  3. 🖥️ Node Services: Services & Sync (TLS CA/OTA + Mirror), Media & Audit, │
│     Invites & Admin                                                         │
│  4. 🛠️ Developer Tools (Dev Mode Gate): Raw Signer & Local XMPP (:5222)    │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

> **Note on Messaging & Credentials Layout**: User-facing messaging is consolidated into the standalone `iyou_chat` satellite (`https://chat.iyou.me`, launched via `Open iyou_chat ↗`); the legacy `PeerChat` UI remains under Developer Tools (`Local XMPP Loopback Harness (:5222)`). W3C Verifiable Credentials (`TrustAssets.tsx`) are integrated inside `🛡️ Enclave` (`ProjectZero.tsx`) and also routable via the internal `"assets"` tab ID.

1. **`🛡️ Enclave` (`ProjectZero.tsx` + `TrustAssets.tsx`)**:
   - 5-tier Persona Matrix (`L0`–`L4`), break-glass L1 rotation, RFC-006 `@handle` / `nip05` editing.
   - Contact Enclave (`MyContactQrModal`, `ScanQrModal` with `jsqr` image decoding, `DisclosureModal` excluding L0) and `TrustAssets` W3C Credential repository.
2. **`🔑 Vault & Security` (`KeysManager.tsx` — 3-Column Collapsible Pillar Deck)**:
   - *Pillar 1 (Family & Companion Devices)*: Mobile QR Pairing (`DevicePairing` / `PairingModal`, bidirectional manifest sync + QR), `DependentsManager` (Stage 1/2 creation, leaf-bundle QR/download, inline two-step revocation, disabled under-18 / enabled 18+ portaled `GraduationCeremonyModal`), **Import Leaf Provisioning Bundle** modal, and collapsible `RFC-005` Shamir Edge Child Pods (`FamilyEnclave`).
   - *Pillar 2 (Enclave Security & Access)*: App Lock, resettable-timeout inactivity auto-lock, Anti-Coercion Unlock Modes (`biometric_only`, `passphrase_only`, `biometric_plus_passphrase`), Rust-authoritative Signing Grace Window (`0 | 15 | 30 | 60m`), hardened Master Seed Reveal, and Global Session Revocation kill-switch.
   - *Pillar 3 (Redundancy, Storage & Updates)*: `.iyoubackup` export/restore, `tauri-plugin-updater` release vetting (`UpdateVettingModal`) + rollback, and Danger Zone **Factory Wipe Vault** (leaves vault `Uninitialized` and returns immediately to `FirstRunGateway`).
3. **`🖥️ Node Services` (`ServiceSwitchPanel.tsx` — 3 Consolidated Sub-Views)**:
   - `⚙️ Services & Sync`: Collapsible `SovereigntyStatusPanel`, `SovereignFootprint`, daemon switchboard (`:9001`, `:9002`, `:9003`, `:5222`), SigBridge TLS Diagnostics Strip (Local Enclave CA trust/revoke, `"tls://status-changed"` live updates, **"↻ Refresh TLS Bundle"** OTA trigger), Sync to Home, and **Own-Author Relay Mirror** (`"mirror://author-synced"` counters + **"↻ Mirror My Relay Posts"**).
   - `🗄️ Media & Audit`: `BlossomBrowser` + collapsible `GovernanceAuditor`.
   - `📨 Invites & Admin`: `InviteManager` (`RFC-002`) + collapsible `AdminPanel` (`RFC-003`).
4. **`🛠️ Developer Tools` (`DeveloperTools.tsx`, Developer Mode Only)**:
   - `SovereignSigner` ad-hoc challenge signer and Local XMPP Loopback Harness (`:5222`).

### 4.3 System Tray / App Menu Quick Actions & Native Webview Zoom (`tray.rs`, `lib.rs`, `App.tsx`)
- The system tray menu and the macOS/desktop app menu both expose **Encrypted Share (file.iyou.me)...** (`id: "encrypted_share"`). Triggering it shows/focuses the main window and emits `enclave://open-encrypted-share`; `App.tsx` opens `QuickDispatchModal` directly on the `🔒 Encrypted Share` tab when unlocked, or keeps the unlock overlay up and remembers the pending open intent until unlock.
- Native webview zoom is driven from the View menu (`zoom_in` / `zoom_out` / `zoom_actual`, `CmdOrCtrl + +`, `CmdOrCtrl + -`, `CmdOrCtrl + 0`) through a clamped `0.75..=2.0` zoom level applied via `window.set_zoom`.

---

## 5. WebSocket Bridge Protocol (`wss://home.iyou.me:9001`)

The Signature Bridge terminates TLS via `LiveTlsState` (runtime `production.{crt,key}`, opt-in per-device Local Enclave CA `local_ca.{crt,key}` with 24h in-memory leaf rotation, or zero-disk `rcgen` fallback — **zero bundled private keys, SEC-002**). All PNA pre-flights, HTTP probes, and WebSocket upgrades enforce `Host` validation (`home.iyou.me:9001`, `127.0.0.1:9001`, `localhost:9001`, `[::1]:9001`) and the strict `*.iyou.me` `Origin` allowlist (plaintext `http://localhost:*` gated behind debug or `allow_localhost_dev_origins`), narrowed `Access-Control-Allow-Headers`, `Vary: Origin`, and `5s` TLS handshake timeout (`SEC-006`).

### 5.1 Inbound Frame Dispatch Matrix

| Inbound Wire Type | Protocol / Application | Enclave Behavior & Response |
|---|---|---|
| `ping` | Keepalive | Responds with `{"type":"pong"}`. |
| `get_profile` | All Satellites | Returns secret-free `PublicProfileProjection` (`did`, `nostr_pubkey_hex`, `handle`, `avatar_url`, etc.). Never exposes Level 0 Anchor. |
| `list_profiles` / `LIST_PERSONAS` | Satellite Selector | Returns `personas_list` array of bridge-exposable personas (`level >= 1`, non-anchor). |
| `set_active_profile` / `switch_persona` | Satellite Re-anchoring | Enclave-lock gated (`ERR_ENCLAVE_LOCKED`); switches active persona in vault, emits `profile://changed`, and broadcasts `profile_sync` to all open satellite tabs (RFC-006 §9). |
| `SET_PROFILE_METADATA` | Satellite Profile Claim | Validates handle regex, derives `nip05`, persists atomically to `vault.json`, emits `profile_sync` echo + broadcast. Fails closed with `ERR_AIR_GAP_VIOLATION` on Level 0. |
| `SIGN_HANDLE_CLAIM` | RFC-006 Handle Proof | Signs `iyou-handle-claim/v1:<did>:<handle>:<nip05>` via grace policy or explicit `WsSignPopup`; rejects Level 0 (`ERR_AIR_GAP_VIOLATION`). |
| `RESOLVE_PEER_ALIASES` | Contact Enclave Lens | Reads `contacts.json` (max 256 keys). Returns `{ matches: {...}, unknown: [...] }` without touching root keys. |
| `OFFLINE_CHALLENGE_VERIFY` | SEC-004 Offline Auth | Signs time-bounded (`<= 300s`) VP under grace policy or `WsSignPopup`; returns `OFFLINE_CHALLENGE_RESPONSE` (`verifiablePresentation` + backward-compatible `vp`). |
| `sign` / `sign_raw` | OIDC / Auth | Evaluates Rust `GraceSession` policy; auto-signs routine `https://*.iyou.me` requests or queues `WsSignPopup` (sending `signing_pending`) and returns VP. |
| `sign_event` | Nostr NIP-01 | Evaluates Rust `GraceSession` policy (routine kinds `1`/`7`/`20`/`22`/`1063`/`30315` and non-destructive Blossom `24242` `upload`/`get`/`list` eligible; destructive `24242` `delete`/missing-`t` and sensitive kinds `{0,1112,1604,1605,9113,9114,24133,30023}` always prompt), signs via `sign_raw`, strictly rejects Level 0. |
| `sign_credential` | W3C VCs | Always requires explicit `WsSignPopup` confirmation (sends `signing_pending`), signs VC with Ed25519. |
| `POLY_CREDENTIAL_REQUEST` | `iyou_poly` | Always requires explicit `WsSignPopup` confirmation (`PopupGuard`, sends `signing_pending`), returns selected VP. |
| `OMNI_SIGN_REQUEST` (`POLY_V2`) | `iyou_poly` Governance | Always requires explicit `WsSignPopup` confirmation regardless of grace window (sends `signing_pending`), signs Kind 1112 governance ballot with Ed25519. |
| `DERIVE_EPHEMERAL_BURNER` | Burner Provisioning | Enclave-lock gated; derives and persists a new Level 2 burner persona and returns its public projection. |
| `SYNC_TO_HOME_REQUEST` | Satellite Mirroring | Ingests batch Nostr events into local SQLite (`:9003`), mirrors Blossom media blobs (`:9002`), updates sync high-water mark. |
| `ENCLAVE_ATTESTATION_REQUEST` | SEC-006 Identity Pinning | Returns `BRIDGE_HELLO` (`nonce`, `enclave_did`, `cert_spki_sha256`, `locked`, `issued_at`, L1 Ed25519 `sig` over `"{nonce}\0{enclave_did}\0{cert_spki_sha256}\0{issued_at}"` when unlocked; `locked: true, enclave_did: null, sig: null` when locked). |
| `ENCLAVE_DIAGNOSTIC_QUERY` | Diagnostic Probes | Evaluates daemon health, key custody, gossip mesh, and backup freshness without leaking private keys. |

### 5.2 Outbound Push Frames (`WsState`)
- `profile_sync`: Fan-out to every client in `WsState.broadcast_clients` when active persona or profile metadata changes.
- `enclave_lock_state`: Fan-out `{ type: "enclave_lock_state", locked, grace_active, grace_remaining_secs }` on every lock/unlock/grace state transition (`SEC-005`).
- `signing_pending`: Targeted delivery `{ type: "signing_pending", req_id, requires_approval: true, action, reason }` exclusively to the requesting `conn_id` whenever a request is queued for manual `WsSignPopup` review (`SEC-005`).

---

## 6. Complete Tauri IPC Command Reference

All commands below match `tauri::generate_handler!` in `src-tauri/src/lib.rs`.

### Vault Lifecycle, Onboarding & Backup (`RFC-001`)
- `get_vault_status`: Read-only query returning `"Uninitialized" | "Ready" | "Corrupt"`. Never creates files.
- `generate_did`: Bootstraps dual identities (Level 0 Anchor + Level 1 Primary) from a fresh 32-byte root seed.
- `import_did`: Imports an existing identity from a 32-byte base58 seed.
- `bootstrap_from_seed`: Re-derives L0+L1 deterministically from a 64-char hex / `0x`-hex / base58 seed; refuses to overwrite an existing vault.
- `start_ready_services`: Ready-gated bootstrap spawning SigBridge (`:9001`), auto-start daemons, `PairingMesh`, and `AuthorMirror`.
- `set_seed_backup_confirmed`: Records completion of the cold seed backup ceremony.
- `reveal_master_seed`: Returns master hex root seed for high-assurance display (enclave-lock gated).
- `create_vault_backup`: Exports password-encrypted `.iyoubackup` archive bytes (vault, contacts, pairing, preferences, and `ledgers/`).
- `restore_vault_backup`: Restores vault, contacts, pairing, preferences, and `ledgers/` from encrypted archive bytes.
- `wipe_and_regenerate_vault`: Fail-closed factory wipe (requires unlocked enclave); zeroizes memory, removes `vault.json`, `contacts.json`, `paired_devices.json`, `pairing.json`, `persona_cache.json`, stops `AuthorMirror`, resets lock/onboarding flags while preserving theme & Simple Mode, emits `vault://wiped` + `profile://changed` (`null`), and leaves `VaultStatus::Uninitialized` so `App.tsx` routes immediately to `FirstRunGateway`.
- `record_backup_timestamp`: Updates `last_backup_at` timestamp in preferences.

### Persona & Identity Derivations (`RFC-006`)
- `get_active_did`: Returns active DID string (defaults to Level 1 Primary).
- `get_active_profile`: Returns active `Profile` object.
- `list_profiles`: Lists all personas with tier level, derivation index, and RFC-006 metadata.
- `add_profile`: Derives a new Level 2+ burner persona at next unused index.
- `create_ephemeral_burner_cmd`: Creates a contextual Level 2 ephemeral burner persona.
- `set_active_profile`: Sets active profile, persists to `preferences.json`, and fans out `profile_sync`.
- `activate_persona`: Activates a persona profile by `profile_id`.
- `remove_profile`: Deletes a Level 2+ burner persona (structurally blocked on Level 0 Anchor).
- `rotate_primary_persona`: Break-glass rotation tombstoning current Primary to Level 2 and deriving a new Primary at `max(indices) + 1`.
- `set_profile_metadata`: Scoped write to public profile metadata (`handle`, `display_name`, `avatar_url`, `banner_url`, `bio`); derives `nip05`, fails closed on Level 0 (`ERR_AIR_GAP_VIOLATION`), and fans out `profile_sync`.
- `reconcile_profile_handles`: Pull-reconciles non-L0 persona `@handle` / `nip05` records against `iyou_link`.
- `sign_handle_claim`: Signs an Ed25519 `iyou-handle-claim/v1` proof for a non-L0 persona.
- `sign_auth_challenge`: Signs an OIDC/VP authentication challenge with the active persona.
- `get_public_did_document`: Resolves public W3C DID document JSON.
- `list_roles` / `create_role_profile`: Lists and derives Level 3 accredited role profiles (`vault.roles`).
- `list_businesses` / `create_business_profile`: Lists and derives Level 4 commerce profiles (`vault.businesses`).

### Compliance & Neutral Age Gate (`RFC-004`)
- `classify_age`: Computes sealed `AgeTier` (`child`, `teen`, `adult`) from birth month/year; enables Teen protective defaults.
- `get_age_tier`: Reads sealed `Option<AgeTier>` from `preferences.json`.
- `record_disclaimer_audit`: Appends enclave-sealed legal disclaimer entry to `disclaimer_audit.json`.

### Invites & Capability Tokens (`RFC-002`)
- `create_invite_token`: Mints an L1-signed `InviteCapabilityToken` (Admin/Genesis uncapped; Member quota-capped).
- `list_invites`: Lists invite records from `invites.db` with computed status pills.
- `revoke_invite`: Tombstones invite nonce and refunds quota slot when `uses_count == 0`.
- `validate_invite_token`: Evaluates schema → expiry → signature → revocation → budget → replay.
- `get_issuer_status`: Returns caller role, quota ceiling (`None` when uncapped), vetting threshold, and `is_genesis`.
- `set_issuer_role`: Admin role assignment in `invites.db`.
- `set_vetting_threshold`: Updates clamped `invite_min_contacts` (1–50) in `preferences.json`.
- `render_invite_qr`: Builds canonical `https://iyou.me/airlock/?invite=<base64url>` link + PNG QR data URL.

### Operator Moderation & Admin (`RFC-003`)
- `admin_probe`: Verifies operator admin authorization for a satellite.
- `admin_list_members` / `admin_list_bans` / `admin_list_actions`: Projects invite-graph members, active bans, and append-only audit logs from `moderation.db`.
- `admin_sever` / `admin_ban` / `admin_unban` / `admin_purge`: Live WebSocket severing, immutable bans (`kind: 1604`), soft unban, and T1/T2/T3 tombstone purges (`kind: 1605`).

### Family, Custodial Pods & Dependent Stage 3 Graduation (`RFC-005` & `OMNI-DEP-GRAD-SPEC-V1`)
- `bind_child_pod` / `list_child_pods` / `emancipate_child_pod`: Registers, lists, and emancipates RFC-005 edge child pods.
- `generate_pod_escrow_shares` / `verify_and_reconstruct_escrow`: 2-of-3 GF(2⁸) Shamir share generation and threshold recovery.
- `create_supervisory_grant` / `revoke_supervisory_grant`: Issues and revokes `kind: 9114` supervisory capability grants.
- `generate_transit_keypair` / `process_graduation_ingest` / `activate_sovereign_identity`: Ephemeral X25519 graduation transit handshake.
- `create_dependent_profile` / `list_dependents`: Derives monotonic `DependentProfile` records under `m/iyou/dependent/<index>` with `AgeBracketCredential`.
- `export_dependent_leaf_bundle` / `get_dependent_provisioning_bundle`: Exports leaf-only `DependentProvisioningBundle` (fails closed on revoked dependents; asserts zero parent root seed/key leakage).
- `revoke_dependent_profile`: Enclave-lock gated; sets `revoked = true` and blocks subsequent export/graduation (fails closed on Stage 3 graduated identities).
- `graduate_dependent_to_sovereign`: Enclave-lock gated; validates 18+ majority, advances `custody_stage = 3` + `graduated_at`, signs `SovereignGraduationCredential`, emits `profile://changed`, and returns leaf-only Stage 3 bundle.
- `import_graduated_dependent`: Standalone child Import-Not-Rederive bootstrap; verifies Ed25519 + secp256k1 leaf keys byte-for-byte (`Zeroizing`), generates an independent `OsRng` root seed + L0 Anchor, installs leaf keys onto `"primary"` (`imported_seed_b58` / `imported_nostr_sk_hex`), saves `vault.json` + `persona_cache.json`, hydrates `ServiceState`, and emits `vault://initialized` + `profile://changed`.

### Contact Enclave & Selective Disclosure
- `list_contacts` / `upsert_contact` / `delete_contact`: Manages `contacts.json` petnames and trust tiers.
- `bootstrap_sponsor_contact`: Idempotently seeds sponsor contact from invite admission.
- `generate_disclosure_card` / `import_disclosure_card`: Signs and imports selective disclosure cards (L0 excluded).
- `resolve_peer_aliases`: Resolves alias metadata for up to 256 pubkeys.
- `revoke_contact_attestation`: Enclave-lock gated; revokes contact attestation and broadcasts `kind: 9113`.

### Mobile Pairing & Bidirectional Sync (`pairing.rs`, `pairing_transport.rs`)
- `pair_begin` / `pair_cancel` / `pair_process_offline_response`: Starts/cancels X25519 pairing (`iyouhome://pair`) and parses offline mobile responses.
- `pair_seal_seed_for_device` / `pair_reauthorize_device` / `pair_confirm`: Seals `PairingManifestV2` (`HKDF-SHA256` `iyou-home/pair/v1` + `AES-256-GCM`) and registers companions in `pairing.json`.
- `pair_list_devices` / `pair_revoke_device` / `pair_remove_device`: Lists, revokes, and removes paired companions.
- `pair_import_mobile_delta` / `pair_import_mobile_delta_uri`: Unified dual-path (`Path R` / `Path S`) ingestion of `PendingSyncItem` deltas with L2 `derivation_index` collision reallocation (`max + 1`).
- `pair_publish_manifest_sync`: Publishes encrypted addressable `kind: 30078` manifests (`d = iyou-home-manifest-sync:<l1_did>` canonical target first, plus legacy device DIDs).
- `pair_export_manifest_sync_qr`: Seals offline `iyouhome://manifest-sync` QR code for a registered `device_did`, `"l1"`, `"canonical"`, or `l1_did`.

### Network, Encrypted Share & Sync Mesh (`network.rs`, `file_share.rs`, `pairing_transport.rs`)
- `probe_socks5_proxy`: Probes SOCKS5 reachability for the Network & Tor card (`127.0.0.1:9050` then `127.0.0.1:9150` when `endpoint` is `None`, or a supplied `host:port`) with a `500ms` connect timeout, returning `{ reachable, endpoint, latency_ms }`.
- `create_encrypted_file_share`: Encrypts a local file or folder (`IYOUFILE v1` `<= 8 MiB`, streaming `IYOUFILE_CHUNKED_V2` beyond), pins to local Blossom `:9002`, optionally uploads via `BUD-02` to `cdn.iyou.me`, registers with `file.iyou.me`, and returns the share URL with the zero-knowledge `#fragment` DEK. Enclave-lock gated; `ERR_ANCHOR_AIRGAPPED` on Level 0.
- `get_pairing_mesh_status`: Returns the live persistent pairing mesh listener snapshot (`{ state: "connecting" | "subscribed" | "reconnecting" | "offline", relay, error? }`), also pushed as `pair://mesh-status`.

### Messaging & OMEMO
- `get_chat_session_credentials`: Resolves local XMPP `:5222` credentials bound to Level 1 persona.
- `omemo_publish_bundle` / `omemo_fetch_peer_bundle` / `omemo_list_devices`: Manages OMEMO Double Ratchet bundles in `omemo_store.json`.

### Credentials & Governance
- `save_credential` / `import_verifiable_credential` / `store_credential` / `get_credentials` / `delete_credential`: W3C VC storage and structural validation.
- `link_credential_to_profile_cmd` / `unlink_credential_from_profile_cmd` / `get_profile_credentials_cmd`: Links/unlinks stored VCs to L1/L2+ personas for Port `9001` presentations.
- `sync_vote_records` / `get_vote_history` / `calculate_vote_merkle_root` / `sync_poll_ledger`: Governance ballot ledger (`poll_ledger.json`) and second-preimage-resistant SHA-256 Merkle verification.

### Services, Own-Author Mirror, Relays & Media
- `get_service_statuses` / `toggle_service` / `get_auto_start_settings` / `set_auto_start`: Daemon lifecycle switchboard.
- `get_sync_status` / `trigger_manual_sync`: Local note/blob sync telemetry and manual Sync-to-Home trigger.
- `sync_own_author_events_now`: Enclave-lock gated one-shot `REQ` → `EOSE` own-author mirror catch-up (`L1`/`L2+` only, BIP-340 verified, SQLite `:9003` + SHA-256 Blossom `:9002` mirroring).
- `list_local_blobs` / `delete_local_blob` / `get_local_blobs_count`: Local Blossom `:9002` blob management.
- `dispatch_nostr_event`: Dual-broadcasts Kind `1`, `1063`, or `30023` events to local `:9003` and remote mesh.
- `get_ecosystem_footprint` / `get_enclave_diagnostics`: Aggregates cross-satellite counts and Sovereignty HUD checks.
- `get_relay_mesh` / `add_mesh_relay` / `remove_mesh_relay` / `reset_mesh_relays`: Manages public Nostr gossip relay mesh.

### TLS PKI, Local Root CA & OTA Refresh (`SEC-002`)
- `certs::get_tls_status`: Returns `TlsStatus` (`cert_mode`, `expires_at`, `expires_at_unix`, `is_expired`, `spki_sha256`, `warning`).
- `certs::provision_local_ca`: Enclave-lock gated; generates per-device Local Root CA (`local_ca.{crt,key}` `0600`), installs OS trust (macOS Keychain / Linux & Windows instructions), and hot-reloads `LiveTlsState`.
- `certs::revoke_local_ca`: Enclave-lock gated; revokes Local Root CA from OS trust store, deletes files, and hot-reloads `LiveTlsState`.
- `certs::refresh_tls_cert_bundle`: Fetches, validates (SPKI match, `home.iyou.me` SAN, expiry/monotonicity, Minisign signature against `A4A90C6E8E5ED7EA`), atomically installs `production.{crt,key}`, and hot-reloads `LiveTlsState` (enclave-lock gated when `force == true`).

### WebSocket Bridge Pipeline
- `register_challenge_pipe`: Registers Tauri channel for `WsSignPopup` signing requests.
- `submit_ws_response` / `submit_ws_event_response` / `submit_ws_credential_response` / `submit_ws_credential_presentation` / `submit_ws_offline_challenge_response` / `submit_ws_omni_sign_response` / `submit_ws_handle_claim_response`: Routes approved/denied `WsSignPopup` decisions back to the originating `conn_id` + `req_id`.

### App Lock, Biometrics, Preferences & Updates (`SEC-005`)
- `enclave_lock` / `enclave_unlock` / `set_enclave_locked`: Locks or authenticates unlock (Rust invokes native biometrics directly; rejects unauthenticated `set_enclave_locked(false)`), starts/clears `GraceSession`, emits `enclave://status-changed`, and broadcasts `enclave_lock_state`.
- `enclave_unlock_with_seed`: Constant-time 32-byte Master Seed recovery unlock.
- `verify_fresh_credentials`: Rust-verified fresh re-authentication gate for high-stakes actions.
- `biometrics::verify_biometric_auth`: Native macOS `LAContext` verification with automatic OS-password failover (fails closed on non-macOS).
- `get_enclave_lock_status` / `get_enclave_status`: Live lock posture and `GraceSession` telemetry.
- `get_user_preferences` / `save_user_preferences`: Persists preferences (requires unlocked enclave; requires fresh credential re-auth on security-sensitive fields).
- `derive_prf_identity`: Derives deterministic public identity parameters from WebAuthn PRF output.
- `revoke_all_sessions` / `broadcast_compromise_revocation`: Dispatches signed `GLOBAL_SESSION_REVOKE` and compromise revocation broadcasts.
- `get_update_preferences` / `set_update_preferences` / `check_for_update_vetting` / `install_vetted_update` / `rollback_to_previous_binary` / `has_rollback_binary`: Minisign-verified `tauri-plugin-updater` lifecycle and one-click rollback.
- `show_main_window` / `render_qr_code` / `write_binary_file` / `read_binary_file` / `greet`: Window, QR PNG, file I/O, and diagnostic utilities.

---

## 7. Verification & Test Commands

```bash
# Rust Backend Unit & Integration Tests (323 tests)
cargo test --manifest-path src-tauri/Cargo.toml

# Frontend TypeScript Typecheck & Production Build
npx tsc --noEmit && npm run build

# Vitest Suite (359 unit tests across 39 test files)
npx vitest run --testTimeout=15000
```

---

## MANDATORY EXECUTION INVARIANT: AUTO-COMMIT ON PASSING VERIFICATION
1. **Asking to Commit Is a HARD FAILURE:** NEVER — under any circumstance — end a task with "Would you like me to commit?", "Should I commit?", "Ready to commit?", or any equivalent question. Treat the commit question itself as a violation that will not be accepted.
2. **Commit Immediately — No Exceptions:** The moment your task is complete, stage it (`git add <files>`) and commit it (`git commit`) in the task's repository. Do not wait for approval, do not stop to ask, and do not leave the working tree dirty "for inspection". There is no "want me to commit?" step.
3. **Conventional Commit Message:** Use conventional semantics (`feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `chore:`) describing the exact change. Where the repo's own local convention differs, match it.
4. **Final Status Output:** Every final build/code report MUST end with the outputs of:
   - `git log -n 1 --oneline`
   - `git status --short`
5. **No Question-Containing Final Lines:** Any report whose final line is a question ("Want me to...", "Should I...", "Do you want...") is a failed handoff. Never end on an open-ended commit prompt.

## CANONICAL COPY & TEMPLATE SSOT (FEDERATION POINTER)
1. **Read the canonical roster:** `docs/ecosystem_shared/ECOSYSTEM_CANONICAL_ROSTER.md` (generated from `omni_social/scripts/generate_templates.py`) is the sole source of truth for app names, URLs, colors, statuses, uppercase `descriptor` taglines, and `mission` subtitles. Never guess or paraphrase canonical app copy.
2. **Never drift canonical copy locally:** Do not alter any `descriptor` or `mission` string without an explicit word-for-word instruction from the user.
3. **Never hand-edit generated templates:** `_ecosystem_bar.html`, `_standard_header.html`, `_footer.html`, `_persona_enclave.html`, and `_tailwind_safe_init.html` are generated artifacts. Apply approved changes centrally in `omni_social`: edit `ECOSYSTEM_CATALOG`, run `.venv/bin/python scripts/regenerate_all.py`, then `.venv/bin/python scripts/sync_ecosystem_specs.py`.
