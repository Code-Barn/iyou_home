# TODO — iyou_home (Tauri/Rust Local Enclave)

**Codified from:** `docs/RELEASE_SPEC_V2.md`  
**Last updated:** 2026-12-16 (SOCKS5 / Tor outbound federation proxy with loopback exemption, tray quick-share, `IYOUFILE_CHUNKED_V2` streaming, inbound sync mesh observability)

---

## Day 1 Release Roadmap (Phases 1–10 Complete)

All execution phases are complete and verified across both backend and frontend.

---

### Phase 1: Shell Harmonization & Tab Reordering

> Unify the global frame, reorder tabs by user importance, and gate developer controls.

- [x] **1.1** Add persistent top status bar with live daemon indicators (Bridge, Nostr, Blossom) and active persona pill — visible on all tabs
- [x] **1.2** Expand container width from `800px` to `1024px` (`max-w-5xl`)
- [x] **1.3** Reorder tabs: Messages → Enclave → Credentials → Vault → Services → Governance → Signer
- [x] **1.4** Set default active tab to `enclave` on launch
- [x] **1.5** Extract `ServiceSwitchPanel` from `App.tsx` into `src/components/ServiceSwitchPanel.tsx`
- [x] **1.6** Remove "Coming Soon" entries (IPFS Cloud Archive, Polly) from service list
- [x] **1.7** Hide port numbers behind "Technical Details" disclosure in Services tab
- [x] **1.8** Add service descriptions under each daemon name
- [x] **1.9** Add Developer Mode toggle (footer or `Cmd+Shift+D`) — gates Tab 6/7 visibility and debug controls
- [x] **1.10** Hide "Auto-sign (dev)" checkbox in `WsSignPopup.tsx` behind dev mode
- [x] **1.11** Gate `console.log` statements in `WsSignPopup.tsx` behind `import.meta.env.DEV`
- [x] **1.12** Add icons to all tab labels for visual consistency
- [x] **1.13** Migrate Enclave design tokens (tier colors, status colors, surface colors) into CSS custom properties in `:root`
- [x] **1.14** Migrate Tabs to use shared CSS design tokens

**Verification:** Status bar renders on all tabs. Tab order matches spec. Dev mode toggle hides/shows Manual Signer.

---

### Phase 2: Vault Disaster Recovery Engine

> Build encrypted backup/restore and master seed reveal for identity continuity.

- [x] **2.1** Rename tab from "Backup & Recovery" to "Vault & Recovery"; update heading to "Identity Vault"
- [x] **2.2** Replace "Generate did:key" button with "Create New Vault" + explanatory copy
- [x] **2.3** Remove multi-persona redirect banner from `KeysManager.tsx`
- [x] **2.4** Show persona context (name, level, index) alongside active DID display
- [x] **2.5** Implement Master Seed Reveal modal: typed confirmation (`REVEAL MY SEED`), 10-second countdown, one-time display, auto-dismiss after 30s
- [x] **2.6** Implement `.iyoubackup` encrypted archive export: password-protected (HKDF-SHA256 + AES-256-GCM) packaging of `vault.json` + `contacts.json` + `pairing.json` + `preferences.json` + `ledgers/`
- [x] **2.7** Implement `.iyoubackup` import: password-derived decryption, manifest validation, user-confirmed merge/replace
- [x] **2.8** Move seed import form (DID + Base58 key) behind "Advanced" disclosure toggle
- [x] **2.9** Add unit tests for `.iyoubackup` round-trip: create → export → fresh import → verify profiles match

**Verification:** Export produces valid `.iyoubackup`; import on fresh vault restores all profiles, contacts, and companion files.

---

### Phase 3: Governance & Merkle Consensus Station

> Replace the developer IPFS viewer with a user-facing poll integrity auditor.

- [x] **3.1** Create `src/components/GovernanceAuditor.tsx` with plain-language UI
- [x] **3.2** Implement source selector: Blossom BUD-01 vote snapshot (default) or IPFS CID (advanced)
- [x] **3.3** Implement snapshot fetch and poll summary display (title, vote count, asserted Merkle root)
- [x] **3.4** Implement local Merkle root computation via `invoke("calculate_vote_merkle_root")`
- [x] **3.5** Implement audit result display: green "Verified" badge (match) or red "Tampered" alert with root comparison
- [x] **3.6** Rename tab from "IPFS Cloud Archive" to "Governance Auditor" with ballot icon
- [x] **3.7** Deprecate `IpfsArchiveViewer.tsx` (remove import from `App.tsx`, retain file for reference)
- [x] **3.8** Add persona selector to `TrustAssets.tsx` for browsing credentials across all personas
- [x] **3.9** Add credential type search/filter to `TrustAssets.tsx`
- [x] **3.10** Improve TrustAssets empty state with "How to get credentials" guidance

**Verification:** Governance tab renders with Blossom/IPFS inputs. Merkle audit produces match/mismatch result. TrustAssets shows persona dropdown and filters credentials by type.

---

### Phase 4: Sync-to-Home Local Mirroring Pipeline

> Enable offline-first data residency by mirroring remote events into local daemons.

- [x] **4.1** Implement Bridge batch event ingestion: fetch remote Nostr events (Kinds 1, 1063, 1111, 30023) from upstream relay and write to local SQLite (`:9003`)
- [x] **4.2** Implement Bridge media blob mirroring: fetch content-addressed blobs from upstream Blossom and store locally (`:9002`)
- [x] **4.3** Add sync status indicator to Services tab and Global Status Bar: "Last synced: {timestamp}"
- [x] **4.4** Implement incremental sync: track high-water mark timestamp, ingest missing events/blobs
- [x] **4.5** Add error handling for upstream unreachable: graceful degradation with local cache fallback

**Verification:** Local Nostr relay contains remote events. Local Blossom contains mirrored blobs. Sync status visible in Services tab and Global Status Bar.

---

### Phase 5: Global Session Revocation & Universal Credential Ingest

> Sovereign session kill-switch and W3C VC structural validation import.

- [x] **5.1** Implement `build_session_revocation_payload` in `vault.rs`: generates signed `GLOBAL_SESSION_REVOKE` token using Level 1 Ed25519 key
- [x] **5.2** Add `revoke_all_sessions` Tauri IPC command: HTTP POST signed revocation envelope to `https://iyou.me/api/auth/revoke-all/`
- [x] **5.3** Add "Active Web Sessions" Kill-Switch card and confirmation modal in `KeysManager.tsx`
- [x] **5.4** Add Sovereign Data Redundancy banner to `KeysManager.tsx` explaining local export, home Blossom node, and public Nostr relays
- [x] **5.5** Move manual vault re-initialization into high-friction collapsed Danger Zone at bottom of `KeysManager.tsx`
- [x] **5.6** Implement `add_credential_to_profile` in `vault.rs`: verifies W3C structural integrity (`@context`, `type`, `issuer`, `credentialSubject`, `proof`) with deduplication
- [x] **5.7** Add `import_verifiable_credential` Tauri IPC command
- [x] **5.8** Add `[ + Import Credential ]` modal in `TrustAssets.tsx` with JSON textarea and `.json` file upload support

**Verification:** Revocation dispatches signed envelope. W3C VCs import cleanly with validation.

---

### Phase 6: Split-Pane OMEMO Chat & XMPP Mesh

> Peer-to-peer encrypted messaging over local loopback Prosody daemon.

- [x] **6.1** Embedded Prosody XMPP daemon with WebSocket transport (`:5222`)
- [x] **6.2** OMEMO Double Ratchet session negotiation and bundle publishing (`omemo_publish_bundle`, `omemo_fetch_peer_bundle`)
- [x] **6.3** Split-pane Messages tab UI (`MessagesTab.tsx`) with real-time thread persistence and JID resolution (shelved to Developer Tools `Local XMPP Loopback Harness (:5222)`; primary messaging consolidated into standalone `iyou_chat`)
- [x] **6.4** SASL PLAIN authentication bound to Level 1 persona hex key

---

### Phase 7: Mobile QR Pairing Station

> ECDH-sealed root seed transfer to mobile satellites.

- [x] **7.1** `pair_begin` ephemeral X25519 keypair generation and `iyouhome://pair` deep link formatting
- [x] **7.2** `pair_seal_seed_for_device` HKDF-SHA256 domain separated AES-256-GCM encryption
- [x] **7.3** `pair_confirm`, `pair_list_devices`, and `pair_revoke_device` in `pairing.rs`
- [x] **7.4** `PairingModal.tsx` QR code rendering and paired device management UI

---

### Phase 8: Offline Media Vault (Blossom Browser)

> Content-addressed personal data store browser.

- [x] **8.1** Embedded `BlossomBrowser.tsx` in Services tab
- [x] **8.2** Local blob enumeration (`list_local_blobs`), deletion (`delete_local_blob`), and storage tallying
- [x] **8.3** Copyable SHA-256 BUD-01 media links and direct browser preview

---

### Phase 9: Enclave Access Security & Vault Preservation

> Gate device and vault access behind physical identity checks; make disaster recovery archives complete.

- [x] **9.1** First-Run Master Seed Confirmation: Interactive onboarding challenge (`FirstRunSeedGate.tsx`) requiring users to verify seed words or acknowledgment before dashboard access.
- [x] **9.2** OS Biometric / PIN App Lock: Local screen guard (`AppLockOverlay.tsx`) on launch and wake; configurable inactivity auto-lock (5m, 15m, 1h, Never).
- [x] **9.3** Dynamic `.iyoubackup` Ledger Bundling: Archives all files in `{app_data}/ledgers/` dynamically alongside vault, contacts, pairing, and preferences.
- [x] **9.4** Vault Re-Authentication Gate: Prompts for PIN or biometric verification on high-stakes actions.

---

### Phase 10: Mesh Publishing, Governance & Data Footprint

> Publish to the local mesh, verify integrity from the default Blossom-first lens, and surface the sovereign data footprint.

- [x] **10.1** Quick Dispatch Modal (`QuickDispatchModal.tsx`): Top-bar `[ ✍️ Dispatch ]` action supporting Kind 1 text notes, Kind 1063 Blossom uploads, and Kind 30023 civic polls (dual-broadcast to `:9003` and remote mesh).
- [x] **10.2** Blossom-First Governance Auditor: Blossom BUD-01 / local Merkle root verification as default, with IPFS toggle.
- [x] **10.3** Offline Sovereign Footprint (`SovereignFootprint.tsx`): Metric tile matrix displaying local counts across satellites with deep links.
- [x] **10.4** Private Enclave Sovereignty HUD (`SovereigntyStatusPanel.tsx`): 5-check capability matrix with one-click fix buttons and loopback diagnostic probes.

---

## Active Roadmap (Phases 11 & 12)

### Phase 11: Services Layout Reorganization & Dynamic TLS Maintenance
- [x] **11.1** Collapsible Sovereignty HUD: Compact 40px summary banner default (`🟢 Sovereign Node Healthy · 5/5 Checks Passed`), expanding to full diagnostic matrix on toggle.
- [x] **11.2** Sovereign Footprint Grid Elevation: Position the local data matrix prominently at the top of the Services tab directly beneath the HUD banner.
- [x] **11.3** Segmented Sub-Tabs in Services: 2-segment sub-view switcher below the footprint grid:
  - `[ ⚙️ Daemons & Protocols ]`: Status cards and toggle switches for `:9001`, `:9002`, `:9003`, `:5222` and Sync-to-Home controls.
  - `[ 🗄️ Offline Media Vault ]`: Blossom media browser thumbnail grid, details drawer, and delete routes.
- [x] **11.4** Dev-Mode TLS Certificate Auto-Staging: Ensure `certs.rs` automatically stages bundled cert/key assets to `~/Library/Application Support/com.byers-brands.iyou-home/certs/` with `0o600` permissions on boot in debug environments.
- [x] **11.5** Over-The-Air (OTA) Certificate Refresher: Background task checking `production.crt` expiration on boot and every 7 days while unlocked; if validity is `< 20 days` or expired, securely fetch the Minisign-verified cert bundle from `https://iyou.me/api/v1/enclave/cert-bundle/`, verify SPKI + `home.iyou.me` SAN + expiry, stage atomically (`0600`), and hot-reload `LiveTlsState` across `:9001` and `:5222`.

### Phase 12: Sovereign Auto-Updater & Cryptographic Release Vetting
- [x] **12.1** Tauri v2 Updater Integration: Add `tauri-plugin-updater` backed by Minisign public key verification against `updates.iyou.me/home/latest.json`.
- [x] **12.2** User-Configurable Update Policies: Store update preferences in `preferences.json`:
  - `Air-Gapped / Locked`: Never polls update servers.
  - `Manual Review (Notify Only)`: Polls only on explicit menu click or surfaces a subtle non-intrusive status badge.
  - `Automatic`: Background fetch with prompt to restart.
- [x] **12.3** Pre-Install Cryptographic Vetting Modal: High-transparency release dialog displaying version, git commit hash, binary SHA-256 hash, raw Minisign signature, and commit diff link (`[ View Source Diff ↗ ]`) before executing installation.
- [x] **12.4** One-Click Binary Rollback: Stage the prior binary to `{app_data}/bin/iyou-home.previous` during updates, providing a recovery rollback button in the Danger Zone.

---

### Phase 13: Sovereign Packaging & Self-Hosted Build Automation
> Verified end-to-end on `dc13` (2026-09-12): clean `npm run tauri build` produces the canonical `iyou-home_0.2.0_amd64.{deb,AppImage}` matrix; checksums recorded in `docs/RELEASE_SPEC_V2.md` §10.1.1.

- [x] **13.1** Self-Hosted Linux CI Workflow: Dedicated `.github/workflows/release.yml` running on sovereign `dc13` metal runner (`[self-hosted, linux, dc13, tauri-builder]`), building `.deb` & `.AppImage` with `SHA256SUMS_LINUX.txt`.
- [x] **13.2** macOS Universal & Architecture-Specific Helpers: Added `npm run tauri:build:universal`, `npm run tauri:build:arm64`, and `npm run tauri:build:x64` scripts to `package.json`.
- [x] **13.3** Core 8 Footprint & Extended Mesh Drawer: 8-satellite primary matrix + 5-satellite collapsible drawer with live ledger scanning.
- [x] **13.4** `did_rust` Submodule CI Resolution: `.gitmodules` URL migrated to canonical HTTPS mirror (`https://github.com/Code-Barn/did_rust.git`) and checkout step updated to `actions/checkout@v4` with `submodules: recursive`, unblocking the runner's path-dependency build.

---

### Phase 14: Bridge Persona Discovery & Switching
> Expose `list_profiles` / persona switching to bridge clients (`bridge_client.js`).

- [x] **14.1** Wire `list_profiles` / `LIST_PERSONAS` inbound frames in `bridge.rs`: enumerate all stored personas, strictly filtering Level 0 / Index 0 / system-reserved rows (Air-Gap Invariant).
- [x] **14.2** Emit `PublicPersonaSummary` (public metadata only — never credential or key material) for each L1 and L2+ persona and reply with a `personas_list` frame (the type `bridge_client.js` recognizes) carrying both `personas` and `profiles` keys for backward/forward compatibility.
- [x] **14.3** Wire `set_active_profile` / `SET_ACTIVE_PROFILE` / `SET_ACTIVE_PERSONA` / `switch_persona` inbound frames: resolve target by `profile_id` (fallback `did`), reject Level 0 / system-reserved activation, persist the active persona, and broadcast an immediate `profile_sync` frame to the connected client.
- [x] **14.4** Add unit tests covering persona enumeration filtering and clean (non-panicking) failure on invalid / Level 0 activation.

---

### Phase 15: v0.3.0 Architecture Reorganization & Enclave Lock Hardening
> Consolidated 3-Tab Sovereign Cockpit, Rust fail-closed lock enforcement, anti-coercion gates, and zero-secret persona cache.

- [x] **15.1** Default-Locked Startup: Ready vaults initialize in a locked posture (`enclave_locked = true`), keeping keys sealed on disk until explicit authentication.
- [x] **15.2** Anti-Coercion Modes: Three selectable security postures (`biometric_only`, `passphrase_only` with OS biometrics suppressed, `biometric_plus_passphrase` 2FA).
- [x] **15.3** Local Gate Cryptographic Envelope (`v2`): Argon2id KDF (`64 MiB`, `t=3`, `p=1`) -> HKDF-SHA256 (`b"iyou-mobile/local-gate/v1"`) -> AES-256-GCM authenticated wrapping.
- [x] **15.4** Zero-Secret Cold-Boot Persona Cache: `persona_cache.json` populated on vault mutations, enabling persona rendering and contact lookups while locked.
- [x] **15.5** Fail-Closed Bridge & IPC Protection: Mutating requests on `:9001` reject with `ERR_ENCLAVE_LOCKED` while locked. Read-only Blossom (`:9002`) and Nostr (`:9003`) remain active.
- [x] **15.6** Project Zero Air-Gap & Revocation: Level 0 air-gap protection (`ERR_ANCHOR_AIRGAPPED`), Nostr Kind 9113 attestation revocation ingestion on relay mesh, and `is_dependent_leaf` boundary enforcement.
- [x] **15.7** 3-Tab Consolidation: Primary navigation organized into `🛡️ Enclave`, `🔑 Vault & Security`, and `🖥️ Node Services`.
- [x] **15.8** UI & Posture Polish: Lock Posture Pulse in global header with instant `🔒 Lock`, high-contrast `EnclaveSegmentedPill`, and Daylight/Obsidian theme support.

---

### Phase 16: Pre-Beta Hardening, Real Tauri Updater & Workstation Polish (`v0.2.16`–`v0.2.19`)
> Deduplicated Enclave IA, 3-sub-tab Node Services, native macOS biometric failover, real `tauri-plugin-updater` `latest.json` signing, and beta UX polish.

- [x] **16.1** Enclave & Node Services Consolidation (`v0.2.16`): Removed duplicate static L0/L1/L2 hero stat row in `ProjectZero.tsx`, consolidated `Node Services` into 3 intent-based sub-tabs (`Services & Sync`, `Media & Audit` with collapsible `GovernanceAuditor`, `Invites & Admin` with collapsible `AdminPanel`), fixed linked L1→L2 VC presentations in `submit_ws_credential_presentation`, and pruned orphaned `IpfsArchiveViewer.tsx`.
- [x] **16.2** Self-Hosted CI & Release Hardening (`v0.2.16`–`v0.2.17`): Pre-bump pre-flight checks, automatic `ProxyJump k3s` fallback for `dc13`/`qnap`, `--mac-only` flag, and dedicated `.github/workflows/build-linux.yml` on self-hosted `dc13` (`permissions: contents: write`, incremental `/home/dc13/build-cache/target`).
- [x] **16.3** `WKWebView` Wipe Modal, macOS Biometric Failover & Seed Recovery (`v0.2.17`): Added fail-closed `wipe_and_regenerate_vault` command + portaled `WIPE VAULT` confirmation modal (and inline companion revocation in `PairedDeviceList.tsx`), fixed macOS `LAContext` to fail over from `LAPolicyDeviceOwnerAuthenticationWithBiometrics` to `LAPolicyDeviceOwnerAuthentication` with structured `ERR_BIOMETRIC_*` codes, removed broken WebAuthn PRF fallthrough in `AppLockOverlay.tsx`, hid PIN input behind `Use PIN instead` in `biometric_only` mode, and added constant-time `enclave_unlock_with_seed` recovery.
- [x] **16.4** Real `tauri-plugin-updater` & Minisign `latest.json` Pipeline (`v0.2.18`): Enabled `bundle.createUpdaterArtifacts: true` + `updater:default` capability, wired `check_for_update_vetting` and `install_vetted_update` to `tauri_plugin_updater::UpdaterExt` with rollback staging + `app.restart()`, exported `TAURI_SIGNING_PRIVATE_KEY` in `scripts/release.sh` and CI workflows, generated signed Tauri v2 `latest.json`, fixed `UpdateVettingModal` compare URL (`Code-Barn/iyou_home`), and added tray/menu update feedback toast.
- [x] **16.5** Beta Polish Bundle (`v0.2.19`): Dynamic commit-derived release notes in `latest.json`, post-update `WhatsNewBanner` (`localStorage["iyou_last_seen_version"]`), global workstation keyboard shortcuts (`Cmd/Ctrl+L`, `Cmd/Ctrl+1–4`, `?` cheat-sheet modal), and `256×256` optimized `app-icon.png`.

---

### Phase 17: Security Hardening, Bidirectional Sync, Dependent Graduation & Self-Healing Mirror
> Completed `SEC-002`, `SEC-005`, `SEC-006`, bidirectional mobile sync, mobile-first gateway recovery, Stage 3 dependent graduation, and background own-author mirroring.

- [x] **17.1** Rust-Authoritative Auto-Sign Grace Window & Gate Hardening (`grace.rs`, `bridge.rs`, `biometrics.rs`, `lib.rs`): Closed `Level 0` anchor signing gap, enforced lock guards on profile switching and security preferences, removed spoofable frontend biometric booleans and empty-PIN bypass, implemented memory-only `GraceSession` (`0 | 15 | 30 | 60m`) with macOS sleep/screen-lock and wall-clock jump invalidation, and bound auto-sign strictly to verified `https://*.iyou.me` origins and routine actions.
- [x] **17.2** `SEC-002` Per-Device Local Root CA, X.509 Hygiene & Live TLS Hot-Reload (`certs.rs`, `ServiceSwitchPanel.tsx`): Added `LocalCaManager` (`provision_local_ca` / `revoke_local_ca`), 24h in-memory CA-signed leaf rotation with `IP:::1` SAN, ASN.1 X.509 expiry + `0600` key permission + SPKI diagnostics, shared `LiveTlsState` hot-reload across `:9001` and `:5222`, and Minisign-verified OTA `production.{crt,key}` bundle refresh (`refresh_tls_cert_bundle`, `< 20` days renewal window).
- [x] **17.3** `SEC-006` Dual-Loopback Transport Hardening (`bridge.rs`, `prosody.rs`, `blossom.rs`, `nostr_relay.rs`): Bound all four daemons explicitly to `127.0.0.1` + `[::1]` (`IPV6_V6ONLY`), enforced `Host` + strict `*.iyou.me` `Origin` validation across `:9001`/`:5222`/`:9002`/`:9003` (gating plaintext `http://localhost:*` in release builds behind `allow_localhost_dev_origins`), added signed `BRIDGE_HELLO` enclave attestation, 5s TLS handshake timeout, and NIP-98/BUD-01 auth on Blossom `PUT`/`DELETE`.
- [x] **17.4** `SEC-005` Push Events & Polling Removal (`bridge.rs`, `lib.rs`, `GlobalStatusBar.tsx`, `App.tsx`): Replaced 10s enclave status polling and 5s inactivity polling with `enclave://status-changed`, `enclave://auto-signed`, Port 9001 `enclave_lock_state` / `signing_pending` push frames, and a single resettable inactivity `setTimeout`.
- [x] **17.5** Bidirectional Mobile Sync & Canonical `L1 DID` Manifest Publishing (`pairing_transport.rs`, `pairing.rs`, `lib.rs`): Implemented unified `authorize_sync_delta` (`Path R` pre-pairing DID + `Path S` shared-seed `L1 DID` gated on non-revoked companions), deterministic `derivation_index` collision reallocation (`max + 1`), signed `kind: 24133` `iyou-sync-delta-ack` diagnostics, and canonical `L1 DID` `kind: 30078` + `iyouhome://manifest-sync` QR sealing (`HKDF-SHA256` `b"iyou-home/manifest-sync/v1"` + `AES-256-GCM`).
- [x] **17.6** Factory Wipe to `FirstRunGateway` & Mobile-First Onboarding (`lib.rs`, `KeysManager.tsx`, `FirstRunGateway.tsx`): Updated `wipe_and_regenerate_vault` to leave the vault `Uninitialized` (routing immediately back to `FirstRunGateway`) and clarified mobile-first `.iyoubackup`, Master Seed, and Graduated Leaf Bundle adoption paths.
- [x] **17.7** Dependent Stage 3 Sovereign Graduation & Leaf-Bundle Onboarding (`OMNI-DEP-GRAD-SPEC-V1`, `vault.rs`, `lib.rs`, `DependentsManager.tsx`): Added `revoke_dependent_profile`, 18+ majority-enforced `graduate_dependent_to_sovereign` (with `SovereignGraduationCredential` attestation and portaled `GraduationCeremonyModal`), and `import_graduated_dependent` import-not-rederive standalone bootstrap (`imported_seed_b58` / `imported_nostr_sk_hex`).
- [x] **17.8** Background Own-Author Nostr Relay & Blossom Self-Healing Mirror (`vault.rs`, `nostr_relay.rs`, `blossom.rs`, `lib.rs`, `ServiceSwitchPanel.tsx`): Added `collect_mirrorable_nostr_pubkeys` (`L1` + `L2+` only, strictly excluding `L0`/roles/businesses/dependents), background `start_own_author_mirror_loop` with BIP-340 verification and SHA-256-verified Blossom blob mirroring, manual `sync_own_author_events_now` IPC, and live `mirror://author-synced` UI telemetry.

---

### Phase 18: Outbound Federation Privacy & Encrypted Share Streaming
> Optional SOCKS5 / Tor routing for outbound federation with unconditional loopback exemption, plus tray quick-share and `IYOUFILE_CHUNKED_V2` multi-GB streaming parity.

- [x] **18.1** SOCKS5 / Tor Outbound Federation Proxy (`network.rs`, `lib.rs`, `ServiceSwitchPanel.tsx`) (`455537e`): Added `tor_mode` (`disabled` | `auto` | `custom`), `custom_socks_endpoint` (`host:port`, no embedded credentials), and `route_all_outbound` security-sensitive preferences (fresh credential re-auth on change); `is_loopback_exempt` unconditionally bypasses `127.0.0.1` / `localhost` / `[::1]` / `home.iyou.me`; `resolve_active_socks5_endpoint` probes `9050` then `9150` (400ms); `connect_outbound_ws` (SOCKS5 remote DNS + TLS) and `build_outbound_http_client` (`socks5h://` / `.no_proxy()`) now serve the pairing mesh, manifest sync, sync-delta acks, compromise broadcast, own-author mirror, Blossom mirror, OTA refresh, and file-share traffic; `probe_socks5_proxy` IPC backs the **Network & Tor SOCKS5 Proxy** card.
- [x] **18.2** Enclave Share Tray & `IYOUFILE_CHUNKED_V2` Streaming (`tray.rs`, `App.tsx`, `QuickDispatchModal.tsx`, `EncryptedFileSharePanel.tsx`, `file_share.rs`) (`7c6c762`): Added **Encrypted Share (file.iyou.me)...** (`encrypted_share`) to the tray and app menu emitting `enclave://open-encrypted-share` (deep-opens the Encrypted Share tab when unlocked; remembers intent while locked); payloads `> 8 MiB` (or `force_chunked`) now stream as independent 4 MiB AES-256-GCM chunks with deterministic 25-byte `IYOUFILE_CHUNK_V2` AAD, per-chunk Blossom pinning, and a shared-DEK `IYOUFILE v1`-sealed JSON chunk manifest used as the `blossom_sha256` for `file.iyou.me` `/d/` URLs and registration; `enclave://share-progress` drives live `Chunk X / Y` telemetry.

---

## Completed Security Hardening Items

- [x] **SEC-002** — Zero bundled TLS private keys, per-device Local Root CA (`local_ca.{crt,key}`), 24h in-memory ephemeral leaf signing, ASN.1 X.509 expiry/SPKI validation, `LiveTlsState` hot-reload, and Minisign-verified OTA `production.{crt,key}` bundle refresh.
- [x] **SEC-003** — Submodule commit-hash alignment between `iyou_home` and `did_rust`.
- [x] **SEC-005** — Rust-authoritative `GraceSession` + push event lifecycle (`enclave://status-changed`, `enclave://auto-signed`, `enclave_lock_state`, `signing_pending`) eliminating 10s/5s UI polling loops.
- [x] **SEC-006** — Explicit dual-loopback (`127.0.0.1` + `[::1]`) bindings, `Host` + strict `*.iyou.me` `Origin` validation across `:9001`, `:5222`, `:9002`, and `:9003`, signed `BRIDGE_HELLO` attestation, and NIP-98/BUD-01 Blossom write auth.
- [x] **Tray Lifecycle** — Monochrome menu bar icon with macOS template mode and hide-on-close daemon persistence.

---

## Future Backlog (Unbuilt)

- [ ] **Enclave Share Tray Drop Target** — Drag a file/folder directly onto the tray icon (beyond the current tray quick-share menu action) for one-step local Blossom (`:9002`) blob hashing, selective-disclosure signing, and satellite dispatch.

---

## Test & Build Verification

- **Rust Backend Suite (`cargo test --manifest-path src-tauri/Cargo.toml`)**: **323 passed, 0 failed**
- **Frontend Test Suite (`npx vitest run --testTimeout=15000`)**: **359 passed across 39 test files, 0 failed**
- **TypeScript Typecheck (`npx tsc --noEmit`)**: **Clean compilation, 0 errors**
- **Production Bundle (`npm run build`)**: **Vite build complete, 0 errors**
