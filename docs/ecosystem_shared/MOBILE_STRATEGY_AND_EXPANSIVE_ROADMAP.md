# Mobile & PWA Ecosystem Strategy and Expansive Roadmap (`OMNI-MOBILE-STRATEGY-V1`)

**Specification Identifier:** `OMNI-MOBILE-STRATEGY-V1`  
**Version:** `1.1.0`  
**Hub:** `omni_social`  
**Status:** Active Strategy / Future Roadmap (Deferred Track B Implementation)  
**Published:** 2026-12-13  
**Updated:** 2026-12-14  
**Target Implementers:** `omni_social`, `iyou_mobile_swift`, `iyou_mobile_kotlin`, `iyou_noti`, `iyou_chat`, `iyou_meet`, `iyou_idp`, Satellite Fleet  
**Companion Specs:** `SOVEREIGN_ENCLAVE_CORE_SPEC.md` (`OMNI-ENCLAVE-SPEC-V1`), `ENCLAVE_VISUAL_LANGUAGE_SPEC.md` (`OMNI-ENCLAVE-UI-V1`), `NOTIFICATION_SSOT_SPEC.md` (`OMNI-NOTI-SSOT-V1`), `RFC-007-unified-identity-enclave-and-trust-lens.md`, `STANDARD_UI_SPECIFICATION.md`, `COMMUNICATION_ESCALATION_SPEC.md`  
**License:** GPL-3.0-or-later — Copyright (C) 2026 David Byers dba Byers Brands  

---

## Abstract

This specification codifies the `iyou_` federation's two-tier mobile and Progressive Web App (PWA) strategy, its **dual-app / single-core distribution architecture** (no codebase forking), and the phased development plan for a future separate-app **Expansive Sovereign Workspace** (collapsible tabbed Sovereign Browser, unified cross-ecosystem notifications, and always-on `iyou_chat` / `iyou_meet` communications) layered directly on top of the shared **`iyou_enclave_core`** (Swift) and **`:enclave-core`** (Kotlin) modules.

Its core strategic mandate is **additive sovereignty without dilution**: keep the free, permanently focused `iyou_mobile` Pocket Enclave lightweight, auditable, and standards-compliant so standalone mobile PWAs and external third-party ecosystems thrive today, while allowing a future separate App Store / Google Play workspace app to consume the exact same shared cryptographic and state core without bloating or forking the Pocket Enclave.

---

## 1. Two-Tier Mobile Strategy, Dual-App Distribution & Promotion Policy

### 1.1 Tier 1 (Track A · Always Free · Officially Promoted Default): Pocket Enclave + Modular PWA Fleet

The officially promoted default mobile architecture pairs the lightweight, permanently focused native **Pocket Enclave (`iyou_mobile`)** with modular, standalone **Progressive Web Apps (PWAs)** running in standard mobile browsers (iOS Safari, Android Chrome, and Home Screen installs):

- **Standard App (`iyou_mobile` — Track A · Always Free · Permanent Core Focus):**
  - Distributed in `iyou_mobile_swift` (iOS) and `iyou_mobile_kotlin` (Android) as a permanently focused, always-free key-custody signer.
  - Defaults to **`Simple Mode`** (`OMNI-ENCLAVE-SPEC-V1` §1.3) for immediate accessibility, zero browser/super-app bloat, and clear biometric/anti-coercion posture indicators.
  - Enforces hardware-backed root seed custody via pinned `did_rust` / `did_rust_uniffi`, strict **`L0` Anchor air-gap** (`derivation_index == 0`), and first-class **`L1` / `L2+` persona isolation**.
  - Maintains the local graduated contact vault (`contacts.json`, Trust Circles `0` / `0.5` / `1`) and pairwise selective-disclosure cards/ceremonies.
  - Answers out-of-band authentication and signing handoffs strictly via standards-based deep links:
    - **`iyouauth://sign`** — OIDC/PKCE Verifiable Presentation login and cross-persona switching (`POST /auth/challenge/` → `POST /auth/mobile-verify/`).
    - **`iyouauth://sign-event`** — Biometric/PIN-gated Nostr event signing (`window.iyouSignEventWithFallback()`), broadcasting signed events to `wss://relay.iyou.me` and returning cleanly to the calling satellite URL.
- **Standalone Modular PWA Fleet (`*.iyou.me`):**
  - Users install or browse only the satellites they want (`wun`, `chat`, `meet`, `noti`, `file`, `poly`, `link`, `clar`, `dine`, etc.) with zero app-store gatekeeping, instant web deployment, and independent update lifecycles.
  - When `:9001` is unreachable and no native WebView bridge is injected, `_persona_enclave.html` and `bridge_client.js` present the actionable **Mobile / Remote Session** card—preserving active identity metadata (`@handle`, truncated `did:key` / `npub`, 1-click **Copy DID**) and providing a direct **"Switch Persona in `iyou_mobile`"** handoff CTA.

### 1.2 Dual-App / Single-Core Architecture (Zero Forking)

Rather than bloating the free Pocket Enclave into an all-in-one super-app—or forking the mobile codebases—Track A and Track B ship as **two separate mobile applications** backed by **one shared enclave core library** per platform:

```
                   ┌───────────────────────────────────────────┐
                   │   Pinned Rust Core (`did_rust_uniffi`)    │
                   │  BIP-39/HD, L0/L1/L2+, Ed25519/Secp256k1  │
                   └─────────────────────┬─────────────────────┘
                                         │
                   ┌─────────────────────▼─────────────────────┐
                   │ Shared Enclave Core (Single Source)       │
                   │ • iOS: `iyou_enclave_core` (SwiftPM)      │
                   │ • Android: `:enclave-core` (Gradle)       │
                   │ (Crypto, MVI State, Vault, Contacts, Sync)│
                   └──────────┬─────────────────────┬──────────┘
                              │                     │
           ┌──────────────────▼──────────┐ ┌────────▼──────────────────────────┐
           │ Track A: `iyou_mobile`      │ │ Track B: Expansive Workspace App  │
           │ (Standard Pocket Enclave)   │ │ (Separate Store Listing · Deferred)│
           │ • Always Free               │ │ • Optional Premium Tier           │
           │ • Permanent Core Focus      │ │ • Collapsible Tabbed Browser      │
           │ • Simple Mode + Deep Links  │ │ • Native Bridge + Unified Radar   │
           │ • Standalone PWA Companion  │ │ • Always-On `iyou_chat`/`iyou_meet`│
           └─────────────────────────────┘ └───────────────────────────────────┘
```

- **Standard App (`iyou_mobile` — Track A · Always Free · Permanent Core Focus):** Remains permanently lean and focused on hardware key custody, Simple Mode signing, `iyouauth://sign` & `iyouauth://sign-event`, selective disclosure cards, and standalone PWA interoperability. It is **never** encumbered with embedded browser tabs or super-app UX weight.
- **Expansive Workspace App (Track B · Separate Store Listing · Deferred / Optional Premium Tier):** Distributed as a **separate App Store / Google Play application** (enabling independent store positioning, distinct review surfaces, and optional paid pricing) built directly on the exact same **`iyou_enclave_core`** (Swift) and **`:enclave-core`** (Kotlin) modules backed by pinned `did_rust_uniffi`. Neither codebase is forked: all cryptographic primitives, MVI state machines, contact vault logic, and desktop/mobile sync protocols are authored once in the shared core library and consumed by both app shells.
- **Cross-App Vault Portability:** Because separate store applications execute inside distinct OS key sandboxes (separate iOS app containers and Android UIDs/Keystore namespaces), seamless vault continuity between the free `iyou_mobile` Pocket Enclave and the expansive workspace app is supported via:
  1. **Encrypted `.iyoubackup` / `PairingManifestV2` Transfer:** Zero-trust, user-initiated encrypted vault export/import or local pairing transfer between apps.
  2. **Optional Shared Apple Keychain Access Groups (iOS):** Where both apps are signed under the same Apple Developer Team ID and the user explicitly opts in, iOS Keychain Access Groups may streamline cross-app vault handoff without weakening hardware-backed lock enforcement or `L0` air-gap invariants.

### 1.3 External Ecosystem Portability

Keeping the Track A Pocket Enclave simple, free, focused, and strictly aligned with open standards (`did:key`, W3C Verifiable Presentations, BIP-340 Nostr signatures, `iyouauth://` deep links) is a deliberate ecosystem multiplier:

- **Third-Party Adoption:** External native apps, independent community hubs, and non-`iyou_` websites can integrate `iyou_mobile` as a zero-custody DID signer and multi-tier (`L0` / `L1` / `L2+`) identity provider without coupling to `iyou_`-specific browser shells.
- **Zero Simplicity Dilution:** External integrators and everyday users interact with a clean, trustworthy, permanently focused cryptographic wallet rather than an opaque super-app, maximizing security auditability and onboarding clarity.

### 1.4 Graduation & Coexistence Policy (Permanent Non-Deprecation)

1. **Performance-Driven Promotion:** The **Tier 1 Pocket Enclave (`iyou_mobile`) + Modular PWA** workflow remains the officially promoted default recommendation for as long as it is the superior path for usability, reliability, distribution freedom, and security.
2. **Permanent Coexistence Guarantee:** Even after the separate-app Expansive Workspace (Track B, Section 2) ships and potentially becomes a flagship recommendation for power users or mainstream all-in-one onboarding, the free **Track A Pocket Enclave + Standalone PWA** workflow **MUST** remain permanently supported, tested, and actively encouraged.
3. **No Artificial Lock-In:** Satellites **MUST NEVER** degrade Safari/Chrome PWA usability, remove `iyouauth://sign` / `iyouauth://sign-event` fallbacks, or require the Track B Expansive Workspace app to access core features.

---

## 2. Blueprint for the Future Expansive Workspace App (Track B · Deferred)

> [!NOTE]
> The capabilities in this section describe the **separate Track B App Store / Google Play shell** layered over `iyou_enclave_core` / `:enclave-core`. They are **architecturally specified for forward compatibility** and explicitly **deferred for implementation** while active focus remains on Track A hardening/release and `iyou_noti` K3s rollout.

### 2.1 Zero-Dilution Entry & Collapsible Ergonomics

Even inside the separate Expansive Workspace app, adding a rich sovereign browser and comms workspace must never compromise the calm, trustworthy ergonomics of the Simple Signer inherited from the shared core:

- **Simple Signer as Primary Entry Surface:** Cold boot and foreground resume can still center on the familiar **Simple Signer** cockpit (lock status, active persona carousel, Scan QR, My Contact QR, Pair Device, Lock Now) powered by `iyou_enclave_core` / `:enclave-core`.
- **Non-Intrusive Expansion Trigger:** A single, uncluttered **"Browse"** / **"Sign In"** button on the cockpit expands the custom-fitted **Sovereign Browser** workspace.
- **One-Tap Collapse with Zero State Loss:** A dedicated, always-reachable one-tap **Collapse** control immediately returns the user to the Simple Signer while preserving all open browser tabs, scroll positions, form drafts, and active media/comms sessions in memory.

### 2.2 Tabbed Browsing & Spatial Federation Navigation

Inside the Track B separate-app Sovereign Browser shell (`WKWebView` on iOS / `WebView` on Android):

- **Persistent Multi-Tab Workspace:** Users keep multiple `*.iyou.me` satellites and external web pages open side by side, eliminating lost scroll positions, discarded composer drafts, and reload thrashing when switching between satellites (e.g., referencing a `poly` docket while composing in `wun` or inspecting a `link` deck).
- **Integrated Layer 0 Ecosystem Bar & Radial Map:** Native-accelerated access to the canonical Layer 0 Ecosystem Bar and Interactive Radial Ecosystem Map (`ECOSYSTEM_CATALOG`) allows one-tap spatial navigation across the entire `*.iyou.me` satellite fleet directly inside the browser chrome.
- **One-Tap `iyou.me` Authentication:** Deep integration with the local `iyou_enclave_core` / `:enclave-core` instance eliminates manual copy/paste or QR round-trips when signing in across satellites.
- **Live Native Bridge Injection (`window.__IYOU_NATIVE_BRIDGE__`):** On trusted `https://iyou.me` and `https://*.iyou.me` origins, the Track B browser shell injects `window.__IYOU_NATIVE_BRIDGE__.request(payload)` (`OMNI-ENCLAVE-SPEC-V1` §7.1). `bridge_client.js` detects the adapter automatically, marks the enclave pill **`BRIDGE ONLINE · MOBILE ENCLAVE`**, and hydrates live 1-tap `L1` + `L2+` persona switching, Nostr signing, NIP-04 crypto, Trust Lens alias unmasking, and governance ballot signing with **zero localhost TCP ports**—while enforcing identical backend `ERR_ENCLAVE_LOCKED` and `ERR_ANCHOR_AIRGAPPED` guards.

### 2.3 Cross-Ecosystem Notification System & Always-On Comms (`iyou_noti` / `iyou_chat` / `iyou_meet`)

- **Unified Cross-Ecosystem Notification Radar:** Integrates directly with the Stage 1 Cross-Ecosystem Layer 1 Notification SSOT (`iyou_noti` / `noti.iyou.me`, `OMNI-NOTI-SSOT-V1`) so users browsing any satellite—or parked on the Simple Signer—never miss an incoming message, mention, governance vote, or call alert.
- **Always-On `iyou_chat` & `iyou_meet` Communications:** Provides seamless text (`iyou_chat`, XMPP/OMEMO E2EE) and live voice/video/rendezvous (`iyou_meet`, WebRTC) availability aligned with the Progressive Consensual Presence ladder (`COMMUNICATION_ESCALATION_SPEC.md`).
- **Flexible Implementation Surface:** The communication slots inside the Track B shell may be delivered either as **pinned, bridge-connected WebView tabs** (maximizing web parity and iteration velocity) or as **native Swift/Kotlin modules** (for background push/CallKit/ConnectionService ergonomics), while maintaining identical protocol wire formats and zero-custody key isolation.

---

## 3. Phased Development Plan (Stage 0 through Stage 3)

**Current Immediate Focus:** Track A (`iyou_mobile_swift` & `iyou_mobile_kotlin`) Pocket Enclave hardening, shared-core module extraction (`iyou_enclave_core` / `:enclave-core`), and production release—paired with K3s rollout of the completed Stage 1 `iyou_noti` hub. Track B separate-app shells (Stages 2–3) remain cleanly deferred.

```
Stage 0 (Active Focus)        ──▶ Stage 1 (Implemented)      ──▶ Stage 2 (Deferred Track B-A) ──▶ Stage 3 (Deferred Track B-B)
Track A Pocket Enclave +          iyou_noti (noti.iyou.me)       Separate-App Shell on Shared     Separate-App Always-On
PWA Fleet Hardening & Release     Layer 1 Bell & SSE Radar       iyou_enclave_core / :enclave-    iyou_chat & iyou_meet Comms
(Shared Core Extraction)          (Ready for K3s Rollout)        core + Tabbed Sovereign Browser  + Unified Alert Radar
```

| Stage | Status | Primary Repos | Core Deliverables | Gate / Exit Criteria |
|:---|:---|:---|:---|:---|
| **Stage 0 (Track A)** | **Active Baseline & Immediate Release Focus** | `omni_social`, `iyou_mobile_swift`, `iyou_mobile_kotlin`, Satellite Fleet | Free, permanently focused Track A Pocket Enclaves (`Simple Mode` default) + Safari/Chrome PWA fleet; actionable **Mobile / Remote Session** enclave card (`_persona_enclave.html`); `iyouauth://sign` persona switching; `iyouauth://sign-event` via `window.iyouSignEventWithFallback()`; forward-compatible `window.__IYOU_NATIVE_BRIDGE__` hook in `bridge_client.js`; Track A hardening/store release and clean `iyou_enclave_core` / `:enclave-core` library boundary. | Zero-regression PWA signing & persona switching across iOS Safari & Android Chrome; `OMNI-ENCLAVE-SPEC-V1` §7 parity verified; Track A Pocket Enclave hardened for production release. |
| **Stage 1** | **Implemented (Ready for K3s Rollout)** | `iyou_noti`, `omni_social`, `iyou_chat`, `iyou_wun`, Satellite Fleet | **Cross-Ecosystem Layer 1 Notification Aggregator (`iyou_noti` / `noti.iyou.me`):** canonical notification SSOT (`OMNI-NOTI-SSOT-V1`), Layer 1 `#notification-bell-btn` + `#notification-drawer`, `static/js/notification_bell.js` SSE stream & unread badges, right-edge drawer mutual exclusion (`iyou:noti:state` ↔ `iyou:chat:state`), and shared `iyou_notify.py` emitter + HMAC Bell Bearer Token parity across the fleet. | `iyou_noti` deployed on K3s (`noti.iyou.me`) with live SSE delivery, strict `L0` fail-closed isolation, and consistent cross-satellite drawer alerts across desktop and mobile PWAs. |
| **Stage 2 (Track B-A)** | **Expansive Milestone A (Deferred · Separate App)** | Separate Track B iOS/Android App Shells (`iyou_enclave_core`, `:enclave-core`), `omni_social` | **Separate-App Collapsible Tabbed Sovereign Browser:** standalone App Store / Google Play shell consuming shared `iyou_enclave_core` (Swift) / `:enclave-core` (Kotlin) with zero forking; non-intrusive "Browse" / "Sign In" launcher from Simple Signer; one-tap collapse preserving tab state; multi-tab `WKWebView` / `WebView` manager; integrated Layer 0 Ecosystem Bar + Radial Map; trusted-origin `window.__IYOU_NATIVE_BRIDGE__` RPC implementation (`BRIDGE ONLINE · MOBILE ENCLAVE`); cross-app `.iyoubackup` / `PairingManifestV2` (and optional iOS Keychain Access Group) vault portability. | All canonical RPCs (`get_profile`, `list_profiles`, `set_active_profile`, `sign`, `sign_event`, `OMNI_SIGN_REQUEST`, `NIP04_*`, `POLY_CREDENTIAL_REQUEST`, `RESOLVE_PEER_ALIASES`) pass conformance with `ERR_ENCLAVE_LOCKED` & `ERR_ANCHOR_AIRGAPPED` enforcement; Track A `iyou_mobile` remains untouched, free, and lean. |
| **Stage 3 (Track B-B)** | **Expansive Milestone B (Deferred · Separate App)** | Separate Track B iOS/Android App Shells (`iyou_enclave_core`, `:enclave-core`), `iyou_noti`, `iyou_chat`, `iyou_meet`, `omni_social` | **Separate-App Always-On Unified Comms:** persistent `iyou_chat` (text/OMEMO) and `iyou_meet` (voice/video) surfaces inside the Track B app shell—via pinned bridged tabs or native Swift/Kotlin modules—wired into the Stage 1 `iyou_noti` unified notification radar and OS notification/call delivery. | Reliable message & call delivery while browsing any satellite or collapsed in Simple Signer; Track A Pocket Enclave + standalone PWA workflow remains permanently supported and unencumbered. |

---

## 4. Architectural Guardrails & Non-Negotiable Invariants

1. **Zero Custom Crypto (`SEC-003`):** Every stage and both app tracks execute key derivation and signing exclusively inside the pinned `did_rust` / `did_rust_uniffi` core consumed through `iyou_enclave_core` / `:enclave-core`.
2. **Zero Codebase Forking:** Cryptographic custody, MVI state, contact vault management, and sync logic **MUST** live in `iyou_enclave_core` (Swift) and `:enclave-core` (Kotlin) and be shared between Track A (`iyou_mobile`) and Track B (Expansive Workspace) app shells—never duplicated across forks.
3. **Level 0 Air-Gap & Backend Lock:** Neither `iyouauth://` deep links, `window.__IYOU_NATIVE_BRIDGE__`, `iyou_noti` bell tokens, nor cross-app vault portability flows may ever expose `derivation_index == 0` (`L0` Root Anchor) or bypass backend lock state (`ERR_ENCLAVE_LOCKED`).
4. **Origin Restriction for Native Injection:** `window.__IYOU_NATIVE_BRIDGE__` **MUST** only be injected into verified `https://iyou.me` and `https://*.iyou.me` origins (plus explicit local developer builds), never arbitrary untrusted third-party tabs.
5. **Permanent PWA & Track A First-Class Support:** No satellite, hub, or Track B addition may bloat Track A (`iyou_mobile`) or regress Tier 1 Safari/Chrome PWA authentication, persona switching, or event signing.

---

## 5. Document History

- **2026-12-14 (v1.1.0):** Clarified dual-app / single-core distribution architecture (zero forking): Track A (`iyou_mobile`, always free, permanently focused Pocket Enclave) and Track B (future deferred separate App Store / Google Play Expansive Workspace app, optional premium tier) both consume the shared `iyou_enclave_core` (Swift) / `:enclave-core` (Kotlin) modules backed by pinned `did_rust_uniffi`; documented cross-app vault portability (`.iyoubackup` / `PairingManifestV2` and optional iOS Keychain Access Groups); updated Stage 1 (`iyou_noti` / `noti.iyou.me`) to **Implemented (Ready for K3s Rollout)** and highlighted Track A hardening/release as the active immediate focus.
- **2026-12-13 (v1.0.0):** Initial canonical strategy and roadmap specification (`OMNI-MOBILE-STRATEGY-V1`) codifying the two-tier mobile/PWA promotion & permanent coexistence policy, the deferred collapsible Sovereign Browser & always-on comms blueprint, and the Stage 0–3 phased development plan.
