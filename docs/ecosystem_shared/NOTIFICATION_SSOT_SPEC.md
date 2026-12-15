# Cross-Ecosystem Notification SSOT Specification (`OMNI-NOTI-SSOT-V1`)

**Specification Identifier:** `OMNI-NOTI-SSOT-V1`  
**Hub:** `omni_social`  
**Authoritative Service:** `iyou_noti` (`https://noti.iyou.me`, local dev port `8032`, OIDC client `iyou-noti-satellite-client`, accent `blue` `#3B82F6` / `blue-500`)  
**Status:** Living Canonical Standard  
**Published:** 2026-12-14  
**Companion Specs:** `OMNI_SOCIAL_PROTOCOL_V2.md`, `STANDARD_UI_SPECIFICATION.md`, `MOBILE_STRATEGY_AND_EXPANSIVE_ROADMAP.md` (`OMNI-MOBILE-STRATEGY-V1`), `RFC-007-unified-identity-enclave-and-trust-lens.md`  
**License:** GPL-3.0-or-later — Copyright (C) 2026 David Byers dba Byers Brands  

---

## 1. Single Source of Truth Mandate

`iyou_noti` (`noti.iyou.me`) is the sole cross-ecosystem notification orchestrator and Focus Engine for the `iyou_` federation (Stage 1 prerequisite per `OMNI-MOBILE-STRATEGY-V1`).

- **No Siloed Per-App Notification Inboxes:** Satellites **MUST NOT** invent competing notification drawers, custom bell polling loops, or duplicate unread tables. All satellites integrate with `iyou_noti` through the shared client (`docs/ecosystem_shared/iyou_notify.py`) and canonical Layer 1 bell chrome (`_standard_header.html` + `static/js/notification_bell.js`).
- **Self-Suppression on `noti.iyou.me`:** `APP_FEATURE_MATRIX["noti"]` sets `show_notifications: False` so `iyou_noti` renders the full-screen Inbox (`/`) and Focus Preferences (`/preferences/`) directly without a redundant floating bell drawer on top of itself.

---

## 2. Two-Input, One-Output Funnel

```
  [Path A: Nostr Relay Worker]                  [Path B: Satellite HTTP Ingest]
  run_relay_worker tailing #p                   docs/ecosystem_shared/iyou_notify.py
  kinds [1, 6, 7, 1112, 9735, 30023]            POST /api/v1/ingest/ (X-Iyou-Service-Token)
               │                                               │
               └──────────────────────┬────────────────────────┘
                                      ▼
                    ┌───────────────────────────────────┐
                    │   iyou_noti Focus Engine & Store  │
                    │  • L0 Fail-Closed Guard (HTTP 403)│
                    │  • L1/L2+ Strict DID Partitioning │
                    │  • Priority Lanes: urgent /       │
                    │    standard / quiet               │
                    │  • Idempotent event_id dedupe     │
                    └─────────────────┬─────────────────┘
                                      │
          ┌───────────────────────────┴───────────────────────────┐
          ▼                                                       ▼
  [Layer 1 Bell Egress]                                   [Full-Screen UI]
  GET /api/v1/stream/ (SSE)                               GET / (Inbox)
  GET /api/v1/summary/ | /feed/                           GET /preferences/
  POST /api/v1/read/ (Bearer Bell Token or OIDC Session)  (Focus & Quiet Hours)
```

### 2.1 Path A — Nostr Relay Ingress (`run_relay_worker`)
- Tails configured relays (`wss://relay.iyou.me`) for `#p`-tagged NIP-01 events across canonical kinds **`[1, 6, 7, 1112, 9735, 30023]`** (short text notes/replies, reposts, reactions, governance vote envelopes, zap receipts, long-form/poll articles).
- Maps incoming Secp256k1 `nostr_pubkey_hex` targets to `recipient_did` exclusively through explicit `PersonaIdentityIndex` records synced via `POST /api/v1/identity/sync/` (`sync_noti_identity()`).
- **RFC-007 Key Discipline:** Never derives Nostr pubkeys from Ed25519 `did:key:z6Mk...` bytes.

### 2.2 Path B — Satellite HTTP Ingest (`POST /api/v1/ingest/`)
- Satellites emit structured notifications via `docs/ecosystem_shared/iyou_notify.py::iyou_notify()` (zero external dependencies, Python stdlib only, non-blocking daemon thread when `async_send=True`).
- Authenticated with `X-Iyou-Service-Token` verified in constant time (`hmac.compare_digest`).
- Idempotent on `event_id` (`201 Created` on insert, `200 OK` with `created: false` on duplicate).
- Canonical JSON envelope fields: `event_id`, `source_app`, `recipient_did`, `recipient_pubkey_hex`, `category` (`dm`, `mention`, `reply`, `reaction`, `governance`, `transactional`, `system`), `raw_priority` (`urgent`, `standard`, `quiet`), `title`, `body`, `action_url`, `actor_did`, `actor_label`, `group_key`, `metadata`, `derivation_level`.

---

## 3. Dual Egress Authentication

Egress endpoints (`/api/v1/summary/`, `/api/v1/feed/`, `/api/v1/read/`, `/api/v1/preferences/`, `/api/v1/stream/`) accept **either**:
1. **Authenticated Django OIDC Session (`noti_sessionid`)** on `noti.iyou.me`, OR
2. **Cross-Origin HMAC-SHA256 Bell Bearer Token** minted server-side by the host satellite via `noti_header_context()` / `mint_noti_bell_token()`:
   - Payload JSON: `{"did":"<did>","exp":<unix_ts>,"level":<int>=1}` serialized with `separators=(",", ":"), sort_keys=True` and unpadded base64url encoding.
   - Signature: `HMAC-SHA256(NOTI_BELL_TOKEN_SECRET, payload_b64)` encoded as unpadded base64url.
   - Wire token: `<payload_b64>.<sig_b64>` passed in `Authorization: Bearer <token>` (or `?token=<token>` strictly on `GET /api/v1/stream/` for native browser `EventSource`).

---

## 4. Focus Engine Priority Lanes & Partitioning Invariants

1. **Three Priority Lanes:** Every ingested notification carries a `raw_priority` evaluated against per-persona `FocusPreference` (`normal`, `focus`, `dnd`, quiet hours, timezone) and `AppNotificationRule` (`default`, `digest`, `muted`) into an `effective_priority`:
   - **`urgent`** — Rose badge (`bg-rose-500`) on Layer 1 bell; penetrates normal/focus alerts (system safety alerts always remain urgent).
   - **`standard`** — Blue `#3B82F6` (`bg-blue-500`) badge count on Layer 1 bell.
   - **`quiet`** — Subtle muted dot when no urgent/standard unread items exist; collapsible quiet lane.
2. **Strict Level 0 Fail-Closed Guard:**
   - `derivation_level <= 0` or `is_root_anchor == True` **MUST** fail closed everywhere: `mint_noti_bell_token()` returns `None`, `iyou_notify()` / `sync_noti_identity()` return `False`, and `iyou_noti` endpoints return **`HTTP 403`**.
3. **Strict L1 / L2+ Persona Partitioning:**
   - Every query, summary count, SSE stream, mark-read mutation, and Focus preference is strictly scoped to a single `recipient_did` (`data-noti-did`). Personas are never merged or cross-linked.

---

## 5. Layer 1 Client & Mobile Mutual Exclusion Contract

- Host satellites render `#notification-bell-btn` and `#notification-drawer` (`z-50` inside `relative z-30` `_standard_header.html`) paired with deferred `static/js/notification_bell.js`.
- Live SSE stream (`/api/v1/stream/?token=...`) automatically falls back to visibility-aware 30s polling (`/api/v1/summary/`) after 3 consecutive errors and synchronizes read state across tabs via `BroadcastChannel("iyou_noti_sync")`.
- Opening or closing `#notification-drawer` emits `iyou:noti:state` (`{ detail: { open: true|false } }`); receiving `iyou:chat:state` with `open === true` immediately closes `#notification-drawer` so Notifications and `#iyou-chat-dock-panel` never collide on narrow mobile viewports.
