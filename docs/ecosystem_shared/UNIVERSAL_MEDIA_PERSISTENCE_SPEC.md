# Universal Media Persistence & Blossom Upload Specification (`OMNI-MEDIA-PERSISTENCE-V1`)

**Specification Identifier:** `OMNI-MEDIA-PERSISTENCE-V1`  
**Hub:** `omni_social`  
**Canonical Primary Edge:** `https://cdn.iyou.me` (`BLOSSOM_CDN_URL=https://cdn.iyou.me`, `BLOSSOM_UPLOAD_URL=https://cdn.iyou.me/upload`)  
**Applicability:** All media-producing satellites (`iyou_snap`, `iyou_file`, `iyou_chat`, `iyou_draw`, `iyou_wun`, `iyou_blog`, `iyou_muse`, `iyou_show`, `iyou_hear`) and enclaves (`iyou_home`, `iyou_mobile_swift`, `iyou_mobile_kotlin`)  
**Status:** Living Canonical Standard  
**Published:** 2026-12-25  
**Companion Specs:** `OMNI_SOCIAL_PROTOCOL_V2.md` (§3.2), `OMNI_SOCIAL_PEER_FEDERATION_SPEC.md` (§5), `SOVEREIGN_ENCLAVE_CORE_SPEC.md`, `RFC-007-unified-identity-enclave-and-trust-lens.md`  
**License:** GPL-3.0-or-later — Copyright (C) 2026 David Byers dba Byers Brands

---

## 1. Objective & Core Invariants

Every authenticated user in the `iyou_` federation — whether on **Desktop Sovereign** (`iyou_home` `:9001`), **Mobile Sovereign Mesh Browser** (`window.__IYOU_NATIVE_BRIDGE__`), **Mobile Safari / Chrome PWA** (untethered `did:key:`), or **Managed Tier 1** (`did:web:`) — MUST experience an effortless, zero-friction media upload flow without ever uploading binary files through Django.

### Immutable Invariants
1. **Zero Binary Custody in Django:** Satellite web servers **MUST NEVER** proxy, buffer, or persist raw user media bytes in Django views, media directories, or relational databases. All binary uploads travel directly from the browser to `https://cdn.iyou.me/upload` (and optionally `http://127.0.0.1:9002/upload`).
2. **SHA-256 Content Addressing (`BUD-01`):** Every uploaded blob is addressed strictly by its 64-character lowercase hexadecimal SHA-256 digest (`https://cdn.iyou.me/<sha256>[.<ext>]`) computed client-side via Web Crypto (`crypto.subtle.digest("SHA-256", bytes)`) prior to authorization.
3. **Signed Authorization Envelope (`BUD-02` / `BUD-11` `Kind 24242`):** Every `PUT /upload` carries an `Authorization: Nostr <base64url(event_json)>` header containing a BIP-340 Schnorr-signed `kind:24242` event bound strictly to that blob's SHA-256 (`["x", sha256]`) and a short TTL (`["expiration", String(now + 300)]`).
4. **Browser CORS & Wire Hygiene:** Browser `PUT` uploads MUST pass `credentials: "omit"`, set `Content-Type` to the exact MIME type, and send a fixed-length body (`Blob` / `ArrayBuffer` / `Uint8Array`) so `Content-Length` is emitted cleanly and CORS preflight succeeds against `Access-Control-Allow-Origin: *`.
5. **Single Canonical Global Bridge Client:** Every satellite references `window.bridgeClient` (synced via `docs/ecosystem_shared/bridge_client.js`) and checks `window.bridgeClient?.isBridgeConnected()` rather than opening ad-hoc `:9001` WebSockets.

---

## 2. Canonical 3-Step Client Blossom Upload Resolution Chain

All media-producing satellites (`iyou_snap`, `iyou_file`, `iyou_chat`, `iyou_draw`, `iyou_wun`, `iyou_blog`) MUST implement the exact 3-step signing fallback chain below after hashing the payload client-side:

```
   [Browser computes sha256 = SHA-256(blob_bytes)]
                          │
                          ▼
   ┌────────────────────────────────────────────────────────────┐
   │ Step 1: Hardware / Enclave Signer                          │
   │ window.bridgeClient?.isBridgeConnected() === true          │
   │ → sign Kind 24242 via window.bridgeClient.signEvent()      │
   │ → PUT https://cdn.iyou.me/upload (credentials: "omit")     │
   │ → If DESKTOP_BRIDGE: non-blocking mirror to :9002/upload   │
   └──────────────────────┬─────────────────────────────────────┘
                          │ [bridge not connected / standby]
                          ▼
   ┌────────────────────────────────────────────────────────────┐
   │ Step 2: Browser NIP-07 Signer                              │
   │ typeof window.nostr?.signEvent === "function"              │
   │ → sign Kind 24242 via window.nostr.signEvent()             │
   │ → PUT https://cdn.iyou.me/upload (credentials: "omit")     │
   └──────────────────────┬─────────────────────────────────────┘
                          │ [no NIP-07 extension]
                          ▼
   ┌────────────────────────────────────────────────────────────┐
   │ Step 3: Zero-Custody Session Token Fallback                │
   │ POST /api/v1/blossom/authorize/ (authenticated Django)     │
   │ Body: { "sha256": "<64hex>", "action": "upload" }          │
   │ → Returns short-lived BIP-340 signed Kind 24242 header     │
   │ → Browser PUTs blob directly to https://cdn.iyou.me/upload │
   │   (ZERO binary bytes ever touch Django)                    │
   └────────────────────────────────────────────────────────────┘
```

### 2.1 Step 1 — Hardware / Enclave Signer (`window.bridgeClient`)

- **Condition:** `Boolean(window.bridgeClient && typeof window.bridgeClient.isBridgeConnected === "function" && window.bridgeClient.isBridgeConnected())` (true in `DESKTOP_BRIDGE` and `NATIVE_MOBILE_BRIDGE` states).
- **Unsigned `Kind 24242` Event:**
  ```json
  {
    "kind": 24242,
    "created_at": 1774185600,
    "content": "Upload blob to cdn.iyou.me",
    "tags": [
      ["t", "upload"],
      ["x", "<64-char-lowercase-sha256>"],
      ["expiration", "1774185900"],
      ["server", "cdn.iyou.me"]
    ]
  }
  ```
- **Signing & Upload:**
  1. Call `await window.bridgeClient.signEvent(unsignedEvent)`.
  2. Encode the signed JSON event with UTF-8 unpadded base64url (`window.bridgeClient.base64UrlEncodeUtf8(JSON.stringify(signedEvent))`) and set `Authorization: Nostr <token>`.
  3. Execute `PUT https://cdn.iyou.me/upload` with `credentials: "omit"` and exact `Content-Type` + `Blob`/`Uint8Array` body.
  4. **Non-Blocking Desktop Mirror:** When `window.bridgeClient.getConnectionState() === "DESKTOP_BRIDGE"`, fire-and-forget a parallel `PUT http://127.0.0.1:9002/upload` with the same `Authorization: Nostr <token>` so the user's local `iyou_home` enclave immediately retains a hot sovereign copy. Failures on `:9002` MUST NOT fail the primary `cdn.iyou.me` upload.

### 2.2 Step 2 — Browser NIP-07 Extension Signer (`window.nostr`)

- **Condition:** Step 1 is unavailable and `typeof window.nostr?.signEvent === "function"`.
- **Signing & Upload:** Sign the identical `Kind 24242` event via `await window.nostr.signEvent(unsignedEvent)`, encode as `Authorization: Nostr <base64url>`, and `PUT https://cdn.iyou.me/upload` with `credentials: "omit"`.

### 2.3 Step 3 — Zero-Custody Authenticated Session Token Fallback (`POST /api/v1/blossom/authorize/`)

- **Condition:** Neither an active enclave bridge nor NIP-07 is available (standard path for **Managed Tier 1 `did:web:`**, **Mobile Safari / Chrome PWA**, and **Desktop Sovereign Standby** when `iyou_home` is closed).
- **Satellite Endpoint Contract:**
  - **Method & Path:** `POST /api/v1/blossom/authorize/`
  - **Authentication:** Requires an authenticated Django OIDC session (`@login_required`) plus valid CSRF token (`X-CSRFToken`). Anonymous requests MUST return `HTTP 401`/`403`.
  - **Request Body (`application/json`):**
    ```json
    {
      "sha256": "<64-char-lowercase-hex>",
      "action": "upload"
    }
    ```
    - Validate `sha256` strictly against `^[0-9a-f]{64}$` and `action` against `{"upload", "delete"}` (reject invalid inputs with `HTTP 400`).
  - **Server-Side Signing:**
    - Sign a fresh `Kind 24242` event bound strictly to `["x", sha256]`, `["t", action]`, `["expiration", str(now + 300)]`, and `["server", "cdn.iyou.me"]` using BIP-340 Schnorr over secp256k1.
    - Key source: `settings.BLOSSOM_SERVICE_PRIVKEY_HEX` (configured per satellite / Vault) OR a per-request ephemeral 32-byte secp256k1 private key when `cdn.iyou.me` accepts open signed `BUD-02` uploads.
  - **Response (`200 OK`, `application/json`, `Cache-Control: no-store`):**
    ```json
    {
      "authorization": "Nostr <base64url(signed_kind_24242_event)>",
      "upload_url": "https://cdn.iyou.me/upload",
      "cdn_url": "https://cdn.iyou.me/<sha256>",
      "expires_at": 1774185900
    }
    ```
  - **Direct Browser Upload:** The browser `PUT`s the raw binary payload directly to `upload_url` (`https://cdn.iyou.me/upload`) with `Authorization: <authorization>`, `Content-Type: <mime>`, and `credentials: "omit"`. **Zero binary bytes ever touch Django.**

---

## 3. Topology Matrix Across All 4 Client Modes

| User / Client Mode | `bridgeClient.getConnectionState()` | Enclave Header / Dropdown UX | Upload Signer Path | Local `:9002` Mirror |
| :--- | :--- | :--- | :--- | :--- |
| **Desktop Sovereign (`iyou_home` running)** | `DESKTOP_BRIDGE` | Green dot · `Bridge Connected` · live L1/L2+ personas | **Step 1** (`window.bridgeClient.signEvent`) | Immediate non-blocking `PUT :9002/upload` |
| **Mobile Sovereign (`iyou_mobile` Mesh Browser)** | `NATIVE_MOBILE_BRIDGE` | Green dot · `BRIDGE ONLINE · MOBILE ENCLAVE` · live personas | **Step 1** (`window.bridgeClient.signEvent` via `__IYOU_NATIVE_BRIDGE__`) | Async pull when desktop `iyou_home` runs |
| **Mobile Safari / Chrome PWA (`did:key:`)** | `MOBILE_HANDOFF` | Amber dot · `Mobile / Remote Session` · `Switch Persona in iyou_mobile` | **Step 2** (if NIP-07) → **Step 3** (`/api/v1/blossom/authorize/`) | Async pull when desktop `iyou_home` runs |
| **Desktop Sovereign Standby (`iyou_home` closed)** | `DESKTOP_OFFLINE` | Calm amber dot · `IYOU_HOME STANDBY · ENCLAVE NOT DETECTED` · `[ Retry Bridge (:9001) ]` | **Step 2** (if NIP-07) → **Step 3** (`/api/v1/blossom/authorize/`) | Async pull when desktop `iyou_home` starts |
| **Managed Tier 1 (`did:web:`)** | `MANAGED_CLOUD` | Calm amber dot · `MANAGED ACCOUNT · TIER 1` (zero offline errors) | **Step 3** (`/api/v1/blossom/authorize/`) | Cloud-primary (`cdn.iyou.me`) |

---

## 4. Asynchronous Desktop Self-Healing (`iyou_home` `:9002` Sync)

Because Mobile Safari PWA uploads, untethered mobile Mesh Browser uploads, and Desktop Standby uploads land immediately on `https://cdn.iyou.me/<sha256>` (Tier 2 edge availability), sovereign desktop custody self-heals automatically in the background:

1. **Event-Driven Hash Discovery:** Whenever `iyou_home` is running and unlocked, its background sync worker subscribes to the user's own signed Nostr events across relays (`wss://relay.iyou.me`, local `:9003`) for media-bearing kinds (`Kind 20` NIP-68 photos, `Kind 22` NIP-71 short videos, `Kind 1063` NIP-94 files, `Kind 30023` long-form media embeds, and `Kind 0` avatar/banner hashes).
2. **Integrity-Checked Backfill:** For any SHA-256 hash `H` absent from local `:9002` storage (and not past a NIP-40 `expiration` timestamp, unless explicitly pinned for archival), `iyou_home` fetches `GET https://cdn.iyou.me/<H>`, recomputes `SHA-256(bytes)`, rejects any mismatch with `ERR_CONTENT_HASH_MISMATCH`, and commits the verified blob into the local `:9002` Blossom store.
3. **Resilient Playback & Viewing:** All satellites follow the 3-tier `BUD-01` read failover (`http://127.0.0.1:9002/<H>` → `https://cdn.iyou.me/<H>` → peer Blossom / IPFS mirrors), guaranteeing instant availability on every device while converging toward complete local sovereign custody on desktop.

---

## 5. Isolated CSRF Cookie & Client Token Contract

Because Step 3 (`POST /api/v1/blossom/authorize/`) is a CSRF-protected authenticated Django endpoint on satellites with isolated cookies (`<slug>_csrftoken`):

1. **Settings:** Every satellite sets `CSRF_COOKIE_NAME = "<slug>_csrftoken"` and `CSRF_COOKIE_HTTPONLY = False` (host-only, `CSRF_COOKIE_DOMAIN = None`).
2. **Entry Views & `base.html`:** Any view whose uploader JS triggers `POST /api/v1/blossom/authorize/` (or any `POST`/`DELETE` without an inline `{% csrf_token %}` form) MUST be decorated with `@ensure_csrf_cookie` and include `<meta name="csrf-token" content="{{ csrf_token }}">` in `templates/base.html`.
3. **Frontend Token Lookup:** Uploaders and satellite JS MUST obtain `X-CSRFToken` exclusively via `window.getCsrfToken()` (never hardcoding `csrftoken`), which resolves in strict priority order: `<meta name="csrf-token">` → `input[name="csrfmiddlewaretoken"]` → explicit cookie (`arg` / `window.CSRF_COOKIE_NAME` / `[data-csrf-cookie]`) → `<slug>_csrftoken` (`window.IYOU_APP_SLUG` / `[data-iyou-slug]` / `*.iyou.me` hostname) → `csrftoken` → unambiguous single `*_csrftoken` cookie fallback.

---

## 6. Satellite Implementation Checklist

- [ ] Compute SHA-256 client-side before requesting authorization.
- [ ] Check `window.bridgeClient?.isBridgeConnected()` first (Step 1), then `window.nostr?.signEvent` (Step 2), then `POST /api/v1/blossom/authorize/` (Step 3).
- [ ] Emit `credentials: "omit"` and exact `Content-Type` on every browser `PUT https://cdn.iyou.me/upload`.
- [ ] Never accept or write raw binary uploads in Django views.
- [ ] Keep `POST /api/v1/blossom/authorize/` strictly authenticated, CSRF-protected, SHA-256-validated, and `Cache-Control: no-store`.
- [ ] Decorate JS-mutation entry views with `@ensure_csrf_cookie`, include `<meta name="csrf-token" content="{{ csrf_token }}">` in `templates/base.html`, and read `X-CSRFToken` via `window.getCsrfToken()`.
- [ ] Mirror non-blocking to `http://127.0.0.1:9002/upload` when `window.bridgeClient.getConnectionState() === "DESKTOP_BRIDGE"`.
