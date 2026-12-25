# Shared Curated Ledger Pattern Specification (`OMNI-LEDGER-PATTERN-V1`)

**Specification Identifier:** `OMNI-LEDGER-PATTERN-V1`  
**Hub:** `omni_social`  
**Status:** Living Canonical Standard  
**Published:** 2026-12-21  
**Reference Implementation:** `iyou_clar` (`https://clar.iyou.me`)  
**Target Implementers:** `iyou_clar`, `iyou_civi`, `iyou_busi`, and future curated directory & accountability satellites  
**Cross-References:** `STANDARD_UI_SPECIFICATION.md`, `BRAND_TRADEMARK_HYGIENE_SPEC.md`, `OMNI_SOCIAL_AUTH_STANDARDIZATION.md`, `AUTH_FLOW_SPECIFICATION.md`, `CANONICAL_GEOGRAPHIC_ROUTING_SPEC.md`, `BRAND_ASSET_STANDARDIZATION_SPEC.md`, `CREATOR_ECOSYSTEM_SPEC.md`, `OMNI_SOCIAL_PEER_FEDERATION_SPEC.md`, `PROJECT_ZERO_SPEC.md`, `NOTIFICATION_SSOT_SPEC.md`  
**License:** GPL-3.0-or-later — Copyright (C) 2026 David Byers dba Byers Brands  

---

## 1. Purpose, Scope & Brand Guardrail

### 1.1 Preventing Schema, Security & UI Drift
Directory and accountability satellites across the `iyou.me` federation — beginning with `iyou_clar` (Creators), `iyou_civi` (Civic Officials & Accountability), and `iyou_busi` (Sovereign Businesses) — share an identical core problem: indexing real-world entities from the open web, enabling cryptographic ownership claiming without centralized gatekeepers, preventing single-actor vandalism, and exporting portable human-curated rosters over open protocols.

`OMNI-LEDGER-PATTERN-V1` establishes one canonical architectural contract so that every directory satellite inherits battle-tested presentation, SSRF security, authentication, taxonomy, provenance, and Nostr interoperability guarantees while confining domain-specific logic to explicit extension hooks (§7).

### 1.2 Normative Language
The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in [RFC 2119](https://www.ietf.org/rfc/rfc2119.txt).

### 1.3 Strict Lowercase Brand Guardrail
Per `BRAND_TRADEMARK_HYGIENE_SPEC.md`, all satellites implementing this specification **MUST** enforce strictly lowercase `iyou`, `iyou_`, and `iyou.me` across all templates, PWA manifests (`name` / `short_name`), `<title>` tags, API envelopes, documentation, and test fixtures. Placing a lowercase `i` immediately before an uppercase `Y` — or capitalizing `Y` in the brand mark — is strictly prohibited.

### 1.4 Pattern Topology

```mermaid
graph TD
    subgraph Core["Shared Curated Ledger Core (OMNI-LEDGER-PATTERN-V1)"]
        UI["Super-Spreadsheet Table + Inline Drawer<br/>Layer 0 / Layer 1 / Layer 2 · registry_filter.js"]
        AUTH["Secretless PKCE S256 OIDC (iyou_idp)<br/>sub DID -> User.username · Normalized Multi-Links"]
        VERIFY["SSRF-Safe Claiming & Verification<br/>did:web · rel='me' · nostr.json · BIP-340 Schnorr"]
        SCOUT["3-Tier Taxonomy & Smart Scout<br/>harvester.py + scout.py · Zero-Hallucination Gate"]
        GOV["Provenance & Anti-Vandalism<br/>••• Menu · Proposals · is_disputed · ACTIVE/ARCHIVAL"]
        INTEROP["Portability & Mesh APIs<br/>Nostr Kind 30024 · Kind 1111 · CORS manifest.json + /search/"]
    end

    IDP["iyou_idp (PKCE S256)"] --> AUTH
    HOME["iyou_home (:9001 Enclave)"] --> VERIFY
    HOME --> INTEROP
    NOSTR["Nostr Relays (Kind 30024 / 1111)"] <--> INTEROP

    Core --> CLAR["iyou_clar (clar.iyou.me)<br/>Single-Polarity Creator Ranking"]
    Core --> CIVI["iyou_civi (civi.iyou.me)<br/>Seat/Term · Bipolar Stance · Poly Alignment · 1-Hop Delegation"]
    Core --> BUSI["iyou_busi (busi.iyou.me)<br/>Multi-Branch Storefronts · Receipt-Gated Reviews"]
```

---

## 2. Presentation & UX Contract

All curated ledger satellites **MUST** present a high-signal, low-chrome, keyboard-friendly directory experience consistent with `STANDARD_UI_SPECIFICATION.md`.

### 2.1 High-Density Super-Spreadsheet Directory Table
- **Table-First Ledger Grid:** The primary index view **MUST** render a compact, horizontally scannable HTML `<table>` (`#leaderboard` or `#ledger-table`) using monospace metadata badges and tabular numerals (`font-mono tabular-nums`) so curators can compare dozens of records at a glance without card-grid bloat.
- **Data Attributes on Summary Rows:** Each entity summary row (`<tr class="ledger-row ...">`, or domain alias such as `creator-row` / `official-row` / `business-row`) **MUST** expose normalized `data-*` attributes consumed by client-side filtering (`data-entity-id`, `data-entity-name`, `data-entity-bio`, `data-entity-did`, `data-entity-tags`, `data-entity-platforms`, `data-entity-handles`, `data-entity-geo`; legacy `data-creator-*` aliases remain valid in `iyou_clar`).
- **No Algorithmic Feed Shuffling:** Default ordering **MUST** be deterministic (consensus score, velocity, alphabetical, or explicit curator priority `1..N`), never opaque engagement ranking.

### 2.2 Zero-Reload Expandable Inline Dossier Drawer (`<tr class="drawer-panel">`)
- **Paired Drawer Row:** Every summary row **MUST** be immediately followed in the same `<tbody>` by a paired inline dossier row:
  ```html
  <tr id="drawer-{{ entity.id }}"
      class="drawer-panel hidden bg-slate-50/90 dark:bg-slate-950/90 border-b border-slate-200 dark:border-slate-800"
      data-entity-id="{{ entity.id }}">
    <td colspan="N" class="p-0">
      <div class="p-4 border-l-4 border-<accent>-500 font-mono space-y-3">
        <!-- Dossier header, links, taxonomy, claim/verify, domain widgets, ••• Provenance, Kind 1111 thread -->
      </div>
    </td>
  </tr>
  ```
- **Zero-Reload Interaction:** Clicking the entity row or expand toggle **MUST** reveal/collapse `#drawer-<uuid>` client-side with zero full-page navigation, preserving scroll position, active search filters, and table sort order.
- **Accent Rail:** The inner container **MUST** display a `border-l-4` accent rail in the satellite's registered color (`emerald-500` for `iyou_clar`, `indigo-500` for `iyou_civi`, etc.).
- **Dossier Contents:** The inline drawer **MUST** house:
  1. Entity identity header (avatar/Blossom hash or monogram fallback, canonical name, verification badge, lifecycle badge, dispute indicator if `is_disputed=True`).
  2. Normalized multi-channel link strip (verified links visually prioritized).
  3. Three-tier taxonomy chips and curator tag attestation controls.
  4. Cryptographic claim / backlink verification workflow (suppressed when `lifecycle_status != ACTIVE`).
  5. Domain extension widgets (§7).
  6. Compact `••• Provenance` toggle button and collapsible `#provenance-panel-<uuid>` (§5.1).
  7. Embedded Nostr `Kind 1111` deliberation thread toggle/container (§6.2).

### 2.3 Client-Side Tokenized Search & Filter (`registry_filter.js`)
- Every satellite **MUST** include a vendored, zero-dependency `registry_filter.js` bound to `#registry-search-input` (optional legacy fallback `#searchFilter`).
- Filtering **MUST** run synchronously on `input` events with zero backend round-trips for loaded table rows, toggling `.sr-hidden` (or `.hidden`) identically on both the summary `<tr>` and its paired `#drawer-<uuid>` row, and toggling `#noMatchesRow` when visible row count equals `0`.
- **Canonical Token Grammar:** Input is split into whitespace-delimited tokens while preserving `"quoted phrases"`. Tokens are AND-combined (case-insensitive):

| Token Prefix | Match Target | Example |
|:---|:---|:---|
| `tag:<slug>` or `#<slug>` | Consensus & owner taxonomy tags | `#science`, `tag:transit` |
| `platform:<slug>` or `@<platform>` | Channel/platform slugs & handles | `@bandcamp`, `platform:gov_site` |
| `geo:<locality>` | Geographic scope / district / city | `geo:dkc.il.us`, `geo:il` |
| `did:<key>` | Claimed DID or Nostr pubkey prefix | `did:web:senate.gov`, `did:z6Mk` |
| *(unprefixed text)* | Canonical name, bio, handles, URLs, and inline drawer text | `"open source"`, `smith` |

- Satellites **MAY** register domain-specific filter prefixes (e.g., `seat:`, `party:`, `stance:` in `iyou_civi`; `open:`, `verified-patron:` in `iyou_busi`) without altering the five canonical prefixes above.

### 2.4 Standardized Layer 0, Layer 1 & Layer 2 Template Contract
All satellites **MUST** adhere to the three-layer UI chrome stack (`STANDARD_UI_SPECIFICATION.md`):

| Layer | Template File | Ownership | Mandatory Contract |
|:---|:---|:---|:---|
| **Layer 0** | `includes/_ecosystem_bar.html` | Hub-generated (`generate_templates.py`, **never hand-edited**) | Ecosystem switcher strip, `initEcosystemScopePreservation()`, mobile dock CSS rules, and canonical map launcher. |
| **Layer 1** | `includes/_standard_header.html` | Hub-generated (**never hand-edited**) | Sticky translucent header, pure-CSS dual-theme logos (`BRAND_ASSET_STANDARDIZATION_SPEC.md`), auth-gated geographic scope capsule (`#geo-scope-trigger-btn` + `#geo-scope-modal`), unified `iyou_noti` bell (`#notification-bell-btn`), and `_persona_enclave.html` reactive `meshProfileSync` header hydration. |
| **Layer 2** | `includes/_nav.html` | Satellite-owned (conforms to canonical two-track layout) | **Top Track:** Left mode pills (`[ 🌐 Global ]`, velocity/trending or domain views, `[ 👥 Curators ]`, `[ ⭐ My Registry ]` / sign-in CTA, `+ Suggest`); Right actions (`[ ⚡ Nostr 30024 ]`, `[ EXPORT_CONFIG ]`, `#registry-search-input`). **Bottom Track:** Primary pillar filter pills (`[ all ]`, `[ <pillar> ]`) and active scope readout (`SCOPE: [ <PILLAR> // <FOOTPRINT> ]`). |

- **Static Asset Rules:** Satellites **MUST** ship pre-compiled static Tailwind CSS (`static/css/output.css`; Rule 7 — zero `cdn.tailwindcss.com`) and locally vendored JS/fonts (Rule 8 — zero third-party CDNs).

---

## 3. Identity, Multi-Link & Verification Contract

### 3.1 Secretless PKCE S256 OIDC via `iyou_idp`
Every curated ledger satellite **MUST** integrate authentication strictly via the canonical `docs/ecosystem_shared/auth_pkce.py` contract (`OMNI_SOCIAL_AUTH_STANDARDIZATION.md` & `AUTH_FLOW_SPECIFICATION.md`):
1. **Public Client Posture (Zero Secrets):** `OIDC_RP_CLIENT_SECRET` **MUST NOT** exist in settings, `.env`, Helm values, or container manifests. PKCE `S256` is mandatory (no `plain` downgrade).
2. **Proxy & Relay Rules:** `SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")` **MUST** be configured; callback views **MUST** relay verifier state via `get_backend_kwargs()`; `OIDC_RP_SCOPES = "openid profile email"`.
3. **1:1 DID-to-Username Anchoring:** `get_username(claims)` **MUST** map the incoming `sub` DID (`did:key:...` or `did:web:...`) 1:1 to `User.username` with **zero email lookup fallback**.
4. **Cookie Namespacing:** Every satellite **MUST** isolate session and CSRF cookies (`SESSION_COOKIE_NAME = "<slug>_sessionid"`, `CSRF_COOKIE_NAME = "<slug>_csrftoken"`).
5. **Silent SSO, Federated Logout & SEC-004 Offline Fallback:** Satellites **MUST** wire `SilentSSOMiddleware`, `PKCEOIDCLogoutView`, and `PKCEOIDCOfflineFallbackView` (`/oidc/offline-verify/`) + `OfflineSessionExpiryMiddleware`.
6. **Level 0 Fail-Closed Guard:** Root anchor identities (`derivation_level == 0`) **MUST NOT** sign routine curation, voting, tagging, or deliberation actions; mutations default to the Level 1 Public Persona (or Level 2+ context persona where explicitly selected).

### 3.2 Normalized Multi-Channel Link Tables
Satellites **MUST NOT** hardcode social or contact URLs as flat columns (`twitter_url`, `youtube_url`, `website_url`) on the primary entity table. Instead, every satellite **MUST** implement the two-table normalized channel pattern:

```
┌─────────────────────────────────┐       ┌────────────────────────────────────────┐
│ ChannelPlatform (seeded lookup) │       │ EntityChannelLink (normalized links)   │
├─────────────────────────────────┤       ├────────────────────────────────────────┤
│ id (PK)                         │ 1   * │ id (PK)                                │
│ label (unique)                  ├───────┤ entity_id (FK -> Entity, CASCADE)      │
│ slug (unique, db_index)         │       │ platform_id (FK -> ChannelPlatform,    │
│ icon_slug (SVG key)             │       │              PROTECT)                  │
│ base_url_pattern                │       │ url (URLField(2048), db_index)         │
│ order_rank (PositiveInt)        │       │ handle_display (CharField(255))        │
└─────────────────────────────────┘       │ is_primary (BooleanField)              │
                                          │ is_verified (BooleanField)             │
                                          │ created_at (DateTimeField)             │
                                          ├────────────────────────────────────────┤
                                          │ UNIQUE (entity_id, platform_id, url)   │
                                          └────────────────────────────────────────┘
```

- **Canonical URL Hygiene:** Before persistence, URLs **MUST** be normalized and stripped of tracking parameters (`utm_*`, `si`, `feature`, `igshid`, `fbclid`, `gclid`, `ref`, `ref_src`).
- **Composite Uniqueness:** The unique constraint on `(entity, platform, url)` ensures idempotent Smart Scout enrichment and prevents duplicate link rows.

### 3.3 SSRF-Safe Cryptographic Claiming & Verification
Entities begin as community-indexed stubs (`is_verified=False`, `claimed_by_did=None`, immutable `verification_token=uuid4`). Owners transition a record to `is_verified=True` through one or more of four canonical verification proofs:

| Proof Method | Mechanism | Binding Result |
|:---|:---|:---|
| **`did:web` Resolution** | Fetch `https://<domain>/.well-known/did.json` (or scoped `did:web` path), validate controller / `verificationMethod` and challenge binding. | Sets `is_verified=True`, `claimed_by_did="did:web:..."`, marks domain link `is_verified=True`. |
| **HTML `rel="me"` Backlink** | Fetch entity's canonical web URL and parse `<link rel="me" href="...">` or `<a rel="me" href="...">` matching `https://<slug>.iyou.me/@<handle>` or `/<entity>/<uuid>`. | Marks matching channel link `is_verified=True` & `is_primary=True`; eligible for claim completion. |
| **Domain `/.well-known/nostr.json`** | Fetch `https://<domain>/.well-known/nostr.json` and confirm the entity's verified 64-hex Nostr pubkey appears in `names`. | Verifies domain link (`method="nip05_domain"`) and binds NIP-05 discovery. |
| **BIP-340 Schnorr Signature** | Sign per-entity `verification_token` challenge (`kind: 27235` or canonical JSON payload) over `secp256k1` via `iyou_home` (`wss://home.iyou.me:9001`) or NIP-07 (`window.nostr.signEvent`), verified in pure Python (`crypto.py` / `nostr.py`). | Sets `is_verified=True`, `claimed_by_did="nostr:<64-hex>"` (or linked `did:key:...`). |

#### Mandatory SSRF Security Invariants (`validate_public_url` & `safe_fetch_url`)
Every server-side outbound HTTP fetch used for claiming, backlink checks, or harvesting **MUST** pass through a shared SSRF guard enforcing:
1. **Scheme Allowlist:** Only `http` and `https` permitted.
2. **DNS & IP Blocking:** Resolve via `socket.getaddrinfo()` and reject any target resolving to loopback (`127.0.0.0/8`, `::1`), private RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), multicast, reserved, unspecified, or IPv4-mapped IPv6 (`::ffff:127.0.0.1`) addresses.
3. **Hop-by-Hop Redirect Re-Validation:** Disable automatic redirects (`allow_redirects=False`), manually follow at most **`MAX_REDIRECTS = 3`**, and re-run `validate_public_url()` on every `Location` target before opening the next socket.
4. **Strict Time & Size Caps:** Enforce `timeout <= 3.0s` and streamed body truncation (`<= 256 KB` for backlink/`did:web`/`nostr.json` checks; `<= 512 KB` for Smart Scout harvesting).
5. **Archival Claim Lock:** Entities with `lifecycle_status != ACTIVE` **MUST** reject self-service claiming with HTTP `403` or `409`.

---

## 4. Three-Tier Taxonomy & Smart Scout Contract

### 4.1 Three-Tier Taxonomy Hierarchy
Every curated ledger satellite **MUST** classify entities with a self-referential three-tier taxonomy table (`SubjectTag` or domain equivalent):
- **`PILLAR`**: Top-level deck rendered in Layer 2 `_nav.html` (e.g., `music`, `technology`, `science` in `iyou_clar`; `executive`, `legislative`, `judicial`, `municipal` in `iyou_civi`; `food`, `trades`, `retail`, `services` in `iyou_busi`).
- **`SUBGENRE`** *(or Focus Area)*: Second-tier classification linked to a `PILLAR` via `parent`.
- **`NICHE`** *(or Micro-Topic)*: Granular descriptive tag linked to a `SUBGENRE` or `PILLAR`.

#### Dual-Authority Tag Promotion Rules
1. **Claimed Owner Primary Category:** Once an entity is verified (`is_verified=True`), the verified owner (`claimed_by_did`) holds direct authority to set the entity's canonical primary `PILLAR` and self-declared focus tags without waiting for community quorum.
2. **Community Tag Attestations ($\ge 3$ Curator Threshold):** Any authenticated curator **MAY** attest a tag via `POST /<entity>/<uuid>/tag/<slug>/attest/` backed by a unique `(entity, tag, user)` table (`EntityTagAttestation`). A community-attested tag **MUST NOT** surface as a canonical public tag until **$\ge 3$ distinct curators** attest it:
   ```python
   # Canonical consensus query contract (threshold MUST default to 3)
   entity.get_consensus_tags(threshold=3)
   ```
   This prevents single-user tag spam and malicious mislabeling while letting legitimate community taxonomy emerge organically.

### 4.2 SSRF-Hardened Smart Scout Pipeline (`harvester.py` + `scout.py`)
To eliminate tedious manual form entry without sacrificing data integrity, directory satellites **SHOULD** implement the two-module Smart Scout pipeline:

```mermaid
flowchart LR
    Input["Seed URL / Query"] --> Guard["validate_public_url()<br/>SSRF + DNS/IP Filter"]
    Guard --> Fetch["safe_fetch_url()<br/>3.0s · <=3 Hops · <=512KB"]
    Fetch --> Extract["Deterministic Harvester (harvester.py)<br/>HTML Meta · rel='me' · JSON-LD · Domain APIs"]
    Extract --> Pool[("HARVESTED_URLS<br/>Verified Allowlist")]
    Pool --> LLM["Optional Grounded LLM (scout.py)<br/>SCOUT_LLM_BASE_URL"]
    LLM --> Gate{"Anti-Hallucination Gate<br/>URL in HARVESTED_URLS?"}
    Gate -- No --> Prune["Prune & Log Warning"]
    Gate -- Yes --> Stage["Staged Review Drawer<br/>(/api/v1/scout/preview/)"]
    Pool -. "LLM Unconfigured / Timeout" .-> Fallback["Deterministic Fallback"] --> Stage
    Stage --> Dedup["Duplicate & Enrichment Check"]
    Dedup --> Commit["Atomic Commit<br/>(/api/v1/scout/commit/)"]
```

1. **Deterministic Harvester (`harvester.py`):**
   - Uses `validate_public_url()` and `safe_fetch_url()` exclusively.
   - Extracts `<title>`, OpenGraph / meta descriptions and avatars, `rel="me"` backlinks, JSON-LD (`sameAs`, `LocalBusiness`, `Person`, `Organization`), and domain-specific deterministic directory APIs (e.g., MusicBrainz/Odesli for `iyou_clar`; official `.gov` / OpenStates / Congress.gov feeds for `iyou_civi`; schema.org `LocalBusiness` / OpenStreetMap data for `iyou_busi`).
   - Produces a bounded `HARVESTED_URLS` allowlist stripped of tracking parameters.
2. **Grounded Structuring & Zero-Hallucination Gate (`scout.py`):**
   - Optional OpenAI-compatible LLM integration configured via `SCOUT_LLM_BASE_URL`, `SCOUT_LLM_API_KEY`, and `SCOUT_LLM_MODEL`.
   - **Hard Anti-Hallucination Invariant:** Every URL emitted by the LLM **MUST** be checked (after canonical URL normalization) against `HARVESTED_URLS`. Any URL absent from `HARVESTED_URLS` **MUST** be discarded immediately. Zero invented or guessed URLs may ever reach staging or persistence.
   - **Deterministic Fallback:** If no LLM is configured, or if the LLM endpoint errors or exceeds its timeout (`<= 5.0s`), `scout.py` **MUST** fall back cleanly to deterministic title cleaning, pillar inference, and link selection.
3. **Staged Review & Duplicate Enrichment:**
   - Preview (`POST /api/v1/scout/preview/`) **MUST NOT** write to the database.
   - Before commit (`POST /api/v1/scout/commit/`), candidates **MUST** be matched against existing normalized channel URLs and case-insensitive canonical names so existing records are enriched (adding newly discovered links) rather than forked into duplicate rows.

---

## 5. Provenance & Anti-Vandalism Hygiene

Public directories fail when either (a) the initial indexer permanently stamps their personal handle across another person's or official's dossier, or (b) a single vandal can rename or erase an entry. Every curated ledger satellite **MUST** implement four anti-vandalism controls:

### 5.1 `•••` Provenance Drawer Menu & Verified `created_by` Suppression
- **Audit Fields:** Every primary entity stores:
  - `created_by`: `ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)`
  - `upstream_aliases`: `JSONField(default=list)` — raw upstream names/titles discovered by scrapers or directories.
  - `previous_slugs`: `JSONField(default=list)` — archived historical handles/slugs preserved for permanent redirect/lookup compatibility.
- **UI Placement:** Provenance metadata **MUST** be tucked inside the collapsible `••• Provenance` panel (`#provenance-panel-<uuid>`) inside `<tr class="drawer-panel">` — never displayed in primary table cells.
- **Public Suppression Rule:**
  - While `is_verified=False`: `#provenance-panel-<uuid>` **MAY** display `Indexed by @<created_by.username>` to preserve accountability for unclaimed stubs.
  - Once `is_verified=True`: `created_by` **MUST BE SUPPRESSED** from all public HTML templates and public JSON manifests/search payloads (retained solely in internal database/staff audit views).

### 5.2 Structured Name & Record Change Proposals
- Non-owner users **MUST NOT** directly mutate canonical entity names (`name`) or authoritative identifiers.
- Rename or core-record edits **MUST** flow through a proposal model (`EntityRecordProposal` / `CreatorNameProposal`):
  - Fields: `entity`, `proposed_name` (and optional structured `proposed_fields` JSON), `proposed_by`, `supporters` (`ManyToManyField`), `status` (`PENDING | APPLIED | REJECTED`), `created_at`.
  - **Consensus Enactment:** Reaching quorum (default **$\ge 3$ distinct curators**, or documented `2`-curator fast-track strictly for unclaimed stubs where `is_verified=False` and `claimed_by_did is None`) — or an explicit signature from the verified `claimed_by_did` owner — atomically executes `rename_canonical(new_name)`:
    1. Appends prior `slug_or_handle` and `slugify(old_name)` to `previous_slugs` (deduplicated).
    2. Updates `name` and clears `is_disputed = False`.
    3. Marks proposal `APPLIED`.

### 5.3 Dispute Flagging (`is_disputed`)
- Authenticated users **MAY** flag an entity for naming, identity, impersonation, or factual inaccuracy via `POST /<entity>/<uuid>/flag-dispute/`.
- Flagging sets `is_disputed=True` and renders a clear `⚠ Under Dispute` badge inside the Provenance header (and exposes `"is_disputed": true` in public API manifests) without silently deleting or shadowbanning the listing.
- Disputes resolve transparently via verified owner claim, enacted consensus proposal, or documented steward adjudication.

### 5.4 Lifecycle Status (`ACTIVE` vs. `ARCHIVAL`)
- Every primary entity **MUST** carry a `lifecycle_status` field mapping cleanly onto two public operational buckets:
  - **`ACTIVE`**: Current, living, operating, or incumbent record; eligible for claiming, active curation, and default directory views.
  - **`ARCHIVAL`**: Historical, retired, former, closed, or memorial record (satellites **MAY** expose domain sub-codes such as `IN_MEMORIAM` / `DEFUNCT_ARCHIVAL` in `iyou_clar`, `FORMER_OFFICEHOLDER` / `ARCHIVAL` in `iyou_civi`, or `CLOSED_ARCHIVAL` in `iyou_busi`, all filtering under `?lifecycle=archival`).
- **Lineage & Permalink Permanence:** Archival entries **MUST NOT** be hard-deleted. Entities **SHOULD** support a nullable self-referential `successor_to` FK so rebrands, office successors, or successor businesses preserve unbroken historical lineage.
- **Claim Lock:** Archival records **MUST** lock self-service ownership claiming to prevent squatting on retired or memorialized entities.

---

## 6. Interoperability & Portability Contract

Curated ledger satellites are sovereign nodes in a federated mesh — never walled gardens. Every satellite **MUST** guarantee user portability, open deliberation, and machine-readable cross-satellite consumption.

### 6.1 Nostr `Kind 30024` Parameterized Replaceable Personal Roster Export & Import
Every satellite **MUST** allow curators to export, sign, broadcast, and import their personal curated roster as a NIP-33 parameterized replaceable Nostr event (`kind: 30024`):

- **Required Endpoints:**
  - `GET /export/?format=nostr_30024` — Direct downloadable Kind `30024` JSON event.
  - `GET /api/v1/registry/nostr-payload/` — Unsigned Kind `30024` payload + configured relay list (`wss://relay.iyou.me`, etc.) for client-side signing via `iyou_home` (`wss://home.iyou.me:9001`) or NIP-07 (`window.nostr.signEvent`).
  - `POST /registry/import-nostr/` — Accepts an `npub` or 64-hex pubkey, queries relays for the latest `kind: 30024` event matching `d=iyou-<slug>-registry`, previews matches, and imports with duplicate resolution.
- **Canonical Event Envelope:**
  ```json
  {
    "kind": 30024,
    "pubkey": "<64-hex-secp256k1-pubkey>",
    "created_at": 1797862705,
    "tags": [
      ["d", "iyou-<slug>-registry"],
      ["title", "<APP> Curated Registry — <username>"],
      ["client", "iyou_<slug>"],
      ["<entity_tag>", "<uuid>", "<handle>", "<canonical_name>", "<rank_or_stance>"],
      ["t", "<tag_slug>"]
    ],
    "content": "[{\"id\":\"<uuid>\",\"handle\":\"<handle>\",\"canonical_name\":\"<name>\",\"pillar\":\"<PILLAR>\",\"lifecycle_status\":\"ACTIVE\",\"manifest_url\":\"https://<slug>.iyou.me/api/v1/<entities>/by-handle/@<handle>/manifest.json\",\"links\":[]}]"
  }
  ```
- **Namespace Rule:** The `d` tag **MUST** be strictly namespaced per satellite (`iyou-clar-registry`, `iyou-civi-registry`, `iyou-busi-registry`) so a user's civic watchlist never overwrites their creator roster on shared Nostr relays.

### 6.2 Embedded `Kind 1111` Deliberation Threads (NIP-22)
- Contextual discussion, evidence submission, and dispute deliberation attached to a ledger entity **MUST** use Nostr `kind: 1111` threaded contextual comments (`OMNI_SOCIAL_PEER_FEDERATION_SPEC.md` §4.3.3) rather than proprietary, locked-in comment tables.
- **Root Scope Anchor:** Comments anchor to the entity's canonical manifest URL via NIP-22 external scope tags (`["I", "https://<slug>.iyou.me/api/v1/<entities>/<uuid>/manifest.json"]`, `["K", "web"]`) or a published root event (`["E", "<event_id>", "<relay>"]`, `["K", "30024"]`), with nested replies carrying `["e", "<parent_id>", "<relay>", "reply"]` and `["k", "1111"]`.
- **Inline Drawer Rendering:** The `<tr class="drawer-panel">` **SHOULD** lazy-load `Kind 1111` threads on expand (or on clicking the drawer's Deliberation tab) to keep initial super-spreadsheet page loads fast. Signing defaults to Level 1 Public Persona.
- **Cross-Satellite Escalation:** Long-form structured pre-vote deliberation (e.g., civic bills in `iyou_civi`) links directly to `iyou_foru` (`foru.iyou.me`) while preserving geographic scope.

### 6.3 Public CORS-Enabled `manifest.json` & `/search/` Endpoints
Every satellite **MUST** publish anonymous, read-only, CORS-enabled (`Access-Control-Allow-Origin: *`, `Access-Control-Allow-Methods: GET, OPTIONS`) JSON endpoints so sibling satellites (`iyou_show`, `iyou_hear`, `iyou_muse`, `iyou_poly`, `iyou_wun`, `iyou_foru`, `iyou_dine`) and external clients can consume canonical records without scraping HTML:

| Endpoint | Purpose | Required Query / Path Parameters |
|:---|:---|:---|
| `GET /api/v1/<entities>/search/` | Cross-satellite directory search | `?q=`, `?pillar=`, `?lifecycle=active\|archival`, `?geo=`, `?limit=` (capped, e.g. `<= 100`) |
| `GET /api/v1/<entities>/<uuid>/manifest.json` | Canonical entity manifest by UUID | UUID primary key |
| `GET /api/v1/<entities>/by-handle/@<handle>/manifest.json` | Canonical entity manifest by handle | Resolves active `slug_or_handle` AND historical `previous_slugs` |
| `GET /.well-known/nostr.json` | NIP-05 identity resolution | Optional `?name=<handle>` for verified entities with Nostr pubkeys |

#### Canonical `manifest.json` Envelope
```json
{
  "spec": "OMNI-LEDGER-PATTERN-V1",
  "satellite": "iyou_<slug>",
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "handle": "example-handle",
  "previous_slugs": [],
  "canonical_name": "Example Entity",
  "lifecycle_status": "ACTIVE",
  "is_verified": true,
  "is_disputed": false,
  "claimed_by_did": "did:web:example.org",
  "pillar": "PRIMARY_PILLAR",
  "consensus_tags": ["subgenre-a", "niche-b"],
  "links": [
    {
      "platform": "website",
      "url": "https://example.org",
      "handle": "example.org",
      "is_primary": true,
      "is_verified": true
    }
  ],
  "manifest_url": "https://<slug>.iyou.me/api/v1/<entities>/by-handle/@example-handle/manifest.json",
  "updated_at": "2026-12-21T14:00:00Z",
  "domain_extensions": {}
}
```
> **Privacy & Provenance Check:** When `is_verified` is `true`, `created_by` **MUST NOT** appear anywhere in the manifest or `/search/` response.

---

## 7. Domain Extension Hooks

Satellites specialize the shared Curated Ledger core exclusively through cleanly scoped extension models, drawer widgets, search tokens, and the `domain_extensions` block of `manifest.json`. Core invariants (§2–§6) **MUST NOT** be weakened by domain extensions.

### Summary Matrix

| Capability Axis | `iyou_clar` (Creators) | `iyou_civi` (Civic Accountability) | `iyou_busi` (Sovereign Businesses) |
|:---|:---|:---|:---|
| **Domain / Port / Accent** | `clar.iyou.me` · `emerald` (`#10B981`) | `civi.iyou.me` · `127.0.0.1:8018` · `indigo` (`#4F46E5`) | `busi.iyou.me` · Planned (`TBD`) |
| **OIDC Client / Cookies** | `iyou-clar-satellite-client` | `iyou-civi-satellite-client` (`civi_sessionid`, `civi_csrftoken`) | `iyou-busi-satellite-client` (`busi_sessionid`, `busi_csrftoken`) |
| **Primary Entity** | `Creator` (`INDIVIDUAL`, `SHOW_BRAND`, `GROUP_ENSEMBLE`) | `CivicOfficial` anchored to `CivicSeat` + `OfficeTerm` | `BusinessEntity` anchored to `BusinessLocation` branches |
| **Attestation Polarity** | Single-polarity curator priority (`1..N`) | Bipolar stance (`APPROVE` / `NEUTRAL` / `OPPOSE`) split by Verified Constituent vs. Open Mesh Pulse | Receipt-gated patron reviews vs. unverified community notes |
| **Cross-Satellite Hook** | Media flags → `iyou_show`, `iyou_muse`, `iyou_hear` | `iyou_poly` roll-call alignment, `iyou_foru` deliberation, 1-hop Liquid Delegation | `iyou_dine` / POS receipt proofs, geographic RTL routing |
| **Kind `30024` `d` Tag** | `iyou-clar-registry` | `iyou-civi-registry` | `iyou-busi-registry` |

---

### 7.1 `iyou_clar` — Creator Authority & Ranking Specialization
`iyou_clar` (`clar.iyou.me`, `CREATOR_ECOSYSTEM_SPEC.md`) is the reference implementation of `OMNI-LEDGER-PATTERN-V1`:
- **Single-Polarity Priority Ranking (`CuratorVote`):** Curators endorse creators with an ordered integer `priority` (`1..N`), locality-stamped (`vote_country`, `vote_state`, `vote_locality`) from `GeographicRoutingMiddleware`, and verified via BIP-340 Schnorr signature in production (`DEBUG=False`).
- **Entity Composition:** Supports `entity_kind` (`INDIVIDUAL`, `SHOW_BRAND`, `GROUP_ENSEMBLE`), `members` M2M ensemble rosters, and Blossom `BUD-01` `avatar_blossom_hash`.
- **Downstream Media Discovery Flags:** Computes `has_video_links`, `has_audio_links`, and `has_art_media` inside `domain_extensions` for zero-custody routing to `iyou_show`, `iyou_hear`, and `iyou_muse`.

### 7.2 `iyou_civi` — Civic Representative & Accountability Specialization
`iyou_civi` (`civi.iyou.me`, local port `127.0.0.1:8018`, accent `indigo` `#4F46E5`, client `iyou-civi-satellite-client`, cookies `civi_sessionid` / `civi_csrftoken`) specializes the curated ledger for elected officials, appointed officers, candidates, and public seats across the Civic Quadrant (`iyou_poly`, `iyou_civi`, `iyou_foru`, and the 4th Civic Quadrant execution satellite):

1. **Seat & Term Anchors (`CivicSeat` + `OfficeTerm`):**
   - `CivicSeat` models the durable institutional office independent of who holds it: `seat_slug`, `title` (e.g., `US-IL-SEN-1`, `DKC-BOARD-DIST-4`), `jurisdiction_geo` (strictly aligned with RTL geographic tokens in `CANONICAL_GEOGRAPHIC_ROUTING_SPEC.md`, e.g., `dkc.il.us`), `chamber_or_body`, `district_code`, and `level` (`FEDERAL | STATE | COUNTY | MUNICIPAL | SPECIAL_DISTRICT`).
   - `OfficeTerm` links a `CivicOfficial` entity to a `CivicSeat` with `term_start`, `term_end`, `party_affiliation`, `election_cycle`, and `term_status` (`INCUMBENT | CANDIDATE | FORMER_ARCHIVAL`).
   - **Invariant:** When an official leaves office, their `OfficeTerm` transitions to `FORMER_ARCHIVAL` (and the official entity transitions to `ARCHIVAL` if holding no active seat or candidacy), while the `CivicSeat` links seamlessly to the incoming incumbent without erasing historical voting or accountability records.

2. **Bipolar Stance Split: Verified Constituent vs. Open Mesh Pulse:**
   - Replaces single-polarity endorsement with a bipolar stance attestation (`CivicStance`: `APPROVE (+1)`, `NEUTRAL (0)`, `OPPOSE (-1)`, signed in production via BIP-340 / enclave challenge, unique per `(user, official, term)`).
   - **Strict Non-Blending Invariant:** `iyou_civi` **MUST** partition tallies into two separate, side-by-side counters in both the super-spreadsheet row and `manifest.json`:
     - **`verified_constituent_tally`**: Counts ONLY stances from identities holding a verified/scoped geographic residency credential matching the seat's `jurisdiction_geo` (no out-of-district brigading or astroturfing).
     - **`open_mesh_pulse`**: Counts non-binding sentiment from all other authenticated `iyou` DIDs outside the seat's jurisdiction.
   - The two tallies **MUST NEVER** be summed or averaged into a single blended percentage.

3. **Poly Roll-Call Alignment (`iyou_poly` Integration):**
   - Links official legislative roll-call records (`RollCallRecord`: `official`, `poly_ballot_ref`, `bill_identifier`, `official_vote` in `YEA | NAY | ABSTAIN | ABSENT`, `recorded_at`, `source_url`) against sealed constituent consensus outcomes published by `iyou_poly` (`poly.iyou.me`).
   - Computes a transparent, deterministic **Alignment Score (`aligned_votes / comparable_votes`)** displayed in the super-spreadsheet row and expandable inline drawer, complete with per-bill links back to the corresponding `iyou_poly` ballot and `iyou_foru` deliberation record.

4. **1-Hop Liquid Delegation (`CivicDelegation`):**
   - Authenticated constituents **MAY** delegate their civic stance weight for a specific `(jurisdiction_geo, pillar_scope)` to one chosen delegate DID (`delegator_did` $\rightarrow$ `delegate_did`, optional `expires_at`, signed revocation/grant record).
   - **Hard 1-Hop Cap:** Delegation **MUST NOT** chain beyond 1 hop (`A -> B` is valid; if `B` delegates to `C`, `A`'s weight **MUST NOT** forward to `C`). This eliminates delegation cycles, opaque power brokers, and graph-traversal amplification attacks.
   - **Direct Override & Instant Revocation:** If a delegator casts a direct `CivicStance` on an official, their direct stance **MUST** immediately supersede any delegated weight for that official; revoking a delegation takes effect immediately without penalty.
   - **Scope Guard:** Delegated weight counts inside `verified_constituent_tally` **ONLY** when the *delegator* is a Verified Constituent of that seat's jurisdiction (preventing cross-district delegation laundering).

### 7.3 `iyou_busi` — Sovereign Business Directory Specialization (Planned)
`iyou_busi` (`busi.iyou.me`, Planned Satellite) specializes the curated ledger for independent merchants, cooperatives, tradespeople, and local enterprises:

1. **Multi-Branch Geographic Storefronts (`BusinessLocation`):**
   - Separates the canonical merchant identity (`BusinessEntity`, owning `claimed_by_did` / `did:web`, brand links, and taxonomy) from one-to-many physical or service-area storefronts (`BusinessLocation`: `location_slug`, `street_address`, `jurisdiction_geo` RTL code, `latitude`, `longitude`, `geohash`, `hours_json`, `fulfillment_modes` such as `IN_STORE | DELIVERY | SERVICE_AREA`, and branch-level `lifecycle_status` `ACTIVE | CLOSED_ARCHIVAL`).
   - Geographic subdomain filtering (`dkc.il.us.busi.iyou.me`) filters the super-spreadsheet to businesses with at least one `ACTIVE` branch matching the active RTL scope.

2. **Receipt-Gated Reviews (`PatronReview`):**
   - Mitigates fake-review farms and competitor sabotage by partitioning reviews into two explicit tiers:
     - **Verified Patron Reviews:** Requires a cryptographic proof of patronage bound to a one-time nullifier (e.g., merchant-signed receipt token, Lightning/Cashu payment preimage commitment, or `iyou_dine` / POS settlement attestation). Nullifiers prevent duplicate review stuffing for the same transaction while preserving zero-PII buyer privacy.
     - **Community Notes:** Unverified observations clearly labeled and visually separated from Verified Patron aggregates (never blended into the Verified Patron rating).

---

## 8. Satellite Conformance Checklist

Before any directory or accountability satellite graduates from Phase 1 Scaffolding to Active Operational status, engineers and agents **MUST** verify all eight compliance gates:

- [ ] **Brand Hygiene:** `git grep -E "i[Y]ou|I[Y]ou"` returns zero matches across templates, manifests, static assets, code, and docs (strictly lowercase `iyou`, `iyou_`, `iyou.me`).
- [ ] **UI Stack:** Hub-generated Layer 0 (`_ecosystem_bar.html`) and Layer 1 (`_standard_header.html`), canonical two-track Layer 2 (`_nav.html`), super-spreadsheet table, `<tr class="drawer-panel">` zero-reload drawers, and tokenized `registry_filter.js` with pre-compiled Tailwind CSS (zero runtime CDN scripts).
- [ ] **Secretless PKCE OIDC:** `auth_pkce.py` wired with zero `OIDC_RP_CLIENT_SECRET`, `sub` DID mapped 1:1 to `User.username`, satellite-namespaced cookies (`<slug>_sessionid`, `<slug>_csrftoken`), `SilentSSOMiddleware`, `PKCEOIDCLogoutView`, and `SEC-004` offline fallback.
- [ ] **SSRF-Safe Verification & Scout:** All claiming (`did:web`, `rel="me"`, `/.well-known/nostr.json`, BIP-340 Schnorr) and harvesting (`harvester.py` + `scout.py`) route through `validate_public_url()` / `safe_fetch_url()` with hard zero-hallucination URL pruning.
- [ ] **Three-Tier Taxonomy:** `PILLAR` / `SUBGENRE` / `NICHE` hierarchy with verified-owner primary category control and $\ge 3$ curator community tag attestation consensus.
- [ ] **Provenance & Anti-Vandalism:** `created_by` tucked behind `••• Provenance` and suppressed publicly when `is_verified=True`; structured change proposals archiving `previous_slugs`; `is_disputed` flagging; `ACTIVE` vs. `ARCHIVAL` lifecycle claim-lock.
- [ ] **Nostr & Public APIs:** Namespaced `Kind 30024` export/import (`d=iyou-<slug>-registry`), embedded NIP-22 `Kind 1111` deliberation threads, and CORS-enabled `/api/v1/<entities>/search/` + `manifest.json` endpoints.
- [ ] **Domain Extension Integrity:** Domain extensions (e.g., `iyou_civi` seat/term separation, non-blended Verified Constituent vs. Open Mesh Pulse, Poly alignment, 1-hop delegation; `iyou_busi` multi-branch locations & receipt-gated reviews) strictly preserve all core invariants above.
