# Omni-Social Fleet Directive: Strictly Lowercase Brand & Trademark Hygiene

> **Status:** Canonical Fleet Invariant (Applies to ALL Satellites, Web Apps, PWAs, Mobile Apps & Enclaves)  
> **Cross-Reference:** `ENCLAVE_VISUAL_LANGUAGE_SPEC.md` §3.1, `BRAND_ASSET_STANDARDIZATION_SPEC.md`, `STANDARD_UI_SPECIFICATION.md`

---

## 1. The Rule (Mandatory Across All Satellites)

The ecosystem brand is **strictly lowercase**:
- `iyou`
- `iyou_` (e.g. `iyou_file`, `iyou_chat`, `iyou_hive`, `iyou_noti`, `iyou_idp`, `iyou_home`, `iyou_blog`, `iyou_draw`, `iyou_wun`, `iyou_poly`)
- `iyou.me` (and subdomains `*.iyou.me`)

**PROHIBITED:** Never place a lowercase `i` immediately before an uppercase `Y` anywhere in user-facing copy, PWA manifests (`name` / `short_name`), `<title>` tags, OpenGraph metadata, emails, notifications, docs, assets, or test fixtures.

**Rationale (Trademark Hygiene):** Combining a lowercase `i` prefix with a capitalized noun mirrors Apple's registered trademark family (`iPhone`, `iPad`, `iCloud`, `iMessage`). Keeping the brand strictly lowercase (`iyou` / `iyou_` / `iyou.me`) protects trademark distinctiveness across the entire Omni-Social fleet.

> *Note:* Previously this rule appeared primarily inside `ENCLAVE_VISUAL_LANGUAGE_SPEC.md` §3.1, so web satellite agents frequently missed it—most visibly causing PWAs to install under a forbidden CamelCase home-screen name. This specification elevates it as a standalone fleet-wide invariant.

---

## 2. Allowed vs. Forbidden Examples

| Context | Canonical (Use This) | Forbidden (Never Use) |
| :--- | :--- | :--- |
| PWA `manifest.webmanifest` `short_name` | `"iyou_file"`, `"iyou_chat"`, `"iyou_hive"` | lowercase `i` + uppercase `Y` |
| PWA `manifest.webmanifest` `name` | `"iyou_file — Zero-Knowledge Transfer & Vault"` | lowercase `i` + uppercase `Y` |
| Page `<title>` / Headers / Footers | `iyou_file`, `iyou_hive`, `iyou_blog` | lowercase `i` + uppercase `Y` |
| Notification copy / Emails | `"Sign in via iyou_idp"` | lowercase `i` + uppercase `Y` |
| Test DIDs & fixtures | `did:key:z6MkiyouSender...` | `did:key:z6Mk` + lowercase `i` + uppercase `Y` |
| PascalCase JS/Python identifiers (when language convention requires) | `IyouClient`, `IyouFilePicker` (capital `I`, lowercase `you`) | lowercase `i` + uppercase `Y` |

---

## 3. Drop-In Snippet for Every Satellite's `AGENT.md`

Add this invariant to every satellite repository's `AGENT.md`:

> **Strictly Lowercase Brand & Trademark Hygiene (`docs/ecosystem_shared/BRAND_TRADEMARK_HYGIENE_SPEC.md`):** The brand identifier is strictly lowercase `iyou`, `iyou_`, or `iyou.me` (e.g. `iyou_<slug>`). Placing a lowercase `i` immediately before an uppercase `Y` is strictly prohibited anywhere in UI copy, PWA manifests (`name` / `short_name`), `<title>` tags, notifications, assets, test fixtures, documentation, or code — specifically to avoid any similarity to Apple's `iPhone`/`iPad` trademark style. Always use `iyou_<slug>` in `manifest.webmanifest` and all user-facing surfaces.

---

## 4. Satellite Audit & Remediation Checklist (Copy-Paste Task for Any Satellite Agent)

1. **Scan the repository** (excluding `.git`, `.venv`, `node_modules`, and read-only synced docs):
   ```bash
   grep -rn "i[Y]ou" --exclude-dir=.git --exclude-dir=.venv --exclude-dir=node_modules --exclude-dir=__pycache__ --exclude-dir=ecosystem_shared .
   ```
2. **Fix `manifest.webmanifest` / `manifest.json` & Bust Caches:**
   - Set `"short_name": "iyou_<slug>"` and `"name": "iyou_<slug> — <Descriptor>"`.
   - Serve `/manifest.webmanifest` and `/manifest.json` with `Cache-Control: no-cache` so browsers always re-fetch updated manifests.
   - Bump `CACHE_NAME` in `sw.js` (e.g., `-vN` → `-v(N+1)`) so installed PWAs flush cached old manifests on reload.
   - *(Operator note: On iOS/Android/Chrome, remove and re-add an already-pinned home-screen PWA icon after deploying so the OS refreshes the home-screen label.)*
3. **Add a permanent automated pytest regression guard:**
   ```python
   from pathlib import Path


   def test_no_forbidden_apple_style_brand_spelling():
       """Enforce BRAND_TRADEMARK_HYGIENE_SPEC: never lowercase 'i' before uppercase 'Y'."""
       base_dir = Path(__file__).resolve().parent.parent
       forbidden = "i" + "You"
       skip_dirs = {
           ".git",
           ".venv",
           "node_modules",
           "__pycache__",
           "staticfiles",
           "ecosystem_shared",
       }
       text_suffixes = {
           ".py",
           ".html",
           ".js",
           ".ts",
           ".css",
           ".json",
           ".webmanifest",
           ".md",
           ".toml",
           ".sh",
           ".example",
       }

       offenders = []
       for path in base_dir.rglob("*"):
           if any(part in skip_dirs for part in path.parts):
               continue
           if not path.is_file() or path.suffix not in text_suffixes:
               continue
           if forbidden in path.read_text(encoding="utf-8", errors="ignore"):
               offenders.append(str(path.relative_to(base_dir)))

       assert offenders == [], f"Forbidden trademark spelling found in: {offenders}"
   ```
4. **Verify & Commit:**
   ```bash
   uv run python manage.py check
   uv run ruff check .
   uv run pytest -v
   git add -A
   git commit -m "fix(brand): enforce lowercase iyou_<slug> trademark hygiene and add regression guard"
   ```
