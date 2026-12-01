# Beta Tester Guide — iyou_home

Welcome to the `iyou_home` beta! `iyou_home` is your local sovereign identity vault and Personal Data Store for the `iyou` ecosystem (`iyou.me`). Your keys stay on your device—no cloud provider ever holds your master seed.

---

## 1. Installing `iyou_home`

Download the latest release bundle for your operating system from the official `iyou.me` download page or GitHub Releases (and verify its SHA-256 checksum against `SHA256SUMS.txt` if desired):

- **macOS (`.dmg`):** Open the disk image, drag `iyou-home` into **Applications**, and launch it. *(During early beta, if macOS Gatekeeper warns about an unsigned build, right-click `iyou-home` → **Open** → **Open**.)*
- **Linux (`.deb` / `.AppImage`):**
  - Debian/Ubuntu: `sudo dpkg -i iyou-home_*.deb`
  - Universal: `chmod +x iyou-home_*.AppImage && ./iyou-home_*.AppImage`
- **Windows (`.exe`):** Run the NSIS installer and follow the setup wizard.

---

## 2. First-Run Vault Setup

On first launch, the **First-Run Gateway** walks you through creating or restoring your enclave:

1. **Create New Vault:** Generates a fresh 32-byte Master Root Seed inside your local enclave and derives:
   - **Level 0 — Master Root Anchor:** Your air-gapped root key (never shared with websites or QR cards).
   - **Level 1 — Primary Persona:** Your default identity for `iyou` apps (`iyou_wun`, `iyou_poly`, `iyou_chat`, etc.).
2. **Confirm Your Recovery Seed:** Write down or store your 64-character hex seed offline and complete the backup confirmation ceremony.
3. **Already Have a Seed or Backup?** Choose **Restore from Seed** or **Restore from `.iyoubackup`** on the landing screen instead of creating a new vault.

> **Tip:** You can toggle between **✨ Simple** (plain-language labels) and **⚙️ Tech** (DIDs, derivation indices, NIP-05 addresses) anytime in the top bar, and switch between **🌙 Dark** (Obsidian) and **☀️ Light** (Daylight) themes.

---

## 3. Claiming / Setting Your `@handle`

1. Go to the **🛡️ Enclave** tab and open **Persona Matrix** (or **Profiles** in Simple Mode).
2. On your **Level 1 Primary Persona** (or any **Level 2+ Disposable Profile**), click **Set @Handle** (or **Edit @Handle**).
3. Enter a 3–30 character handle using letters, numbers, underscores, or hyphens (for example, `@yourname`) and click **Save**.
4. Your handle immediately updates in:
   - The top posture bar (`Primary Identity · @yourname`),
   - Your persona card (`@yourname` and `yourname@iyou.me` in Tech Mode),
   - Your **My Contact Card** QR modal,
   - Any open `iyou` web satellites connected over the local Signature Bridge (`:9001`), and
   - Future companion phone pairing manifests.

*(Level 0 Master Root Anchor is air-gapped by design and cannot have a public handle.)*

---

## 4. Exchanging Contacts (QR & Image Import)

- **Share Your Card:** Click **🪪 My Contact Card** in the Enclave hero bar to display your high-contrast contact QR code, copy your `iyoucontact://add?...` link, or download a PNG.
- **Add a Peer:** Click **📷 Add Contact / Scan QR** to:
  - Paste a contact link (`iyoucontact://add?...`), pairing code, or Selective Disclosure Card JSON, **or**
  - Click **🖼️ Load QR Image** to select any PNG/JPG/WebP screenshot of a peer's QR code directly from your computer.

---

## 5. Pairing Your Mobile Companion (`iyou_mobile`)

1. Open the **🔑 Vault & Security** tab and expand **Pillar 1: Family & Companion Devices**.
2. Click **Pair Mobile Device** to generate a time-limited X25519 pairing QR code and 6-character verification code.
3. Scan the QR code inside `iyou_mobile` (iOS or Android), confirm the 6-character code matches on both screens, and approve the encrypted handoff.
4. Your non-L0 personas (including `@handle` / `nip05`) and contacts sync automatically, and new L2+ personas created on mobile sync back to desktop safely.

---

## 6. Locking, Unlocking & Anti-Coercion Protection

1. Open **🔑 Vault & Security** → **Pillar 2: Enclave Security & Access**.
2. Enable **App Lock**, set a 6-digit PIN, and optionally enroll OS biometrics / passkey.
3. Choose your **Anti-Coercion Unlock Mode** (click the `?` icon beside any setting for an inline explanation):
   - **Biometric Only:** Fastest daily unlock.
   - **PIN / Passphrase:** Disables biometric unlock so your enclave cannot be opened via forced Touch ID / Face ID.
   - **2FA (Bio + PIN):** Requires both biometrics and PIN sequentially.
4. Choose a **Signing Grace Window** (`Always Prompt`, `15 min`, `1 hour`, or `4 hours`) for satellite signing requests.
5. Click **🔒 Lock** in the top bar (or **Lock App** in the menu bar / system tray) at any time to seal keys immediately.

---

## 7. Creating an Encrypted Backup (`.iyoubackup`)

1. Open **🔑 Vault & Security** → **Pillar 3: Redundancy, Storage & Updates**.
2. Click **📦 Export Encrypted Backup (`.iyoubackup`)** and enter a strong passphrase.
3. Save the resulting `.iyoubackup` file to an external USB drive or offline archive. It bundles your vault keys, contacts, paired devices, preferences, and local ledgers inside an AES-256-GCM encrypted container.

---

## 8. Reporting Beta Issues

If you hit a bug, visual glitch, or unexpected lock/sync behavior, please open an issue or share a report with:

1. **App Version & OS:** Copy the `v0.2.x` pill from the top-left corner and note your OS version (macOS / Linux distro / Windows 11).
2. **Mode & Theme:** Whether you were in **Simple** or **Tech** mode, and **Dark** or **Light** theme.
3. **Steps to Reproduce:** What tab/action triggered the issue, plus any error text shown in the banner.
4. **Never Share Secrets:** Never attach `vault.json`, your 64-character hex Master Root Seed, or your `.iyoubackup` passphrase in bug reports or screenshots.
