/*
 * Copyright (C) 2026 David Byers dba Byers Brands
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

import { useEffect, useState } from "react";
import { getVersion } from "@tauri-apps/api/app";
import { useSimpleMode } from "../../context/SimpleModeContext";

export const LAST_SEEN_VERSION_KEY = "iyou_last_seen_version";

const FALLBACK_VERSION = "0.2.25";

interface WhatsNewEntry {
  full: string[];
  simple: string[];
}

/**
 * Per-release banner highlights, keyed by version. Add one entry per
 * release (and bump FALLBACK_VERSION) so the post-update banner never
 * shows stale items from an older release. For a version with no exact
 * entry, the highest entry at or below it is shown.
 */
const WHATS_NEW_BY_VERSION: Record<string, WhatsNewEntry> = {
  "0.2.19": {
    full: [
      "Real tauri-plugin-updater Minisign verification with dynamic latest.json release notes.",
      "Native macOS LAContext failover, biometric_only lock posture, and Master Seed recovery.",
      "Workstation keyboard shortcuts (Cmd/Ctrl+L to lock, Cmd/Ctrl+1–3 tabs, ? cheat-sheet).",
    ],
    simple: [
      "Verified one-click software updates with signed release notes.",
      "Smoother Touch ID / macOS login unlock with Master Seed recovery.",
      "Quick keyboard shortcuts — press ? anytime to view the cheat-sheet.",
    ],
  },
  "0.2.22": {
    full: [
      "Bidirectional mobile companion sync over the live relay: paired phones share burners and @handles both ways, with shared-seed L1 authorization and canonical L1 manifest publishing.",
      "Level 2 collision handling: a burner created offline on mobile that lands on a taken desktop index is re-indexed automatically instead of overwriting an existing persona.",
      "Signed checksum manifest: SHA256SUMS.txt ships with a detached minisign signature (SHA256SUMS.txt.minisig) — verify downloads with minisign -Vm before installing.",
    ],
    simple: [
      "Your phone and this computer now keep mobile profiles in sync both ways.",
      "New mobile burners are added safely — no profile is overwritten when indices collide.",
      "Download checksums are now digitally signed so you can verify your installer before opening it.",
    ],
  },
  // Next release: `scripts/release.sh` (default patch bump) moves the
  // manifests from 0.2.24 to 0.2.25, landing exactly on this entry.
  "0.2.25": {
    full: [
      "Encrypted file & folder sharing for file.iyou.me, plus more reliable mobile pairing over the relay: sealed-seed delivery is now acknowledged by the relay, offline Step 3 no longer auto-closes, and the pairing/manifest QRs are larger, crisper, and easier to scan.",
      "Desktop window zoom (Cmd/Ctrl + +/-/0 or the View menu), and reinstalled mobile companions now restore their home device automatically from a fresh manifest snapshot on Sync Now.",
      "Security hardening carried since v0.2.22: strict loopback Host/Origin guards with BRIDGE_HELLO attestation, per-device Local Root CA with OTA certificate refresh and live hot-reload, and a self-healing own-author relay mirror.",
    ],
    simple: [
      "You can now share encrypted files and folders with file.iyou.me, and pairing your phone is more reliable and easier to scan.",
      "Zoom this window in or out with Cmd/Ctrl + +/-/0 — and a reinstalled phone reconnects to this home automatically when it syncs.",
      "Stronger local security checks and automatic certificate updates keep every enclave connection verified.",
    ],
  },
};

function parseVersionParts(version: string): number[] {
  return version
    .trim()
    .replace(/^v/, "")
    .split(".")
    .map((part) => {
      const n = parseInt(part, 10);
      return Number.isFinite(n) ? n : 0;
    });
}

function compareVersions(a: string, b: string): number {
  const pa = parseVersionParts(a);
  const pb = parseVersionParts(b);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

/** Highlights for `version`: exact entry, else highest entry at or below it. */
export function whatsNewHighlightsFor(version: string, simpleMode: boolean): string[] {
  const key = version.trim().replace(/^v/, "");
  const known = Object.keys(WHATS_NEW_BY_VERSION).sort(compareVersions);
  let chosen = known[0];
  for (const candidate of known) {
    if (compareVersions(candidate, key) <= 0) chosen = candidate;
  }
  const entry = WHATS_NEW_BY_VERSION[chosen];
  return simpleMode ? entry.simple : entry.full;
}

interface WhatsNewBannerProps {
  /** Optional explicit version override for deterministic testing. */
  versionOverride?: string;
}

export default function WhatsNewBanner({ versionOverride }: WhatsNewBannerProps = {}) {
  const { simpleMode } = useSimpleMode();
  const [currentVersion, setCurrentVersion] = useState<string | null>(null);
  const [previousVersion, setPreviousVersion] = useState<string | null>(null);
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    let mounted = true;

    const resolveVersion = async (): Promise<string> => {
      if (versionOverride) return versionOverride;
      try {
        const ver = await getVersion();
        if (ver && typeof ver === "string" && ver.trim().length > 0) {
          return ver.trim();
        }
      } catch {
        // Non-Tauri browser or test runtime fallback
      }
      return FALLBACK_VERSION;
    };

    void resolveVersion().then((ver) => {
      if (!mounted) return;
      setCurrentVersion(ver);

      try {
        const lastSeen = localStorage.getItem(LAST_SEEN_VERSION_KEY);
        if (lastSeen === null) {
          // Greenfield first install: silently record current version without showing banner.
          localStorage.setItem(LAST_SEEN_VERSION_KEY, ver);
          setVisible(false);
          return;
        }
        if (lastSeen !== ver) {
          setPreviousVersion(lastSeen);
          setVisible(true);
        }
      } catch {
        // If localStorage is unavailable, stay hidden to avoid nagging on every render.
        setVisible(false);
      }
    });

    return () => {
      mounted = false;
    };
  }, [versionOverride]);

  if (!visible || !currentVersion) return null;

  const handleDismiss = () => {
    try {
      localStorage.setItem(LAST_SEEN_VERSION_KEY, currentVersion);
    } catch {
      // Ignore storage failures
    }
    setVisible(false);
  };

  const highlights = whatsNewHighlightsFor(currentVersion, simpleMode);

  return (
    <section
      data-testid="whats-new-banner"
      role="status"
      aria-label={`Updated to v${currentVersion}`}
      style={{
        marginBottom: "1rem",
        padding: "0.9rem 1.15rem",
        borderRadius: "10px",
        background: "var(--color-anchor-bg, rgba(124, 58, 237, 0.1))",
        border: "1px solid rgba(124, 58, 237, 0.35)",
        display: "flex",
        alignItems: "flex-start",
        justifyContent: "space-between",
        gap: "1rem",
        flexWrap: "wrap",
      }}
    >
      <div style={{ flex: "1 1 320px", minWidth: 0 }}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: "0.5rem",
            flexWrap: "wrap",
            marginBottom: "0.35rem",
          }}
        >
          <span
            style={{
              fontWeight: 700,
              fontSize: "0.95rem",
              color: "var(--text-primary)",
            }}
          >
            {"\u2728"} Updated to v{currentVersion}
          </span>
          {previousVersion && (
            <span
              style={{
                fontSize: "0.74rem",
                fontWeight: 600,
                padding: "0.1rem 0.45rem",
                borderRadius: "999px",
                background: "var(--surface-card)",
                border: "1px solid var(--border-card)",
                color: "var(--text-secondary)",
              }}
            >
              from v{previousVersion}
            </span>
          )}
        </div>
        <ul
          style={{
            margin: 0,
            paddingLeft: "1.15rem",
            fontSize: "0.82rem",
            lineHeight: 1.5,
            color: "var(--text-secondary)",
          }}
        >
          {highlights.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      </div>

      <button
        type="button"
        data-testid="whats-new-dismiss-btn"
        onClick={handleDismiss}
        style={{
          alignSelf: "center",
          padding: "0.45rem 0.95rem",
          borderRadius: "8px",
          background: "var(--accent-violet, #7c3aed)",
          color: "#ffffff",
          border: "none",
          fontWeight: 600,
          fontSize: "0.82rem",
          cursor: "pointer",
          whiteSpace: "nowrap",
        }}
      >
        Got it
      </button>
    </section>
  );
}
