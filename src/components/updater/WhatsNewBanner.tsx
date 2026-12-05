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

const FALLBACK_VERSION = "0.2.19";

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

  const highlights = simpleMode
    ? [
        "Verified one-click software updates with signed release notes.",
        "Smoother Touch ID / macOS login unlock with Master Seed recovery.",
        "Quick keyboard shortcuts — press ? anytime to view the cheat-sheet.",
      ]
    : [
        "Real tauri-plugin-updater Minisign verification with dynamic latest.json release notes.",
        "Native macOS LAContext failover, biometric_only lock posture, and Master Seed recovery.",
        "Workstation keyboard shortcuts (Cmd/Ctrl+L to lock, Cmd/Ctrl+1–3 tabs, ? cheat-sheet).",
      ];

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
