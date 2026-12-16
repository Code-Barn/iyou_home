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

import { useState, useEffect, useCallback } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getVersion } from "@tauri-apps/api/app";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { Profile, UpdateMetadata, UpdatePreferences, EnclaveStatusPayload } from "../lib/types";
import QuickDispatchModal from "./QuickDispatchModal";
import UpdateVettingModal from "./updater/UpdateVettingModal";
import appIcon from "../assets/app-icon.png";
import pkg from "../../package.json";

interface GlobalStatusBarProps {
  onNavigateEnclave: () => void;
  activeProfile?: Profile | null;
  setActiveProfile?: (profile: Profile | null) => void;
  theme?: "obsidian" | "daylight";
  onThemeToggle?: () => void;
  simpleMode?: boolean;
  onSimpleModeToggle?: () => void;
  isLocked?: boolean;
  onLock?: () => void;
  onUnlockRequest?: () => void;
  /** Incrementing nonce requesting QuickDispatchModal open on the Encrypted Share tab. */
  shareOpenNonce?: number;
}

function truncateDid(did: string, lead = 16): string {
  if (!did) return "";
  if (did.length <= lead) return did;
  return `${did.slice(0, lead)}...`;
}

export default function GlobalStatusBar({
  onNavigateEnclave,
  activeProfile: propActiveProfile,
  theme = "obsidian",
  onThemeToggle,
  simpleMode = false,
  onSimpleModeToggle,
  isLocked: propIsLocked,
  onLock,
  onUnlockRequest,
  shareOpenNonce = 0,
}: GlobalStatusBarProps) {
  const [localActiveProfile, setLocalActiveProfile] = useState<Profile | null>(null);
  const activeProfile = propActiveProfile !== undefined ? propActiveProfile : localActiveProfile;
  const [copiedDid, setCopiedDid] = useState(false);
  const [isDispatchOpen, setIsDispatchOpen] = useState(false);
  const [dispatchInitialTab, setDispatchInitialTab] = useState<"file_share" | undefined>(undefined);
  const [appVersion, setAppVersion] = useState<string>(pkg.version);

  // Update check states
  const [availableUpdate, setAvailableUpdate] = useState<UpdateMetadata | null>(null);
  const [isUpdateModalOpen, setIsUpdateModalOpen] = useState(false);
  const [updateCheckNotice, setUpdateCheckNotice] = useState<{
    kind: "info" | "error";
    message: string;
  } | null>(null);
  const [enclaveStatus, setEnclaveStatus] = useState<EnclaveStatusPayload | null>(null);
  const [nowUnix, setNowUnix] = useState<number>(() => Math.floor(Date.now() / 1000));

  const isEffectiveLocked = Boolean(propIsLocked ?? enclaveStatus?.locked);
  const graceExpiresAtUnix =
    !isEffectiveLocked && typeof enclaveStatus?.grace_expires_at_unix === "number"
      ? enclaveStatus.grace_expires_at_unix
      : 0;
  const remainingGraceSecs = isEffectiveLocked
    ? 0
    : graceExpiresAtUnix > 0
      ? Math.max(0, graceExpiresAtUnix - nowUnix)
      : (enclaveStatus?.grace_remaining_secs ?? 0);

  useEffect(() => {
    const currentUnix = Math.floor(Date.now() / 1000);
    setNowUnix(currentUnix);
    if (isEffectiveLocked || graceExpiresAtUnix <= currentUnix) {
      return;
    }
    // SEC-005: Locally update remaining grace minutes once per minute only
    // while grace_expires_at_unix is in the future — zero idle polling.
    const timer = setInterval(() => {
      const nextUnix = Math.floor(Date.now() / 1000);
      setNowUnix(nextUnix);
      if (nextUnix >= graceExpiresAtUnix) {
        clearInterval(timer);
      }
    }, 60_000);
    return () => clearInterval(timer);
  }, [isEffectiveLocked, graceExpiresAtUnix]);

  useEffect(() => {
    if (isEffectiveLocked && isDispatchOpen) {
      setIsDispatchOpen(false);
    }
  }, [isEffectiveLocked, isDispatchOpen]);

  // System-tray quick-share deep-open: open dispatch directly on the
  // Encrypted Share tab (App suppresses the nonce while locked).
  useEffect(() => {
    if (shareOpenNonce > 0) {
      setDispatchInitialTab("file_share");
      setIsDispatchOpen(true);
    }
  }, [shareOpenNonce]);

  useEffect(() => {
    let mounted = true;
    try {
      const p = getVersion?.();
      if (p && typeof p.then === "function") {
        p.then((ver) => {
          if (mounted && ver) setAppVersion(ver);
        }).catch(() => {});
      }
    } catch {
      // Fallback stays as pkg.version
    }
    return () => {
      mounted = false;
    };
  }, []);

  const loadEnclaveStatus = useCallback(async () => {
    try {
      const s = await invoke<EnclaveStatusPayload>("get_enclave_status");
      setEnclaveStatus(s);
    } catch {
      // silent
    }
  }, []);

  const loadProfile = useCallback(async () => {
    if (propActiveProfile !== undefined) return;
    try {
      const active = await invoke<Profile | null | undefined>("get_active_profile");
      if (active && (active.profile_name || active.did || active.profile_id)) {
        setLocalActiveProfile(active);
        return;
      }
    } catch {
      // fall through to list_profiles
    }
    try {
      const [profiles, did] = await Promise.all([
        invoke<Profile[]>("list_profiles"),
        invoke<string | null>("get_active_did"),
      ]);
      if (profiles && profiles.length > 0) {
        const match =
          (did ? profiles.find((p) => p.did === did) : null) ||
          profiles.find((p) => p.active === true) ||
          profiles.find((p) => p.level === 1) ||
          profiles[0];
        setLocalActiveProfile(match || null);
      }
    } catch {
      // silent
    }
  }, [propActiveProfile]);

  const handleLockEnclave = async () => {
    onLock?.();
    try {
      await invoke("enclave_lock");
      await loadEnclaveStatus();
    } catch (err) {
      console.error("Failed to lock enclave:", err);
    }
  };

  const checkUpdates = useCallback(async (force = false) => {
    try {
      const meta = await invoke<UpdateMetadata | null>("check_for_update_vetting", { force });
      if (meta) {
        setAvailableUpdate(meta);
        setUpdateCheckNotice(null);
        if (force) setIsUpdateModalOpen(true);
      } else if (force) {
        setUpdateCheckNotice({
          kind: "info",
          message: `✓ iyou_home is up to date (v${appVersion}).`,
        });
      }
    } catch (err: unknown) {
      if (force) {
        const msg = err instanceof Error ? err.message : String(err);
        setUpdateCheckNotice({
          kind: "error",
          message: `Update check failed: ${msg}`,
        });
      }
    }
  }, [appVersion]);

  useEffect(() => {
    if (!updateCheckNotice) return;
    const timer = setTimeout(() => setUpdateCheckNotice(null), 6000);
    return () => clearTimeout(timer);
  }, [updateCheckNotice]);

  useEffect(() => {
    let disposed = false;
    loadProfile();
    loadEnclaveStatus();
    checkUpdates(false);

    const register = <T,>(
      eventName: string,
      handler: (payload: T) => void,
    ) => {
      const promise = listen<T>(eventName, (event) => {
        if (!disposed) handler(event.payload);
      });
      return () => {
        promise
          .then((unlisten) => unlisten())
          .catch(() => {});
      };
    };

    const unlistenUpdates = register<unknown>("app://check-updates", () => {
      checkUpdates(true);
    });
    const unlistenStatusChanged = register<EnclaveStatusPayload>(
      "enclave://status-changed",
      (payload) => {
        if (payload && typeof payload === "object") {
          setEnclaveStatus(payload);
          setNowUnix(Math.floor(Date.now() / 1000));
        }
      },
    );
    const unlistenLocked = register<unknown>("enclave-locked", () => {
      setEnclaveStatus((prev) =>
        prev
          ? { ...prev, locked: true, grace_remaining_secs: 0, grace_expires_at_unix: 0 }
          : {
              locked: true,
              has_vault: true,
              lock_mode: "biometric_plus_passphrase",
              grace_window_minutes: 0,
              grace_remaining_secs: 0,
              grace_expires_at_unix: 0,
            },
      );
    });
    const unlistenUnlocked = register<unknown>("enclave-unlocked", () => {
      loadEnclaveStatus();
      loadProfile();
    });

    return () => {
      disposed = true;
      unlistenUpdates();
      unlistenStatusChanged();
      unlistenLocked();
      unlistenUnlocked();
    };
  }, [loadProfile, loadEnclaveStatus, checkUpdates]);

  const handleCopyDid = async () => {
    if (!activeProfile?.did) return;
    try {
      await writeText(activeProfile.did);
    } catch {
      try {
        await navigator.clipboard.writeText(activeProfile.did);
      } catch {
        return;
      }
    }
    setCopiedDid(true);
    setTimeout(() => setCopiedDid(false), 2000);
  };

  const cleanHandle =
    activeProfile && activeProfile.level >= 1 && activeProfile.handle
      ? activeProfile.handle.replace(/^@+/, "").trim()
      : "";

  const basePersonaLabel = activeProfile
    ? activeProfile.level === 0
      ? simpleMode ? "Master Key (L0)" : "Anchor (L0)"
      : simpleMode
        ? (activeProfile.display_name || activeProfile.profile_name || activeProfile.name || "Personal Profile")
        : `${activeProfile.name || activeProfile.profile_name} (${activeProfile.level === 1 ? "L1" : "L2"})`
    : "Loading…";

  const personaLabel = cleanHandle
    ? `${basePersonaLabel} · @${cleanHandle}`
    : basePersonaLabel;

  const personaIcon = activeProfile
    ? activeProfile.level === 0
      ? "🛡️"
      : activeProfile.level === 1
        ? "👤"
        : "🎭"
    : "⏳";

  const handleSkipVersion = async (version: string) => {
    try {
      const prefs = await invoke<UpdatePreferences>("get_update_preferences");
      prefs.ignored_version = version;
      await invoke("set_update_preferences", { prefs });
      setAvailableUpdate(null);
    } catch (err) {
      console.error("Failed to skip update version:", err);
    }
  };

  return (
    <>
      <div className="global-status-bar">
        {/* Left cluster: Triskelion squircle logo & lowercase iyou_home wordmark */}
        <button
          type="button"
          className="status-bar-wordmark status-bar-left"
          onClick={onNavigateEnclave}
          style={{ minHeight: "36px" }}
        >
          <img src={appIcon} alt="iyou Triskelion Logo" className="status-bar-logo" />
          <span className="wordmark-text">iyou_home</span>
          <span className="wordmark-badge">
            v{appVersion}
          </span>
        </button>

        {/* Center cluster: Lock Posture Pulse + Instant Lock Button */}
        <div className="status-bar-lock-posture" style={{ display: "flex", alignItems: "center", gap: "0.6rem", flexShrink: 0 }}>
          {isEffectiveLocked ? (
            <button
              type="button"
              data-testid="enclave-locked-pill"
              className="status-pill status-pill-locked status-pill-clickable"
              onClick={onUnlockRequest}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "0.45rem",
                padding: "0.3rem 0.75rem",
                borderRadius: "999px",
                background: "rgba(245, 158, 11, 0.12)",
                border: "1px solid rgba(245, 158, 11, 0.35)",
                fontSize: "0.78rem",
                fontWeight: 600,
                color: "var(--status-locked)",
                cursor: "pointer",
                minHeight: "36px",
                boxSizing: "border-box",
              }}
              title={simpleMode ? "Safe is locked. Click to authenticate and unlock." : "Enclave is locked. Click to enter PIN/biometrics."}
            >
              <span
                style={{
                  width: "8px",
                  height: "8px",
                  borderRadius: "50%",
                  background: "var(--status-locked)",
                  boxShadow: "0 0 6px var(--status-locked)",
                }}
              />
              <span style={{ whiteSpace: "nowrap" }}>
                🔒 {simpleMode ? "Safe Locked · Unlock" : "Enclave Locked · Unlock"}
              </span>
            </button>
          ) : (
            <div
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "0.45rem",
                padding: "0.3rem 0.75rem",
                borderRadius: "999px",
                background: "rgba(16, 185, 129, 0.12)",
                border: "1px solid rgba(16, 185, 129, 0.35)",
                fontSize: "0.78rem",
                fontWeight: 600,
                color: "var(--status-unlocked)",
                minHeight: "36px",
                boxSizing: "border-box",
              }}
              title="Enclave Active: keys unsealed in memory"
            >
              <span
                style={{
                  width: "8px",
                  height: "8px",
                  borderRadius: "50%",
                  background: "var(--status-unlocked)",
                  boxShadow: "0 0 6px var(--status-unlocked)",
                }}
              />
              <span style={{ whiteSpace: "nowrap" }}>
                {remainingGraceSecs > 0
                  ? `Enclave Active (${Math.ceil(remainingGraceSecs / 60)}m grace)`
                  : (simpleMode ? "Safe Active" : "Enclave Active")}
              </span>
            </div>
          )}

          {!isEffectiveLocked && (
            <button
              type="button"
              onClick={handleLockEnclave}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "0.35rem",
                padding: "0.3rem 0.75rem",
                background: "var(--surface-subtle)",
                border: "1px solid var(--border-card)",
                borderRadius: "8px",
                fontSize: "0.78rem",
                fontWeight: 600,
                color: "var(--text-secondary)",
                cursor: "pointer",
                minHeight: "36px",
                transition: "all 0.15s ease",
              }}
              title={simpleMode ? "Lock Safe immediately" : "Instantly seal keys and lock enclave"}
            >
              <span>🔒</span>
              <span>Lock</span>
            </button>
          )}
        </div>

        {/* Right cluster: Toggles + Update badge + Dispatch + Active persona pill */}
        <div className="status-bar-right" style={{ display: "flex", alignItems: "center", gap: "0.5rem", minWidth: 0, flexShrink: 1 }}>
          {/* Simple Mode Toggle */}
          {onSimpleModeToggle && (
            <button
              type="button"
              data-testid="simple-mode-toggle-btn"
              onClick={() => onSimpleModeToggle?.()}
              aria-label={simpleMode ? "Switch to Technical Mode" : "Switch to Simple Mode"}
              title={simpleMode ? "Simple Mode active. Click for Technical Mode." : "Technical Mode active. Click for Simple Mode."}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "0.35rem",
                padding: "0.3rem 0.75rem",
                borderRadius: "999px",
                fontSize: "0.76rem",
                fontWeight: 600,
                background: simpleMode ? "var(--accent-violet)" : "var(--surface-subtle)",
                color: simpleMode ? "#ffffff" : "var(--text-secondary)",
                border: simpleMode ? "1px solid var(--accent-violet-light)" : "1px solid var(--border-card)",
                cursor: "pointer",
                minHeight: "36px",
                transition: "all 0.15s ease",
              }}
            >
              <span>{simpleMode ? "✨ Simple" : "⚙️ Tech"}</span>
            </button>
          )}

          {/* Theme Toggle (Obsidian 🌙 / Daylight ☀️) */}
          {onThemeToggle && (
            <button
              type="button"
              data-testid="theme-toggle-btn"
              onClick={() => onThemeToggle?.()}
              aria-label={theme === "obsidian" ? "Switch to Daylight Mode" : "Switch to Obsidian Dark Mode"}
              title={theme === "obsidian" ? "Obsidian Dark active. Click for Daylight Mode." : "Daylight Mode active. Click for Obsidian Dark Mode."}
              style={{
                display: "inline-flex",
                alignItems: "center",
                justifyContent: "center",
                gap: "0.35rem",
                padding: "0.3rem 0.7rem",
                borderRadius: "999px",
                fontSize: "0.78rem",
                fontWeight: 600,
                background: "var(--surface-subtle)",
                color: "var(--text-primary)",
                border: "1px solid var(--border-card)",
                cursor: "pointer",
                minHeight: "36px",
                transition: "all 0.15s ease",
              }}
            >
              <span>{theme === "obsidian" ? "🌙" : "☀️"}</span>
              <span style={{ fontSize: "0.72rem" }}>{theme === "obsidian" ? "Dark" : "Light"}</span>
            </button>
          )}

          {availableUpdate && (
            <button
              type="button"
              onClick={() => setIsUpdateModalOpen(true)}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "0.3rem",
                padding: "0.3rem 0.75rem",
                background: "rgba(16, 185, 129, 0.15)",
                color: "var(--status-unlocked)",
                border: "1px solid rgba(16, 185, 129, 0.3)",
                borderRadius: "999px",
                fontSize: "0.75rem",
                fontWeight: 700,
                cursor: "pointer",
                minHeight: "36px",
                transition: "all 0.15s",
              }}
              title="Click to cryptographically inspect and install update"
            >
              <span>🚀</span>
              <span>Update v{availableUpdate.target_version} Available</span>
            </button>
          )}

          <button
            type="button"
            className="status-bar-dispatch-btn"
            onClick={() => setIsDispatchOpen(true)}
            title="Quick Dispatcher (Note, Media Drop, Civic Poll)"
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "0.35rem",
              padding: "0.35rem 0.85rem",
              background: "linear-gradient(135deg, #7c3aed 0%, #4f46e5 100%)",
              color: "#ffffff",
              border: "1px solid rgba(199, 210, 254, 0.3)",
              borderRadius: "999px",
              fontSize: "0.78rem",
              fontWeight: 700,
              cursor: "pointer",
              boxShadow: "0 1px 4px rgba(0,0,0,0.2)",
              minHeight: "36px",
              transition: "transform 0.1s, opacity 0.15s",
            }}
          >
            <span>✍️</span>
            <span>Dispatch</span>
          </button>

          <button
            type="button"
            className="status-bar-persona"
            onClick={onNavigateEnclave}
            title={
              cleanHandle
                ? `@${cleanHandle}${activeProfile?.did ? ` — ${activeProfile.did}` : ""}`
                : activeProfile?.did || "No identity"
            }
            style={{
              minHeight: "36px",
              background: "var(--surface-subtle)",
              border: "1px solid var(--border-card)",
              color: "var(--text-primary)",
            }}
          >
            <span className="persona-icon">{personaIcon}</span>
            <span className="persona-label">{personaLabel}</span>
            {activeProfile?.did && (
              <>
                {!simpleMode && (
                  <span className="persona-did font-mono">{truncateDid(activeProfile.did)}</span>
                )}
                <span
                  className="persona-copy"
                  onClick={(e) => {
                    e.stopPropagation();
                    handleCopyDid();
                  }}
                  title={simpleMode ? "Copy Identity Card" : "Copy DID"}
                >
                  {copiedDid ? "✓" : "📋"}
                </span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Non-intrusive Update Check Feedback Banner (tray / app menu check) */}
      {updateCheckNotice && (
        <div
          data-testid="update-check-toast"
          role={updateCheckNotice.kind === "error" ? "alert" : "status"}
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "0.75rem",
            padding: "0.45rem 1.25rem",
            fontSize: "0.82rem",
            fontWeight: 600,
            background:
              updateCheckNotice.kind === "error"
                ? "rgba(220, 38, 38, 0.12)"
                : "rgba(16, 185, 129, 0.12)",
            borderBottom:
              updateCheckNotice.kind === "error"
                ? "1px solid rgba(220, 38, 38, 0.35)"
                : "1px solid rgba(16, 185, 129, 0.35)",
            color:
              updateCheckNotice.kind === "error"
                ? "var(--status-danger, #dc2626)"
                : "var(--status-unlocked, #10b981)",
          }}
        >
          <span>{updateCheckNotice.message}</span>
          <button
            type="button"
            aria-label="Dismiss update status"
            onClick={() => setUpdateCheckNotice(null)}
            style={{
              background: "transparent",
              border: "none",
              color: "inherit",
              cursor: "pointer",
              fontSize: "0.85rem",
              padding: "0.1rem 0.35rem",
              lineHeight: 1,
            }}
          >
            ✕
          </button>
        </div>
      )}

      {/* Quick Dispatch Modal */}
      <QuickDispatchModal
        isOpen={isDispatchOpen}
        initialTab={dispatchInitialTab}
        onClose={() => {
          setIsDispatchOpen(false);
          setDispatchInitialTab(undefined);
        }}
        activeProfile={activeProfile}
      />

      {/* Cryptographic Release Vetting Modal */}
      <UpdateVettingModal
        isOpen={isUpdateModalOpen}
        onClose={() => setIsUpdateModalOpen(false)}
        updateMetadata={availableUpdate}
        onInstallComplete={() => setAvailableUpdate(null)}
        onSkipVersion={handleSkipVersion}
      />
    </>
  );
}
