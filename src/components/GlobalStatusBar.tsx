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
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { Profile, UpdateMetadata, UpdatePreferences, EnclaveStatusPayload } from "../lib/types";
import QuickDispatchModal from "./QuickDispatchModal";
import UpdateVettingModal from "./updater/UpdateVettingModal";
import pkg from "../../package.json";

interface GlobalStatusBarProps {
  onNavigateEnclave: () => void;
  activeProfile?: Profile | null;
  setActiveProfile?: (profile: Profile | null) => void;
}

function truncateDid(did: string, lead = 16): string {
  if (!did) return "";
  if (did.length <= lead) return did;
  return `${did.slice(0, lead)}...`;
}

export default function GlobalStatusBar({
  onNavigateEnclave,
  activeProfile: propActiveProfile,
}: GlobalStatusBarProps) {
  const [localActiveProfile, setLocalActiveProfile] = useState<Profile | null>(null);
  const activeProfile = propActiveProfile !== undefined ? propActiveProfile : localActiveProfile;
  const [copiedDid, setCopiedDid] = useState(false);
  const [isDispatchOpen, setIsDispatchOpen] = useState(false);

  // Update check states
  const [availableUpdate, setAvailableUpdate] = useState<UpdateMetadata | null>(null);
  const [isUpdateModalOpen, setIsUpdateModalOpen] = useState(false);
  const [enclaveStatus, setEnclaveStatus] = useState<EnclaveStatusPayload | null>(null);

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
        if (force) setIsUpdateModalOpen(true);
      }
    } catch {
      // silent
    }
  }, []);

  useEffect(() => {
    loadProfile();
    loadEnclaveStatus();
    checkUpdates(false);

    const interval = setInterval(() => {
      loadEnclaveStatus();
    }, 10_000);

    const unlistenUpdates = listen("app://check-updates", () => {
      checkUpdates(true);
    });
    const unlistenLocked = listen("enclave-locked", () => {
      loadEnclaveStatus();
    });
    const unlistenUnlocked = listen("enclave-unlocked", () => {
      loadEnclaveStatus();
      loadProfile();
    });

    return () => {
      clearInterval(interval);
      unlistenUpdates.then((unlisten) => unlisten());
      unlistenLocked.then((unlisten) => unlisten());
      unlistenUnlocked.then((unlisten) => unlisten());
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

  const personaLabel = activeProfile
    ? activeProfile.level === 0
      ? "Anchor (L0)"
      : `${activeProfile.name || activeProfile.profile_name} (${activeProfile.level === 1 ? "L1" : "L2"})`
    : "Loading…";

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
        {/* Left cluster: Wordmark */}
        <button
          type="button"
          className="status-bar-wordmark"
          onClick={onNavigateEnclave}
        >
          <span className="wordmark-text">iyou_home</span>
          <span className="wordmark-badge">v{pkg.version} · Enclave Active</span>
        </button>

        {/* Center cluster: Lock Posture Pulse + Instant Lock Button */}
        <div className="status-bar-lock-posture" style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
          <div
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "0.4rem",
              padding: "0.25rem 0.65rem",
              borderRadius: "999px",
              background: enclaveStatus?.locked ? "rgba(245, 158, 11, 0.12)" : "rgba(16, 185, 129, 0.12)",
              border: enclaveStatus?.locked ? "1px solid rgba(245, 158, 11, 0.3)" : "1px solid rgba(16, 185, 129, 0.3)",
              fontSize: "0.76rem",
              fontWeight: 600,
              color: enclaveStatus?.locked ? "#d97706" : "#059669",
            }}
            title={enclaveStatus?.locked ? "Enclave Locked: signing keys sealed" : "Enclave Active: keys unsealed in memory"}
          >
            <span
              style={{
                width: "8px",
                height: "8px",
                borderRadius: "50%",
                background: enclaveStatus?.locked ? "#f59e0b" : "#10b981",
                boxShadow: enclaveStatus?.locked ? "0 0 6px #f59e0b" : "0 0 6px #10b981",
              }}
            />
            <span>
              {enclaveStatus?.locked
                ? "Enclave Locked"
                : enclaveStatus?.grace_remaining_secs && enclaveStatus.grace_remaining_secs > 0
                  ? `Enclave Active (${Math.ceil(enclaveStatus.grace_remaining_secs / 60)}m grace)`
                  : "Enclave Active"}
            </span>
          </div>

          {!enclaveStatus?.locked && (
            <button
              type="button"
              onClick={handleLockEnclave}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "0.3rem",
                padding: "0.25rem 0.6rem",
                background: "transparent",
                border: "1px solid var(--color-border, #cbd5e1)",
                borderRadius: "6px",
                fontSize: "0.75rem",
                fontWeight: 600,
                color: "var(--color-text-secondary, #475569)",
                cursor: "pointer",
              }}
              title="Instantly seal keys and lock enclave"
            >
              <span>🔒</span>
              <span>Lock</span>
            </button>
          )}
        </div>

        {/* Right cluster: Update badge + Quick Dispatch trigger + Active persona pill */}
        <div style={{ display: "flex", alignItems: "center", gap: "0.6rem" }}>
          {availableUpdate && (
            <button
              type="button"
              onClick={() => setIsUpdateModalOpen(true)}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "0.3rem",
                padding: "0.25rem 0.65rem",
                background: "#ecfdf5",
                color: "#047857",
                border: "1px solid #a7f3d0",
                borderRadius: "999px",
                fontSize: "0.75rem",
                fontWeight: 700,
                cursor: "pointer",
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
              padding: "0.35rem 0.8rem",
              background: "linear-gradient(135deg, #4338ca 0%, #312e81 100%)",
              color: "#ffffff",
              border: "1px solid rgba(199, 210, 254, 0.4)",
              borderRadius: "999px",
              fontSize: "0.78rem",
              fontWeight: 700,
              cursor: "pointer",
              boxShadow: "0 1px 4px rgba(0,0,0,0.15)",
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
            title={activeProfile?.did || "No identity"}
          >
            <span className="persona-icon">{personaIcon}</span>
            <span className="persona-label">{personaLabel}</span>
            {activeProfile?.did && (
              <>
                <span className="persona-did font-mono">{truncateDid(activeProfile.did)}</span>
                <span
                  className="persona-copy"
                  onClick={(e) => {
                    e.stopPropagation();
                    handleCopyDid();
                  }}
                  title="Copy DID"
                >
                  {copiedDid ? "✓" : "📋"}
                </span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Quick Dispatch Modal */}
      <QuickDispatchModal
        isOpen={isDispatchOpen}
        onClose={() => setIsDispatchOpen(false)}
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
