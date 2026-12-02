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
import { TlsStatus } from "../lib/types";
import BlossomBrowser from "./BlossomBrowser";
import SovereignFootprint from "./SovereignFootprint";
import SovereigntyStatusPanel from "./SovereigntyStatusPanel";
import InviteManager from "./invites/InviteManager";
import AdminPanel from "./admin/AdminPanel";
import GovernanceAuditor from "./GovernanceAuditor";
import { checkAndBootstrapSponsor } from "../lib/authBridge";
import { openExternalUrl, getChatAppUrl } from "../lib/externalLauncher";
import { useSimpleMode } from "../context/SimpleModeContext";
import EnclaveSegmentedPill from "./ui/EnclaveSegmentedPill";

type ServiceStatus = "running" | "stopped" | "starting";
type SubView = "services" | "media" | "invites";

interface SyncStatus {
  last_synced_at: number;
  local_notes_count: number;
  local_blobs_count: number;
}

interface ServiceInfo {
  name: string;
  port: number;
  description: string;
  alwaysOn?: boolean;
}

const SERVICES: ServiceInfo[] = [
  {
    name: "SigBridge",
    port: 9001,
    alwaysOn: true,
    description: "Routes external signing requests to your local vault",
  },
  {
    name: "Blossom",
    port: 9002,
    description: "Content-addressed media blob storage",
  },
  {
    name: "Nostr",
    port: 9003,
    description: "Local personal relay for timeline events and articles",
  },
  {
    name: "Chat",
    port: 5222,
    description: "End-to-end encrypted mesh messaging daemon",
  },
];

const AUTO_START_DEFAULTS: Record<string, boolean> = {
  Blossom: true,
  Nostr: true,
  Chat: true,
};

export default function ServiceSwitchPanel() {
  const { simpleMode } = useSimpleMode();
  const [subView, setSubView] = useState<SubView>("services");
  const [adminAuthorized, setAdminAuthorized] = useState(false);
  const [serviceStatus, setServiceStatus] = useState<
    Record<string, ServiceStatus>
  >({
    SigBridge: "running",
    ...SERVICES.filter((s) => !s.alwaysOn).reduce(
      (acc, s) => {
        acc[s.name] = "stopped";
        return acc;
      },
      {} as Record<string, ServiceStatus>,
    ),
  });
  const [autoStart, setAutoStart] = useState<Record<string, boolean>>({});
  const [showTechDetails, setShowTechDetails] = useState(false);
  const [syncStatus, setSyncStatus] = useState<SyncStatus | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [tlsStatus, setTlsStatus] = useState<TlsStatus | null>(null);

  useEffect(() => {
    const loadSettings = async () => {
      try {
        const [settings, statuses, tls, adminProbe] = await Promise.all([
          invoke<Record<string, boolean>>("get_auto_start_settings"),
          invoke<Record<string, ServiceStatus>>("get_service_statuses"),
          invoke<TlsStatus>("get_tls_status").catch(() => null),
          invoke<{ authorized?: boolean }>("admin_probe", { satelliteId: "" }).catch(() => null),
        ]);
        if (tls) setTlsStatus(tls);
        setAdminAuthorized(Boolean(adminProbe?.authorized));
        setAutoStart((prev) => {
          const merged = { ...prev };
          for (const svc of SERVICES) {
            if (svc.name in settings) {
              merged[svc.name] = settings[svc.name];
            } else if (svc.name in AUTO_START_DEFAULTS) {
              merged[svc.name] = AUTO_START_DEFAULTS[svc.name];
            }
          }
          return merged;
        });
        setServiceStatus((prev) => ({ ...prev, ...statuses }));
      } catch (error) {
        console.error("Failed to load startup settings:", error);
      }
    };
    loadSettings();
  }, []);

  useEffect(() => {
    const loadSyncStatus = async () => {
      try {
        const status = await invoke<SyncStatus>("get_sync_status");
        setSyncStatus(status);
      } catch {
        // silent — sync status is best-effort
      }
    };
    loadSyncStatus();
  }, []);

  const handleSyncNow = async () => {
    setSyncing(true);
    try {
      await invoke("trigger_manual_sync");
      void checkAndBootstrapSponsor();
      const status = await invoke<SyncStatus>("get_sync_status");
      setSyncStatus(status);
    } catch (error) {
      console.error("Sync failed:", error);
    } finally {
      setSyncing(false);
    }
  };

  const formatSyncTime = (ts: number): string => {
    if (ts === 0) return "Never";
    const diff = Math.floor(Date.now() / 1000) - ts;
    if (diff < 60) return "Just now";
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return new Date(ts * 1000).toLocaleDateString();
  };

  const handleToggleService = async (name: string) => {
    const currentStatus = serviceStatus[name];
    const action = currentStatus === "running" ? "stop" : "start";

    try {
      const newStatus = await invoke<ServiceStatus>("toggle_service", {
        name,
        action,
      });
      setServiceStatus((prev) => ({ ...prev, [name]: newStatus }));
    } catch (error) {
      console.error(`Failed to toggle service ${name}:`, error);
    }
  };

  const handleAutoStartToggle = async (name: string, enabled: boolean) => {
    setAutoStart((prev) => ({ ...prev, [name]: enabled }));
    try {
      await invoke("set_auto_start", { name, enabled });
    } catch (error) {
      console.error(`Failed to set auto-start for ${name}:`, error);
    }
  };

  const refreshServices = useCallback(async () => {
    try {
      const [statuses, status, tls] = await Promise.all([
        invoke<Record<string, ServiceStatus>>("get_service_statuses"),
        invoke<SyncStatus>("get_sync_status").catch(() => null),
        invoke<TlsStatus>("get_tls_status").catch(() => null),
      ]);
      setServiceStatus((prev) => ({ ...prev, ...statuses }));
      if (status) setSyncStatus(status);
      if (tls) setTlsStatus(tls);
    } catch (err) {
      console.error("Failed to refresh service statuses:", err);
    }
  }, []);

  return (
    <>
      <h2 style={{ fontSize: "1.35rem", fontWeight: 700, marginBottom: "1rem", color: "var(--text-primary)" }}>
        Services
      </h2>

      {/* 1. Consolidated 3-Tab Sub-View Selector */}
      <div
        style={{
          marginBottom: "1.25rem",
          borderBottom: "1px solid var(--border-card)",
          paddingBottom: "0.75rem",
          display: "flex",
          flexWrap: "wrap",
          gap: "0.35rem",
        }}
      >
        <EnclaveSegmentedPill<SubView>
          ariaLabel="Service Views"
          value={subView}
          onChange={(val) => setSubView(val)}
          options={[
            {
              value: "services",
              label: simpleMode ? "Services" : "Services & Sync",
              icon: "⚙️",
            },
            {
              value: "media",
              label: simpleMode ? "Saved Media" : "Media & Audit",
              icon: "🗄️",
            },
            {
              value: "invites",
              label: simpleMode ? "Invites" : "Invites & Admin",
              icon: "📨",
            },
          ]}
        />
      </div>

      {/* 2. Conditional Sub-Views */}
      {subView === "services" && (
        <>
          {/* Collapsible Sovereignty HUD (Default Collapsed) */}
          <SovereigntyStatusPanel onServiceToggled={refreshServices} defaultExpanded={false} />

          {/* Elevated Sovereign Ecosystem Footprint Grid */}
          <SovereignFootprint />

          <div style={{ display: "flex", flexDirection: "column", gap: "0.75rem", marginTop: "1.5rem" }}>
            {SERVICES.map((svc) => {
              const status = serviceStatus[svc.name] || "stopped";
              const friendlyName =
                svc.name === "SigBridge"
                  ? (simpleMode ? "Vault Link (SigBridge)" : "SigBridge")
                  : svc.name === "Blossom"
                  ? (simpleMode ? "Media Storage (Blossom)" : "Blossom")
                  : svc.name === "Nostr"
                  ? (simpleMode ? "Timeline Relay (Nostr)" : "Nostr")
                  : (simpleMode ? "Encrypted Chat" : "Chat");
              return (
                <div
                  key={svc.name}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    padding: "1rem 1.25rem",
                    borderRadius: "8px",
                    background: "var(--surface-card)",
                    border: "1px solid var(--border-card)",
                    flexWrap: "wrap",
                    gap: "0.75rem",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
                    <span
                      className={`status-light ${status}`}
                      title={status}
                    />
                    <div>
                      <div style={{ fontWeight: 600, fontSize: "0.95rem", color: "var(--text-primary)" }}>
                        {friendlyName}
                      </div>
                      <div style={{ fontSize: "0.8rem", color: "var(--text-secondary)", marginTop: "0.15rem" }}>
                        {svc.description}
                      </div>
                    </div>
                  </div>

                  <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
                    {svc.alwaysOn ? (
                      <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                        {svc.name === "SigBridge" && tlsStatus && (
                          tlsStatus.is_production_cert ? (
                            <span
                              title={`Authentic Let's Encrypt TLS active for ${tlsStatus.domain} (${tlsStatus.cert_path})`}
                              style={{
                                fontSize: "0.75rem",
                                padding: "0.2rem 0.55rem",
                                borderRadius: "999px",
                                background: "rgba(16, 185, 129, 0.15)",
                                color: "var(--status-unlocked)",
                                border: "1px solid rgba(16, 185, 129, 0.3)",
                                fontWeight: 600,
                              }}
                            >
                              🔒 Let's Encrypt
                            </span>
                          ) : (
                            <span
                              title="Operating on an ephemeral self-signed fallback instead of the authentic home.iyou.me Let's Encrypt certificate. Public web origins will reject WSS connections."
                              style={{
                                fontSize: "0.75rem",
                                padding: "0.2rem 0.55rem",
                                borderRadius: "999px",
                                background: "rgba(245, 158, 11, 0.15)",
                                color: "var(--status-locked)",
                                border: "1px solid rgba(245, 158, 11, 0.3)",
                                fontWeight: 600,
                              }}
                            >
                              ⚠️ Ephemeral TLS Fallback
                            </span>
                          )
                        )}
                        <span className="always-on-badge">Always On</span>
                      </div>
                    ) : (
                      <>
                        {svc.name === "Chat" && (
                          <button
                            type="button"
                            onClick={() => {
                              void openExternalUrl(getChatAppUrl());
                            }}
                            style={{
                              fontSize: "0.82rem",
                              background: "#4f46e5",
                              color: "#ffffff",
                              border: "none",
                              padding: "0.35rem 0.7rem",
                              borderRadius: "6px",
                              cursor: "pointer",
                              fontWeight: 600,
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "0.25rem",
                              transition: "background 0.15s ease",
                            }}
                            title="Open standalone iyou_chat client"
                          >
                            Open iyou_chat ↗
                          </button>
                        )}
                        <label className="autostart-toggle">
                          <input
                            type="checkbox"
                            checked={
                              autoStart[svc.name] ??
                              AUTO_START_DEFAULTS[svc.name] ??
                              false
                            }
                            onChange={(e) =>
                              handleAutoStartToggle(svc.name, e.target.checked)
                            }
                          />
                          Autostart
                        </label>
                        <button
                          onClick={() => handleToggleService(svc.name)}
                          style={{ fontSize: "0.85rem" }}
                        >
                          {status === "running" ? "Stop" : "Start"}
                        </button>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          {/* Sync to Home Status Card */}
          <div
            style={{
              marginTop: "1.25rem",
              padding: "1rem 1.25rem",
              borderRadius: "8px",
              background: "rgba(16, 185, 129, 0.12)",
              border: "1px solid rgba(16, 185, 129, 0.3)",
            }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                flexWrap: "wrap",
                gap: "0.75rem",
              }}
            >
              <div>
                <div style={{ fontWeight: 600, fontSize: "0.95rem", color: "var(--text-primary)" }}>
                  {"\uD83D\uDD04"} Sync to Home
                </div>
                <div
                  style={{
                    fontSize: "0.8rem",
                    color: "var(--text-muted)",
                    marginTop: "0.15rem",
                  }}
                >
                  Last Synced: {syncStatus ? formatSyncTime(syncStatus.last_synced_at) : "\u2014"}
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: "1rem" }}>
                <div
                  style={{
                    fontSize: "0.8rem",
                    color: "var(--text-secondary)",
                    fontFamily: "monospace",
                  }}
                >
                  Notes: {syncStatus?.local_notes_count ?? 0} | Blobs: {syncStatus?.local_blobs_count ?? 0}
                </div>
                <button
                  onClick={handleSyncNow}
                  disabled={syncing}
                  style={{
                    fontSize: "0.85rem",
                    opacity: syncing ? 0.6 : 1,
                  }}
                >
                  {syncing ? "\u23F3 Syncing\u2026" : "\uD83D\uDD04 Sync Now"}
                </button>
              </div>
            </div>
          </div>

          {/* Technical Details Disclosure */}
          <div style={{ marginTop: "1.5rem" }}>
            <button
              type="button"
              onClick={() => setShowTechDetails(!showTechDetails)}
              style={{
                background: "none",
                border: "none",
                boxShadow: "none",
                color: "#6b7280",
                fontSize: "0.8rem",
                padding: "0.25rem 0",
                cursor: "pointer",
                display: "flex",
                alignItems: "center",
                gap: "0.3rem",
              }}
            >
              {showTechDetails ? "\u25B2" : "\u25BC"} Technical Details
            </button>
            {showTechDetails && (
              <div
                style={{
                  marginTop: "0.5rem",
                  padding: "0.75rem 1rem",
                  background: "var(--surface-sunken)",
                  border: "1px solid var(--border-card)",
                  borderRadius: "6px",
                  fontSize: "0.8rem",
                  fontFamily: "monospace",
                  color: "var(--text-mono)",
                }}
              >
                {SERVICES.map((svc) => (
                  <div key={svc.name} style={{ marginBottom: "0.3rem" }}>
                    {svc.name} <span style={{ color: "var(--text-muted)" }}>:{svc.port}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}

      {subView === "media" && (
        <>
          <BlossomBrowser />
          {!simpleMode && (
            <details
              data-testid="governance-auditor-disclosure"
              style={{
                marginTop: "1.25rem",
                background: "var(--surface-card)",
                border: "1px solid var(--border-card)",
                borderRadius: "10px",
                padding: "0.85rem 1.1rem",
              }}
            >
              <summary
                style={{
                  cursor: "pointer",
                  fontWeight: 600,
                  fontSize: "0.92rem",
                  color: "var(--text-primary)",
                  userSelect: "none",
                }}
              >
                🔍 Poll &amp; Merkle Snapshot Auditor
              </summary>
              <div style={{ marginTop: "1rem" }}>
                <GovernanceAuditor />
              </div>
            </details>
          )}
        </>
      )}

      {subView === "invites" && (
        <>
          <InviteManager />
          {(adminAuthorized || !simpleMode) && (
            <details
              data-testid="satellite-admin-disclosure"
              style={{
                marginTop: "1.25rem",
                background: "var(--surface-card)",
                border: "1px solid var(--border-card)",
                borderRadius: "10px",
                padding: "0.85rem 1.1rem",
              }}
            >
              <summary
                style={{
                  cursor: "pointer",
                  fontWeight: 600,
                  fontSize: "0.92rem",
                  color: "var(--text-primary)",
                  userSelect: "none",
                }}
              >
                🛡️ Satellite Admin &amp; Moderation
              </summary>
              <div style={{ marginTop: "1rem" }}>
                <AdminPanel />
              </div>
            </details>
          )}
        </>
      )}
    </>
  );
}
