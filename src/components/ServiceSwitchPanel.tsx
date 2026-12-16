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
import { LocalCaActionResult, TlsStatus } from "../lib/types";
import BlossomBrowser from "./BlossomBrowser";
import EncryptedFileSharePanel from "./EncryptedFileSharePanel";
import SovereignFootprint from "./SovereignFootprint";
import SovereigntyStatusPanel from "./SovereigntyStatusPanel";
import InviteManager from "./invites/InviteManager";
import AdminPanel from "./admin/AdminPanel";
import GovernanceAuditor from "./GovernanceAuditor";
import { checkAndBootstrapSponsor } from "../lib/authBridge";
import { openExternalUrl, getChatAppUrl } from "../lib/externalLauncher";
import { useSimpleMode } from "../context/SimpleModeContext";
import EnclaveSegmentedPill from "./ui/EnclaveSegmentedPill";
import { loadUserPreferences, saveUserPreferences } from "../lib/appLock";

type ServiceStatus = "running" | "stopped" | "starting";
type SubView = "services" | "media" | "invites";
type TorMode = "disabled" | "auto" | "custom";

interface SocksProbeResult {
  reachable: boolean;
  endpoint: string;
  latency_ms: number | null;
}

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

const OTA_CERT_RENEWAL_THRESHOLD_SECS = 20 * 24 * 3600;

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
  const [authorMirroring, setAuthorMirroring] = useState(false);
  const [authorMirrorStatus, setAuthorMirrorStatus] = useState<{
    events_mirrored: number;
    blobs_mirrored: number;
    last_author_mirror_at: number;
  }>({ events_mirrored: 0, blobs_mirrored: 0, last_author_mirror_at: 0 });
  const [authorMirrorFeedback, setAuthorMirrorFeedback] = useState<{
    kind: "success" | "error";
    message: string;
  } | null>(null);
  const [tlsStatus, setTlsStatus] = useState<TlsStatus | null>(null);
  const [caBusy, setCaBusy] = useState(false);
  const [tlsRefreshBusy, setTlsRefreshBusy] = useState(false);
  const [caFeedback, setCaFeedback] = useState<{
    kind: "success" | "warning" | "error";
    message: string;
    manualInstructions?: string | null;
  } | null>(null);
  const [torMode, setTorMode] = useState<TorMode>("disabled");
  const [customSocksEndpoint, setCustomSocksEndpoint] = useState("127.0.0.1:9050");
  const [routeAllOutbound, setRouteAllOutbound] = useState(false);
  const [torBusy, setTorBusy] = useState(false);
  const [probeBusy, setProbeBusy] = useState(false);
  const [probeResult, setProbeResult] = useState<SocksProbeResult | null>(null);
  const [torFeedback, setTorFeedback] = useState<{ kind: "success" | "error"; message: string } | null>(null);

  useEffect(() => {
    const loadSettings = async () => {
      try {
        const [settings, statuses, tls, adminProbe, prefs] = await Promise.all([
          invoke<Record<string, boolean>>("get_auto_start_settings"),
          invoke<Record<string, ServiceStatus>>("get_service_statuses"),
          invoke<TlsStatus>("get_tls_status").catch(() => null),
          invoke<{ authorized?: boolean }>("admin_probe", { satelliteId: "" }).catch(() => null),
          invoke<{
            last_author_mirror_at?: number | null;
            tor_mode?: string;
            custom_socks_endpoint?: string | null;
            route_all_outbound?: boolean;
          }>("get_user_preferences").catch(() => null),
        ]);
        if (tls) setTlsStatus(tls);
        if (prefs) {
          if (prefs.tor_mode === "auto" || prefs.tor_mode === "custom" || prefs.tor_mode === "disabled") {
            setTorMode(prefs.tor_mode);
          }
          if (typeof prefs.custom_socks_endpoint === "string" && prefs.custom_socks_endpoint) {
            setCustomSocksEndpoint(prefs.custom_socks_endpoint);
          }
          if (typeof prefs.route_all_outbound === "boolean") {
            setRouteAllOutbound(prefs.route_all_outbound);
          }
        }
        if (typeof prefs?.last_author_mirror_at === "number" && prefs.last_author_mirror_at > 0) {
          setAuthorMirrorStatus((prev) => ({
            ...prev,
            last_author_mirror_at: Math.max(prev.last_author_mirror_at, prefs.last_author_mirror_at ?? 0),
          }));
        }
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

    let disposed = false;
    const unlistenTlsPromise = listen<TlsStatus>("tls://status-changed", (event) => {
      if (!disposed && event.payload) {
        setTlsStatus(event.payload);
      }
    });
    const unlistenMirrorPromise = listen<{
      events_mirrored?: number;
      blobs_mirrored?: number;
      last_author_mirror_at?: number;
    }>("mirror://author-synced", (event) => {
      if (!disposed && event.payload) {
        setAuthorMirrorStatus({
          events_mirrored: Number(event.payload.events_mirrored ?? 0),
          blobs_mirrored: Number(event.payload.blobs_mirrored ?? 0),
          last_author_mirror_at: Number(event.payload.last_author_mirror_at ?? 0),
        });
        invoke<SyncStatus>("get_sync_status")
          .then((s) => {
            if (!disposed && s) setSyncStatus(s);
          })
          .catch(() => {});
      }
    });

    return () => {
      disposed = true;
      unlistenTlsPromise.then((unlisten) => unlisten()).catch(() => {});
      unlistenMirrorPromise.then((unlisten) => unlisten()).catch(() => {});
    };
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

  const handleProbeSocks5 = async () => {
    setProbeBusy(true);
    setProbeResult(null);
    setTorFeedback(null);
    try {
      const result = await invoke<SocksProbeResult>("probe_socks5_proxy", {
        endpoint: torMode === "custom" ? customSocksEndpoint.trim() || null : null,
      });
      setProbeResult(result);
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      setProbeResult({ reachable: false, endpoint: customSocksEndpoint, latency_ms: null });
      setTorFeedback({ kind: "error", message: `SOCKS5 probe failed: ${msg}` });
    } finally {
      setProbeBusy(false);
    }
  };

  const handleSaveTorSettings = async () => {
    setTorBusy(true);
    setTorFeedback(null);
    try {
      const prefs = await loadUserPreferences();
      await saveUserPreferences({
        ...prefs,
        tor_mode: torMode,
        custom_socks_endpoint: customSocksEndpoint.trim() || null,
        route_all_outbound: routeAllOutbound,
      });
      setTorFeedback({ kind: "success", message: "Network & Tor SOCKS5 settings saved." });
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      setTorFeedback({ kind: "error", message: `Failed to save network settings: ${msg}` });
    } finally {
      setTorBusy(false);
    }
  };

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

  const handleMirrorOwnAuthorNow = async () => {
    setAuthorMirroring(true);
    setAuthorMirrorFeedback(null);
    try {
      const res = await invoke<{
        events_mirrored?: number;
        blobs_mirrored?: number;
        last_author_mirror_at?: number;
      }>("sync_own_author_events_now");
      const eventsCount = Number(res?.events_mirrored ?? 0);
      const blobsCount = Number(res?.blobs_mirrored ?? 0);
      const lastTs = Number(res?.last_author_mirror_at ?? 0);
      setAuthorMirrorStatus({
        events_mirrored: eventsCount,
        blobs_mirrored: blobsCount,
        last_author_mirror_at: lastTs,
      });
      const status = await invoke<SyncStatus>("get_sync_status").catch(() => null);
      if (status) setSyncStatus(status);
      setAuthorMirrorFeedback({
        kind: "success",
        message: `Mirrored ${eventsCount} note${eventsCount === 1 ? "" : "s"} and ${blobsCount} blob${blobsCount === 1 ? "" : "s"} from upstream relay.`,
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setAuthorMirrorFeedback({
        kind: "error",
        message: msg.includes("ERR_ENCLAVE_LOCKED")
          ? "Unlock your enclave before mirroring own-author relay posts."
          : `Relay mirror failed: ${msg}`,
      });
    } finally {
      setAuthorMirroring(false);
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

  const handleProvisionLocalCa = async () => {
    setCaBusy(true);
    setCaFeedback(null);
    try {
      const res = await invoke<LocalCaActionResult>("provision_local_ca");
      if (res?.tls_status) {
        setTlsStatus(res.tls_status);
      } else {
        const refreshed = await invoke<TlsStatus>("get_tls_status").catch(() => null);
        if (refreshed) setTlsStatus(refreshed);
      }
      setCaFeedback({
        kind: res?.trust_store_installed ? "success" : "warning",
        message: res?.message || "Local Enclave CA provisioned.",
        manualInstructions: res?.manual_instructions ?? null,
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setCaFeedback({
        kind: "error",
        message: msg.includes("ERR_ENCLAVE_LOCKED")
          ? "Unlock your enclave before provisioning the Local Enclave CA."
          : `Failed to provision Local Enclave CA: ${msg}`,
      });
    } finally {
      setCaBusy(false);
    }
  };

  const handleRevokeLocalCa = async () => {
    setCaBusy(true);
    setCaFeedback(null);
    try {
      const res = await invoke<LocalCaActionResult>("revoke_local_ca");
      if (res?.tls_status) {
        setTlsStatus(res.tls_status);
      } else {
        const refreshed = await invoke<TlsStatus>("get_tls_status").catch(() => null);
        if (refreshed) setTlsStatus(refreshed);
      }
      setCaFeedback({
        kind: "success",
        message: res?.message || "Local Enclave CA revoked.",
        manualInstructions: res?.manual_instructions ?? null,
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setCaFeedback({
        kind: "error",
        message: msg.includes("ERR_ENCLAVE_LOCKED")
          ? "Unlock your enclave before revoking the Local Enclave CA."
          : `Failed to revoke Local Enclave CA: ${msg}`,
      });
    } finally {
      setCaBusy(false);
    }
  };

  const handleRefreshTlsBundle = async () => {
    setTlsRefreshBusy(true);
    setCaFeedback(null);
    try {
      const updated = await invoke<TlsStatus>("refresh_tls_cert_bundle", { force: true });
      if (updated) {
        setTlsStatus(updated);
      }
      setCaFeedback({
        kind: "success",
        message: "TLS certificate bundle verified and hot-reloaded live.",
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setCaFeedback({
        kind: "error",
        message: msg.includes("ERR_ENCLAVE_LOCKED")
          ? "Unlock your enclave before forcing a TLS bundle refresh."
          : `TLS bundle refresh failed: ${msg}`,
      });
    } finally {
      setTlsRefreshBusy(false);
    }
  };

  const formatTlsExpiry = (expiresAt?: string | null): string => {
    if (!expiresAt) return "";
    const parsed = Date.parse(expiresAt);
    if (Number.isNaN(parsed)) return expiresAt;
    return new Date(parsed).toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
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
              const effectiveCertMode =
                svc.name === "SigBridge" && tlsStatus
                  ? (tlsStatus.cert_mode ??
                    (tlsStatus.is_production_cert ? "production" : "ephemeral_untrusted"))
                  : null;
              const tlsNeedsRenewalSoon = Boolean(
                svc.name === "SigBridge" &&
                  tlsStatus &&
                  (tlsStatus.is_expired ||
                    (typeof tlsStatus.expires_at_unix === "number" &&
                      tlsStatus.expires_at_unix - Math.floor(Date.now() / 1000) <
                        OTA_CERT_RENEWAL_THRESHOLD_SECS)),
              );
              const showRefreshTlsBundleBtn = Boolean(
                svc.name === "SigBridge" &&
                  tlsStatus &&
                  (effectiveCertMode === "production" || tlsNeedsRenewalSoon),
              );
              return (
                <div
                  key={svc.name}
                  style={{
                    display: "flex",
                    flexDirection: "column",
                    padding: "1rem 1.25rem",
                    borderRadius: "8px",
                    background: "var(--surface-card)",
                    border: "1px solid var(--border-card)",
                    gap: "0.75rem",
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

                    <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", flexWrap: "wrap" }}>
                      {svc.alwaysOn ? (
                        <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
                          {svc.name === "SigBridge" && tlsStatus && effectiveCertMode && (
                            effectiveCertMode === "production" ? (
                              <span
                                data-testid="tls-mode-badge"
                                title={`Authentic domain TLS active for ${tlsStatus.domain} (${tlsStatus.cert_path})`}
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
                            ) : effectiveCertMode === "local_ca_ephemeral" ? (
                              <span
                                data-testid="tls-mode-badge"
                                title={`24h ephemeral leaf signed by per-device Local Enclave CA (${tlsStatus.cert_path})`}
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
                                🔒 Local Enclave CA
                              </span>
                            ) : (
                              <span
                                data-testid="tls-mode-badge"
                                title="Operating on an untrusted in-memory self-signed certificate. Trust the Local Enclave CA so https://*.iyou.me can connect to wss://home.iyou.me:9001."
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

                  {/* SEC-002 Local Enclave CA & X.509 Diagnostics Strip for SigBridge */}
                  {svc.name === "SigBridge" && tlsStatus && effectiveCertMode && (
                    <div
                      data-testid="sigbridge-tls-details"
                      style={{
                        padding: "0.65rem 0.85rem",
                        borderRadius: "6px",
                        background: "var(--surface-sunken)",
                        border: "1px solid var(--border-card)",
                        fontSize: "0.78rem",
                        display: "flex",
                        flexDirection: "column",
                        gap: "0.45rem",
                      }}
                    >
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          flexWrap: "wrap",
                          gap: "0.5rem",
                        }}
                      >
                        <div style={{ display: "flex", flexWrap: "wrap", gap: "0.75rem", color: "var(--text-secondary)" }}>
                          <span>
                            Mode:{" "}
                            <strong style={{ color: "var(--text-primary)" }}>
                              {effectiveCertMode}
                            </strong>
                          </span>
                          {tlsStatus.expires_at && (
                            <span data-testid="tls-expires-at">
                              Expires:{" "}
                              <strong style={{ color: "var(--text-primary)" }}>
                                {formatTlsExpiry(tlsStatus.expires_at)}
                              </strong>
                            </span>
                          )}
                          {tlsStatus.spki_sha256 && (
                            <span
                              data-testid="tls-spki-sha256"
                              title={`SPKI SHA-256: ${tlsStatus.spki_sha256}`}
                            >
                              SPKI:{" "}
                              <code style={{ color: "var(--text-mono)" }}>
                                {tlsStatus.spki_sha256.slice(0, 16)}…
                              </code>
                            </span>
                          )}
                        </div>

                        <div style={{ display: "flex", alignItems: "center", gap: "0.45rem", flexWrap: "wrap" }}>
                          {showRefreshTlsBundleBtn && (
                            <button
                              type="button"
                              data-testid="refresh-tls-bundle-btn"
                              disabled={tlsRefreshBusy || caBusy}
                              onClick={handleRefreshTlsBundle}
                              style={{
                                fontSize: "0.78rem",
                                padding: "0.3rem 0.7rem",
                                borderRadius: "6px",
                                border: "1px solid var(--border-card)",
                                background: "var(--surface-card)",
                                color: "var(--text-primary)",
                                fontWeight: 600,
                                cursor: tlsRefreshBusy || caBusy ? "not-allowed" : "pointer",
                                opacity: tlsRefreshBusy || caBusy ? 0.65 : 1,
                              }}
                              title="Fetch, verify, and hot-reload the latest home.iyou.me TLS certificate bundle"
                            >
                              {tlsRefreshBusy ? "Refreshing TLS…" : "↻ Refresh TLS Bundle"}
                            </button>
                          )}

                          {effectiveCertMode === "ephemeral_untrusted" && (
                            <button
                              type="button"
                              data-testid="trust-local-ca-btn"
                              disabled={caBusy || tlsRefreshBusy}
                              onClick={handleProvisionLocalCa}
                              style={{
                                fontSize: "0.78rem",
                                padding: "0.3rem 0.7rem",
                                borderRadius: "6px",
                                border: "1px solid rgba(99, 102, 241, 0.45)",
                                background: "rgba(99, 102, 241, 0.16)",
                                color: "var(--text-primary)",
                                fontWeight: 600,
                                cursor: caBusy || tlsRefreshBusy ? "not-allowed" : "pointer",
                                opacity: caBusy || tlsRefreshBusy ? 0.65 : 1,
                              }}
                            >
                              {caBusy ? "Provisioning CA…" : "🛡️ Trust Local Enclave CA"}
                            </button>
                          )}

                          {effectiveCertMode === "local_ca_ephemeral" && (
                            <button
                              type="button"
                              data-testid="revoke-local-ca-btn"
                              disabled={caBusy || tlsRefreshBusy}
                              onClick={handleRevokeLocalCa}
                              style={{
                                fontSize: "0.78rem",
                                padding: "0.3rem 0.7rem",
                                borderRadius: "6px",
                                border: "1px solid rgba(239, 68, 68, 0.35)",
                                background: "rgba(239, 68, 68, 0.12)",
                                color: "var(--status-danger)",
                                fontWeight: 600,
                                cursor: caBusy || tlsRefreshBusy ? "not-allowed" : "pointer",
                                opacity: caBusy || tlsRefreshBusy ? 0.65 : 1,
                              }}
                            >
                              {caBusy ? "Revoking…" : "Revoke Local CA"}
                            </button>
                          )}
                        </div>
                      </div>

                      {effectiveCertMode === "ephemeral_untrusted" && (
                        <div style={{ color: "var(--text-muted)", lineHeight: 1.4 }}>
                          Trusting the device-local CA lets{" "}
                          <code>https://*.iyou.me</code> connect to{" "}
                          <code>wss://home.iyou.me:9001</code> without third-party
                          certificates (ephemeral 24h leaf rotated every launch).
                        </div>
                      )}

                      {(tlsStatus.is_expired || tlsStatus.warning) && (
                        <div
                          data-testid="tls-warning-banner"
                          role="alert"
                          style={{
                            padding: "0.45rem 0.65rem",
                            borderRadius: "6px",
                            background: "rgba(245, 158, 11, 0.15)",
                            border: "1px solid rgba(245, 158, 11, 0.4)",
                            color: "var(--status-locked)",
                            fontSize: "0.76rem",
                          }}
                        >
                          ⚠️ {tlsStatus.warning || "An on-disk TLS certificate has expired; using local fallback TLS."}
                        </div>
                      )}

                      {caFeedback && (
                        <div
                          data-testid="local-ca-feedback"
                          role="status"
                          style={{
                            padding: "0.45rem 0.65rem",
                            borderRadius: "6px",
                            background:
                              caFeedback.kind === "error"
                                ? "rgba(239, 68, 68, 0.14)"
                                : caFeedback.kind === "warning"
                                  ? "rgba(245, 158, 11, 0.14)"
                                  : "rgba(16, 185, 129, 0.14)",
                            border:
                              caFeedback.kind === "error"
                                ? "1px solid rgba(239, 68, 68, 0.35)"
                                : caFeedback.kind === "warning"
                                  ? "1px solid rgba(245, 158, 11, 0.35)"
                                  : "1px solid rgba(16, 185, 129, 0.35)",
                            color: "var(--text-primary)",
                            fontSize: "0.76rem",
                          }}
                        >
                          <div>{caFeedback.message}</div>
                          {caFeedback.manualInstructions && (
                            <pre
                              style={{
                                margin: "0.35rem 0 0 0",
                                padding: "0.4rem 0.55rem",
                                borderRadius: "4px",
                                background: "var(--surface-card)",
                                border: "1px solid var(--border-card)",
                                overflowX: "auto",
                                fontSize: "0.72rem",
                                color: "var(--text-mono)",
                              }}
                            >
                              {caFeedback.manualInstructions}
                            </pre>
                          )}
                        </div>
                      )}
                    </div>
                  )}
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

            {/* Own-Author Relay Mirror Status Row */}
            <div
              data-testid="own-author-mirror-card"
              style={{
                marginTop: "0.85rem",
                paddingTop: "0.85rem",
                borderTop: "1px solid rgba(16, 185, 129, 0.25)",
                display: "flex",
                flexDirection: "column",
                gap: "0.5rem",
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
                  <div style={{ fontWeight: 600, fontSize: "0.88rem", color: "var(--text-primary)" }}>
                    📡 Own-Author Relay Mirror
                  </div>
                  <div
                    data-testid="author-mirror-last-synced"
                    style={{
                      fontSize: "0.78rem",
                      color: "var(--text-muted)",
                      marginTop: "0.15rem",
                    }}
                  >
                    Last mirrored:{" "}
                    {authorMirrorStatus.last_author_mirror_at > 0
                      ? formatSyncTime(authorMirrorStatus.last_author_mirror_at)
                      : "Never"}
                  </div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "0.85rem", flexWrap: "wrap" }}>
                  <div
                    data-testid="author-mirror-counters"
                    style={{
                      fontSize: "0.78rem",
                      color: "var(--text-secondary)",
                      fontFamily: "monospace",
                    }}
                  >
                    Mirrored: {authorMirrorStatus.events_mirrored} notes | {authorMirrorStatus.blobs_mirrored} blobs
                  </div>
                  <button
                    type="button"
                    data-testid="mirror-own-author-btn"
                    onClick={handleMirrorOwnAuthorNow}
                    disabled={authorMirroring}
                    style={{
                      fontSize: "0.8rem",
                      padding: "0.35rem 0.75rem",
                      borderRadius: "6px",
                      border: "1px solid var(--border-card)",
                      background: "var(--surface-card)",
                      color: "var(--text-primary)",
                      fontWeight: 600,
                      cursor: authorMirroring ? "not-allowed" : "pointer",
                      opacity: authorMirroring ? 0.6 : 1,
                    }}
                  >
                    {authorMirroring ? "⏳ Mirroring…" : "↻ Mirror My Relay Posts"}
                  </button>
                </div>
              </div>
              {authorMirrorFeedback && (
                <div
                  data-testid="author-mirror-feedback"
                  role="status"
                  style={{
                    padding: "0.4rem 0.65rem",
                    borderRadius: "6px",
                    fontSize: "0.76rem",
                    background:
                      authorMirrorFeedback.kind === "error"
                        ? "rgba(239, 68, 68, 0.14)"
                        : "rgba(16, 185, 129, 0.14)",
                    border:
                      authorMirrorFeedback.kind === "error"
                        ? "1px solid rgba(239, 68, 68, 0.35)"
                        : "1px solid rgba(16, 185, 129, 0.35)",
                    color: "var(--text-primary)",
                  }}
                >
                  {authorMirrorFeedback.message}
                </div>
              )}
            </div>
          </div>

          {/* Network & Tor SOCKS5 Proxy */}
          <section
            data-testid="tor-socks-card"
            style={{
              marginTop: "1.5rem",
              border: "1px solid var(--border-card)",
              background: "var(--surface-card)",
              borderRadius: "8px",
              padding: "1rem",
              display: "flex",
              flexDirection: "column",
              gap: "0.65rem",
            }}
          >
            <h3 style={{ margin: 0, color: "var(--text-primary)", fontSize: "0.95rem" }}>
              Network &amp; Tor SOCKS5 Proxy
            </h3>
            <p style={{ margin: 0, fontSize: "0.8rem", color: "var(--text-secondary)", lineHeight: 1.5 }}>
              Route outbound relay &amp; Blossom federation traffic through Tor/SOCKS5.
              Local loopback daemons always bypass the proxy (non-negotiable).
            </p>
            <EnclaveSegmentedPill<TorMode>
              ariaLabel="Tor SOCKS5 Mode"
              value={torMode}
              onChange={(val) => setTorMode(val)}
              options={[
                { value: "disabled", label: "Direct" },
                { value: "auto", label: "Auto-Detect Tor" },
                { value: "custom", label: "Custom SOCKS5" },
              ]}
            />
            {torMode === "custom" && (
              <div style={{ display: "flex", flexDirection: "column", gap: "0.3rem" }}>
                <label htmlFor="custom-socks-endpoint-input" style={{ fontSize: "0.8rem", color: "var(--text-primary)", fontWeight: 600 }}>
                  Custom SOCKS5 Endpoint
                </label>
                <input
                  id="custom-socks-endpoint-input"
                  data-testid="custom-socks-endpoint-input"
                  type="text"
                  value={customSocksEndpoint}
                  onChange={(e) => setCustomSocksEndpoint(e.target.value)}
                  placeholder="127.0.0.1:9050"
                  style={{
                    padding: "0.45rem 0.6rem",
                    borderRadius: "6px",
                    border: "1px solid var(--border-card)",
                    background: "var(--surface-sunken)",
                    color: "var(--text-primary)",
                    fontFamily: "monospace",
                    fontSize: "0.82rem",
                  }}
                />
                <span style={{ fontSize: "0.75rem", color: "var(--text-muted)" }}>
                  host:port without credentials — 9050 = system Tor · 9150 = Tor Browser.
                </span>
              </div>
            )}
            <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", fontSize: "0.82rem", color: "var(--text-primary)" }}>
              <input
                type="checkbox"
                data-testid="route-all-outbound-checkbox"
                checked={routeAllOutbound}
                onChange={(e) => setRouteAllOutbound(e.target.checked)}
              />
              Route all outbound relay &amp; Blossom federation traffic through SOCKS5
            </label>
            <p style={{ margin: 0, fontSize: "0.75rem", color: "var(--text-muted)", lineHeight: 1.45 }}>
              When unchecked, only `.onion` addresses use the proxy. Local loopback daemons
              (`127.0.0.1` / `home.iyou.me` on ports 9001, 9002, 9003, 5222) always bypass the proxy.
            </p>
            <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
              <button
                type="button"
                data-testid="probe-socks5-btn"
                onClick={() => void handleProbeSocks5()}
                disabled={probeBusy}
                style={{
                  padding: "0.4rem 0.8rem",
                  fontSize: "0.8rem",
                  borderRadius: "6px",
                  border: "1px solid var(--border-card)",
                  background: "transparent",
                  color: "var(--text-primary)",
                  fontWeight: 600,
                  cursor: probeBusy ? "wait" : "pointer",
                  opacity: probeBusy ? 0.6 : 1,
                }}
              >
                {probeBusy ? "Probing…" : "Probe Proxy"}
              </button>
              <button
                type="button"
                data-testid="save-tor-settings-btn"
                onClick={() => void handleSaveTorSettings()}
                disabled={torBusy}
                className="btn-primary"
                style={{
                  padding: "0.4rem 0.8rem",
                  fontSize: "0.8rem",
                  cursor: torBusy ? "wait" : "pointer",
                  opacity: torBusy ? 0.6 : 1,
                }}
              >
                {torBusy ? "Saving…" : "Save Network Settings"}
              </button>
            </div>
            {probeResult && (
              <div
                data-testid="socks-probe-result"
                role="status"
                style={{
                  padding: "0.4rem 0.65rem",
                  borderRadius: "6px",
                  fontSize: "0.78rem",
                  background: probeResult.reachable ? "rgba(16, 185, 129, 0.14)" : "rgba(239, 68, 68, 0.14)",
                  border: probeResult.reachable
                    ? "1px solid rgba(16, 185, 129, 0.35)"
                    : "1px solid rgba(239, 68, 68, 0.35)",
                  color: "var(--text-primary)",
                }}
              >
                {probeResult.reachable
                  ? `Reachable: ${probeResult.endpoint}${probeResult.latency_ms != null ? ` (${probeResult.latency_ms} ms)` : ""}`
                  : `Not reachable: ${probeResult.endpoint}`}
              </div>
            )}
            {torFeedback && (
              <div
                data-testid="tor-settings-feedback"
                role={torFeedback.kind === "error" ? "alert" : "status"}
                style={{
                  padding: "0.4rem 0.65rem",
                  borderRadius: "6px",
                  fontSize: "0.78rem",
                  background: torFeedback.kind === "error" ? "rgba(239, 68, 68, 0.14)" : "rgba(16, 185, 129, 0.14)",
                  border: torFeedback.kind === "error"
                    ? "1px solid rgba(239, 68, 68, 0.35)"
                    : "1px solid rgba(16, 185, 129, 0.35)",
                  color: "var(--text-primary)",
                }}
              >
                {torFeedback.message}
              </div>
            )}
          </section>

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
          <div
            data-testid="service-encrypted-share-card"
            style={{
              marginBottom: "1.25rem",
              background: "var(--surface-card)",
              border: "1px solid var(--border-card)",
              borderRadius: "10px",
              padding: "1rem 1.15rem",
            }}
          >
            <div style={{ marginBottom: "0.75rem" }}>
              <div style={{ fontWeight: 700, fontSize: "0.95rem", color: "var(--text-primary)" }}>
                🔒 Encrypted Share (<code>file.iyou.me</code>)
              </div>
              <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginTop: "0.15rem" }}>
                Encrypt local files or folders in Rust, pin to local Blossom (<code>:9002</code>),
                upload via BUD-02 to <code>cdn.iyou.me</code>, and register with{" "}
                <code>file.iyou.me</code>.
              </div>
            </div>
            <EncryptedFileSharePanel compact />
          </div>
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
