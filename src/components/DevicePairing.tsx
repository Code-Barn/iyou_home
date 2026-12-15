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

import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { UnlistenFn } from "@tauri-apps/api/event";
import PairedDeviceList, { PairedDeviceRecord } from "./pairing/PairedDeviceList";
import PairQrModal from "./pairing/PairQrModal";
import RootCustodyWarningGate from "./pairing/RootCustodyWarningGate";
import { useSimpleMode } from "../context/SimpleModeContext";

export interface SyncDeltaPayload {
  item_id: string;
  personas_imported: number;
  contacts_imported: number;
  success: boolean;
  reindexed?: { profile_id: string; from_index: number; to_index: number }[];
  error?: string | null;
}

export interface PairingMeshStatus {
  state: string; // "connecting" | "subscribed" | "reconnecting" | "offline"
  relay: string;
  error?: string | null;
}

function formatMeshStatus(status: PairingMeshStatus): string {
  const relayHost = status.relay.replace(/^wss?:\/\//, "").replace(/\/$/, "");
  switch (status.state) {
    case "subscribed":
      return `Subscribed · ${relayHost}`;
    case "connecting":
      return "Connecting...";
    case "reconnecting":
      return "Reconnecting...";
    default:
      return "Offline";
  }
}

export default function DevicePairing() {
  const { simpleMode } = useSimpleMode();
  const [devices, setDevices] = useState<PairedDeviceRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showPairModal, setShowPairModal] = useState(false);
  const [showCustodyGate, setShowCustodyGate] = useState(false);
  const [syncAllBusy, setSyncAllBusy] = useState(false);
  const [syncAllNotice, setSyncAllNotice] = useState<string | null>(null);
  const [offlineDeltaInput, setOfflineDeltaInput] = useState("");
  const [offlineDeltaBusy, setOfflineDeltaBusy] = useState(false);
  const [offlineDeltaError, setOfflineDeltaError] = useState<string | null>(null);
  const [offlineDeltaNotice, setOfflineDeltaNotice] = useState<string | null>(null);
  const [meshStatus, setMeshStatus] = useState<PairingMeshStatus>({
    state: "connecting",
    relay: "wss://relay.iyou.me",
  });
  const [syncDeltaBanner, setSyncDeltaBanner] = useState<{ kind: "success" | "error"; text: string } | null>(null);

  const refresh = useCallback(async () => {
    try {
      const list = await invoke<PairedDeviceRecord[]>("pair_list_devices");
      setDevices(Array.isArray(list) ? list : []);
      setError(null);
    } catch (e) {
      setError(typeof e === "string" ? e : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Reflect backend-driven pairings (real mobile handshake) into the list.
  useEffect(() => {
    let unlisten: UnlistenFn | undefined;
    let cancelled = false;
    listen<PairedDeviceRecord>("pair://status", () => {
      if (!cancelled) void refresh();
    })
      .then((fn) => {
        if (cancelled) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [refresh]);

  // Live persistent mesh listener status (Sync Relay pill).
  useEffect(() => {
    let cancelled = false;
    Promise.resolve()
      .then(() => invoke<PairingMeshStatus>("get_pairing_mesh_status"))
      .then((status) => {
        if (!cancelled && status && typeof status.state === "string") setMeshStatus(status);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    let unlisten: UnlistenFn | undefined;
    let cancelled = false;
    listen<PairingMeshStatus>("pair://mesh-status", (event) => {
      if (!cancelled && event.payload && typeof event.payload.state === "string") {
        setMeshStatus(event.payload);
      }
    })
      .then((fn) => {
        if (cancelled) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, []);

  // Reflect inbound mobile sync deltas (relay or offline) into the list,
  // surfacing typed success / rejection feedback (incl. ERR_ENCLAVE_LOCKED
  // and derivation-index collisions like "index 2 -> 4").
  useEffect(() => {
    let unlisten: UnlistenFn | undefined;
    let cancelled = false;
    listen<SyncDeltaPayload>("pair://sync-delta", (event) => {
      if (cancelled) return;
      const payload = event.payload;
      if (payload && payload.success) {
        const reindexNotes = (payload.reindexed ?? []).map(
          (r) => `index ${r.from_index} -> ${r.to_index}`,
        );
        setSyncDeltaBanner({
          kind: "success",
          text:
            `Mobile sync imported: ${payload.personas_imported} persona(s), ${payload.contacts_imported} contact(s)` +
            (reindexNotes.length > 0 ? `; re-indexed ${reindexNotes.join(", ")}` : "") +
            ".",
        });
      } else if (payload) {
        const reason = payload.error ?? "rejected";
        setSyncDeltaBanner({
          kind: "error",
          text:
            reason === "ERR_ENCLAVE_LOCKED"
              ? "Mobile sync rejected: ERR_ENCLAVE_LOCKED — unlock iyou_home and the mobile will retry."
              : `Mobile sync rejected: ${reason}`,
        });
      }
      void refresh();
    })
      .then((fn) => {
        if (cancelled) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [refresh]);

  const handleSyncAllDevices = useCallback(async () => {
    setSyncAllBusy(true);
    setSyncAllNotice(null);
    try {
      const published = await invoke<number>("pair_publish_manifest_sync", {
        deviceDid: null,
      });
      setSyncAllNotice(
        published > 0
          ? `Sync update published to ${published} device(s). Paired mobiles can pick it up with Sync Now.`
          : "No relay confirmation received — paired mobiles can still pick up the latest snapshot on their next Sync Now.",
      );
    } catch (e) {
      setSyncAllNotice(
        `Sync publish failed: ${typeof e === "string" ? e : e instanceof Error ? e.message : String(e)}`,
      );
    } finally {
      setSyncAllBusy(false);
    }
  }, []);

  const handleImportOfflineDelta = useCallback(async () => {
    if (!offlineDeltaInput.trim()) {
      setOfflineDeltaError("Paste an iyouhome://sync?delta=... URI or the sync JSON from your mobile first.");
      return;
    }
    setOfflineDeltaBusy(true);
    setOfflineDeltaError(null);
    setOfflineDeltaNotice(null);
    try {
      const result = await invoke<{ personas_imported: number; contacts_imported: number; reindexed?: unknown[] }>(
        "pair_import_mobile_delta_uri",
        { uriOrJson: offlineDeltaInput.trim() },
      );
      const reindexedCount = Array.isArray(result.reindexed) ? result.reindexed.length : 0;
      setOfflineDeltaNotice(
        `Imported ${result.personas_imported} persona(s) and ${result.contacts_imported} contact(s)` +
          (reindexedCount > 0 ? `; ${reindexedCount} burner(s) re-indexed to avoid a collision` : "") +
          ".",
      );
      setOfflineDeltaInput("");
      void refresh();
    } catch (e) {
      setOfflineDeltaError(typeof e === "string" ? e : e instanceof Error ? e.message : String(e));
    } finally {
      setOfflineDeltaBusy(false);
    }
  }, [offlineDeltaInput, refresh]);

  const activeCount = devices.filter((d) => !d.revoked_at).length;

  return (
    <div
      className="section"
      style={{
        border: "1px solid var(--border-card)",
        background: "var(--surface-card)",
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: "0.5rem",
          justifyContent: "space-between",
          flexWrap: "wrap",
        }}
      >
        <h3 style={{ margin: 0, color: "var(--text-primary)" }}>
          {"\uD83D\uDCF1"} {simpleMode ? "Connect Mobile Phone" : "Mobile Device Pairing"}{" "}
          <span
            style={{
              display: "inline-block",
              padding: "2px 10px",
              borderRadius: "999px",
              fontSize: "0.75rem",
              fontWeight: 700,
              color: activeCount > 0 ? "var(--status-unlocked)" : "var(--text-muted)",
              background: activeCount > 0 ? "rgba(16, 185, 129, 0.15)" : "var(--surface-sunken)",
              verticalAlign: "middle",
            }}
          >
            {activeCount} active
          </span>
          <span
            data-testid="sync-relay-pill"
            title={`Sync Relay listener: ${meshStatus.state}${meshStatus.error ? ` — ${meshStatus.error}` : ""}`}
            style={{
              display: "inline-block",
              padding: "2px 10px",
              borderRadius: "999px",
              fontSize: "0.75rem",
              fontWeight: 700,
              color: meshStatus.state === "subscribed" ? "var(--status-unlocked)" : "var(--text-muted)",
              background: meshStatus.state === "subscribed" ? "rgba(16, 185, 129, 0.15)" : "var(--surface-sunken)",
              border: "1px solid var(--border-card)",
              verticalAlign: "middle",
            }}
          >
            Sync Relay: {formatMeshStatus(meshStatus)}
          </span>
        </h3>
        <div style={{ display: "flex", gap: "0.5rem", alignItems: "center", flexWrap: "wrap" }}>
          <button
            type="button"
            data-testid="sync-all-devices-btn"
            onClick={() => void handleSyncAllDevices()}
            disabled={syncAllBusy || activeCount === 0}
            style={{
              padding: "0.45rem 0.95rem",
              fontSize: "0.85rem",
              cursor: syncAllBusy || activeCount === 0 ? "not-allowed" : "pointer",
              background: "transparent",
              border: "1px solid var(--border-card)",
              borderRadius: "6px",
              color: "var(--text-primary)",
              fontWeight: 600,
            }}
          >
            {syncAllBusy ? "Syncing…" : simpleMode ? "Sync Phone" : "Sync All Devices"}
          </button>
          <button
            data-testid="pair-mobile-device-btn"
            onClick={() => setShowCustodyGate(true)}
            className="btn-primary"
            style={{ padding: "0.45rem 0.95rem", fontSize: "0.85rem", cursor: "pointer" }}
          >
            {"\uFF0B"} {simpleMode ? "Connect Mobile Phone" : "Pair Mobile Device"}
          </button>
        </div>
      </div>

      <p
        style={{
          fontSize: "0.83rem",
          color: "var(--text-secondary)",
          margin: "0.5rem 0 0.75rem 0",
          lineHeight: "1.5",
        }}
      >
        {simpleMode
          ? "Connect your mobile phone to this vault securely. Paired phones allow you to access your personal profile on the go."
          : "Bind a mobile companion to this vault via an offline QR handshake. Paired devices can receive an encrypted seed frame at pairing time and sync identity material in future increments."}
      </p>

      {error && (
        <p style={{ color: "var(--status-danger)", fontSize: "0.82rem", margin: "0 0 0.5rem 0" }}>
          {error}
        </p>
      )}

      {syncAllNotice && (
        <p
          data-testid="sync-all-notice"
          role="status"
          style={{ color: "var(--status-unlocked)", fontSize: "0.82rem", margin: "0 0 0.5rem 0", fontWeight: 600 }}
        >
          {syncAllNotice}
        </p>
      )}

      {syncDeltaBanner && (
        <p
          data-testid="sync-delta-banner"
          role={syncDeltaBanner.kind === "error" ? "alert" : "status"}
          style={{
            color: syncDeltaBanner.kind === "error" ? "var(--status-danger)" : "var(--status-unlocked)",
            fontSize: "0.82rem",
            margin: "0 0 0.5rem 0",
            fontWeight: 600,
          }}
        >
          {syncDeltaBanner.text}
        </p>
      )}

      <p style={{ fontSize: "0.76rem", color: "var(--text-muted)", margin: "0 0 0.6rem 0", lineHeight: 1.45 }}>
        <strong>Inbound (Mobile → Desktop):</strong> relay sync deltas arrive automatically while the
        Sync Relay is subscribed; offline QR/URI import below.{" "}
        <strong>Outbound (Desktop → Mobile):</strong> Sync All Devices / Sync Update publish the
        latest persona snapshot to paired phones.
      </p>

      {loading ? (
        <p className="muted" style={{ fontSize: "0.83rem" }}>
          Loading paired devices…
        </p>
      ) : (
        <PairedDeviceList devices={devices} onChanged={refresh} />
      )}

      <section
        data-testid="receive-mobile-sync-panel"
        aria-label="Receive Mobile Sync (Offline QR / URI)"
        style={{
          marginTop: "0.85rem",
          border: "1px dashed var(--border-card)",
          borderRadius: "8px",
          padding: "0.6rem 0.85rem",
        }}
      >
        <h4 style={{ margin: "0 0 0.4rem 0", fontSize: "0.82rem", color: "var(--text-secondary)", fontWeight: 600 }}>
          Receive Mobile Sync (Offline QR / URI)
        </h4>
        <div>
          <p style={{ fontSize: "0.76rem", color: "var(--text-muted)", marginTop: 0, lineHeight: 1.45 }}>
            <strong>Inbound (Mobile → Desktop).</strong> If your mobile companion cannot reach the
            relay, paste its iyouhome://sync?delta=... URI or sync JSON (single item or
            multi-item array) here. New burners that collide with desktop derivation indices
            are re-indexed automatically.
          </p>
          <textarea
            rows={3}
            value={offlineDeltaInput}
            onChange={(e) => setOfflineDeltaInput(e.target.value)}
            placeholder="iyouhome://sync?delta=... or {&quot;item_id&quot;:...}"
            data-testid="offline-delta-input"
            style={{
              width: "100%",
              fontSize: "0.74rem",
              fontFamily: "var(--font-mono, monospace)",
              padding: "0.45rem",
              borderRadius: "6px",
              border: "1px solid var(--border-card)",
              boxSizing: "border-box",
              background: "var(--surface-card)",
              color: "var(--text-primary)",
            }}
          />
          {offlineDeltaError && (
            <p data-testid="offline-delta-error" role="alert" style={{ color: "var(--status-danger)", fontSize: "0.8rem" }}>
              {offlineDeltaError}
            </p>
          )}
          {offlineDeltaNotice && (
            <p data-testid="offline-delta-notice" role="status" style={{ color: "var(--status-unlocked)", fontSize: "0.8rem", fontWeight: 600 }}>
              {offlineDeltaNotice}
            </p>
          )}
          <button
            type="button"
            data-testid="import-offline-delta-btn"
            onClick={() => void handleImportOfflineDelta()}
            disabled={offlineDeltaBusy}
            className="btn-primary"
            style={{ padding: "0.4rem 0.8rem", fontSize: "0.8rem", cursor: offlineDeltaBusy ? "wait" : "pointer" }}
          >
            {offlineDeltaBusy ? "Importing…" : "Import Mobile Sync"}
          </button>
        </div>
      </section>

      {showCustodyGate && (
        <RootCustodyWarningGate
          open={showCustodyGate}
          onProceed={() => {
            setShowCustodyGate(false);
            setShowPairModal(true);
          }}
          onCancel={() => setShowCustodyGate(false)}
        />
      )}

      {showPairModal && (
        <PairQrModal
          open={showPairModal}
          onClose={() => setShowPairModal(false)}
          onPaired={refresh}
        />
      )}
    </div>
  );
}