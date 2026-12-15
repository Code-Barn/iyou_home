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

import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { CSSProperties } from "react";
import RevokeEscalationModal from "./RevokeEscalationModal";
import ManifestSyncQrModal from "./ManifestSyncQrModal";
import { useSimpleMode } from "../../context/SimpleModeContext";

export interface PairedDeviceRecord {
  device_id: string;
  device_did: string;
  device_name: string;
  paired_at: number;
  last_seen_at: number;
  revoked_at: number | null;
  reauthorized_at?: number | null;
  device_nostr_pubkey_hex?: string | null;
}

export function formatPairedDate(ts: number): string {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString();
}

export function formatLastSeen(ts: number): string {
  if (!ts) return "Never";
  return new Date(ts * 1000).toLocaleString();
}

function truncateDid(did: string, head = 16, tail = 8): string {
  if (did.length <= head + tail) return did;
  return `${did.slice(0, head)}…${did.slice(-tail)}`;
}

interface Props {
  devices: PairedDeviceRecord[];
  onChanged: () => void;
}

export default function PairedDeviceList({ devices, onChanged }: Props) {
  const { simpleMode } = useSimpleMode();
  const [selectedDeviceForRevoke, setSelectedDeviceForRevoke] = useState<PairedDeviceRecord | null>(null);
  const [confirmingRemoveId, setConfirmingRemoveId] = useState<string | null>(null);
  const [removingId, setRemovingId] = useState<string | null>(null);
  const [removeError, setRemoveError] = useState<string | null>(null);
  const [syncQrDevice, setSyncQrDevice] = useState<PairedDeviceRecord | null>(null);
  const [syncingId, setSyncingId] = useState<string | null>(null);
  const [syncNotice, setSyncNotice] = useState<string | null>(null);
  const activeCount = devices.filter((d) => !d.revoked_at).length;

  if (devices.length === 0) {
    return (
      <p
        style={{
          fontSize: "0.83rem",
          color: "var(--text-muted)",
          margin: 0,
          padding: "0.75rem 0",
        }}
      >
        {simpleMode
          ? "No mobile phones connected yet. Connect your phone above to sync your profile."
          : "No paired devices yet. Pair a mobile companion to mirror seed-encrypted identity frames to it over a local network."}
      </p>
    );
  }

  const handleSyncUpdate = async (device: PairedDeviceRecord) => {
    setSyncNotice(null);
    setSyncingId(device.device_id);
    try {
      const published = await invoke<number>("pair_publish_manifest_sync", {
        deviceDid: device.device_did,
      });
      setSyncNotice(
        published > 0
          ? `Sync update published to "${device.device_name}".`
          : `Sync update could not be confirmed for "${device.device_name}" — the mobile can still pick it up on its next Sync Now.`,
      );
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setSyncNotice(`Sync update to "${device.device_name}" failed: ${msg}`);
    } finally {
      setSyncingId(null);
    }
  };

  const handleRemove = async (device: PairedDeviceRecord) => {
    setRemoveError(null);
    setRemovingId(device.device_id);
    try {
      await invoke("pair_remove_device", { deviceId: device.device_id });
      setConfirmingRemoveId(null);
      onChanged();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setRemoveError(`Remove "${device.device_name}" failed: ${msg}`);
    } finally {
      setRemovingId(null);
    }
  };

  return (
    <div style={{ overflowX: "auto" }}>
      {syncNotice && (
        <div
          data-testid="sync-device-notice"
          role="status"
          style={{
            marginBottom: "0.65rem",
            padding: "0.5rem 0.75rem",
            borderRadius: "6px",
            background: "rgba(16, 185, 129, 0.1)",
            border: "1px solid rgba(16, 185, 129, 0.35)",
            color: "var(--status-unlocked)",
            fontSize: "0.8rem",
            fontWeight: 600,
          }}
        >
          {syncNotice}
        </div>
      )}
      {removeError && (
        <div
          data-testid="remove-device-error"
          role="alert"
          style={{
            marginBottom: "0.65rem",
            padding: "0.5rem 0.75rem",
            borderRadius: "6px",
            background: "rgba(220, 38, 38, 0.1)",
            border: "1px solid rgba(220, 38, 38, 0.35)",
            color: "var(--status-danger, #dc2626)",
            fontSize: "0.8rem",
            fontWeight: 600,
          }}
        >
          {removeError}
        </div>
      )}
      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.83rem" }}>
        <thead>
          <tr style={{ textAlign: "left" }}>
            <th style={thStyle}>Device Name</th>
            <th style={thStyle}>{simpleMode ? "Connection ID" : "Device DID"}</th>
            <th style={thStyle}>Paired</th>
            <th style={thStyle}>Last Seen</th>
            <th style={thStyle}>Status</th>
            <th style={{ ...thStyle, textAlign: "right" }}>Action</th>
          </tr>
        </thead>
        <tbody>
          {devices.map((d) => {
            const revoked = Boolean(d.revoked_at);
            return (
              <tr key={d.device_id} style={{ borderTop: "1px solid var(--border-card)" }}>
                <td style={tdStyle}>
                  <span style={{ fontWeight: 600, color: "var(--text-primary)" }}>{d.device_name}</span>
                  <span
                    style={{
                      display: "block",
                      fontSize: "0.72rem",
                      color: "var(--text-muted)",
                    }}
                  >
                    {d.device_id.slice(0, 8)}
                  </span>
                </td>
                <td style={tdStyle}>
                  {simpleMode ? (
                    <span style={{ color: "var(--text-secondary)", fontSize: "0.8rem" }}>
                      Authorized Companion
                    </span>
                  ) : (
                    <span
                      title={d.device_did}
                      style={{ fontFamily: "var(--font-mono, monospace)", color: "var(--text-mono)" }}
                    >
                      {truncateDid(d.device_did)}
                    </span>
                  )}
                </td>
                <td style={{ ...tdStyle, color: "var(--text-secondary)" }}>{formatPairedDate(d.paired_at)}</td>
                <td style={{ ...tdStyle, color: "var(--text-secondary)" }}>
                  <span data-testid="device-last-seen" title={d.last_seen_at ? formatLastSeen(d.last_seen_at) : "Never seen"}>
                    {formatLastSeen(d.last_seen_at)}
                  </span>
                </td>
                <td style={tdStyle}>
                  <div style={{ display: "flex", flexDirection: "column", gap: "0.2rem" }}>
                    <span
                      style={{
                        display: "inline-block",
                        padding: "2px 8px",
                        borderRadius: "999px",
                        fontSize: "0.75rem",
                        fontWeight: 600,
                        color: revoked ? "var(--text-muted)" : "var(--status-unlocked)",
                        background: revoked ? "var(--surface-sunken)" : "rgba(16, 185, 129, 0.15)",
                        width: "fit-content",
                      }}
                    >
                      {revoked ? "Revoked" : "Active"}
                    </span>
                    {d.reauthorized_at && !revoked && (
                      <span
                        style={{
                          fontSize: "0.7rem",
                          color: "var(--accent-peer-blue)",
                          fontWeight: 500,
                        }}
                      >
                        Re-authorized {formatPairedDate(d.reauthorized_at)}
                      </span>
                    )}
                  </div>
                </td>
                <td style={{ ...tdStyle, textAlign: "right" }}>
                  {revoked ? (
                    <div style={{ display: "inline-flex", alignItems: "center", gap: "0.5rem", flexWrap: "wrap", justifyContent: "flex-end" }}>
                      <span style={{ color: "var(--color-text-muted)", fontSize: "0.75rem" }}>
                        {formatPairedDate(d.revoked_at || 0)}
                      </span>
                      {confirmingRemoveId === d.device_id ? (
                        <>
                          <button
                            type="button"
                            data-testid="confirm-remove-device-btn"
                            disabled={removingId === d.device_id}
                            onClick={() => handleRemove(d)}
                            style={{
                              background: "#dc2626",
                              border: "1px solid #b91c1c",
                              color: "#fff",
                              fontSize: "0.75rem",
                              padding: "3px 8px",
                              borderRadius: "4px",
                              fontWeight: 600,
                              cursor: removingId === d.device_id ? "not-allowed" : "pointer",
                              opacity: removingId === d.device_id ? 0.6 : 1,
                            }}
                          >
                            {removingId === d.device_id ? "Removing…" : "Confirm Revoke"}
                          </button>
                          <button
                            type="button"
                            data-testid="cancel-remove-device-btn"
                            disabled={removingId === d.device_id}
                            onClick={() => {
                              setConfirmingRemoveId(null);
                              setRemoveError(null);
                            }}
                            style={{
                              background: "var(--surface-subtle)",
                              border: "1px solid var(--border-card)",
                              color: "var(--text-secondary)",
                              fontSize: "0.75rem",
                              padding: "3px 8px",
                              borderRadius: "4px",
                              fontWeight: 600,
                              cursor: "pointer",
                            }}
                          >
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          data-testid="remove-device-btn"
                          onClick={() => {
                            setRemoveError(null);
                            setConfirmingRemoveId(d.device_id);
                          }}
                          style={{
                            background: "rgba(239, 68, 68, 0.12)",
                            border: "1px solid rgba(239, 68, 68, 0.35)",
                            color: "var(--status-danger, #dc2626)",
                            fontSize: "0.75rem",
                            padding: "3px 8px",
                            borderRadius: "4px",
                            fontWeight: 600,
                            cursor: "pointer",
                          }}
                        >
                          Remove
                        </button>
                      )}
                    </div>
                  ) : (
                    <div style={{ display: "inline-flex", alignItems: "center", gap: "0.5rem", flexWrap: "wrap", justifyContent: "flex-end" }}>
                      <button
                        type="button"
                        data-testid="sync-device-btn"
                        disabled={syncingId === d.device_id}
                        onClick={() => void handleSyncUpdate(d)}
                        style={{
                          background: "transparent",
                          border: "1px solid var(--status-unlocked)",
                          color: "var(--status-unlocked)",
                          fontSize: "0.78rem",
                          padding: "4px 10px",
                          borderRadius: "4px",
                          fontWeight: 600,
                          cursor: syncingId === d.device_id ? "wait" : "pointer",
                        }}
                      >
                        {syncingId === d.device_id ? "Syncing…" : "Sync Update"}
                      </button>
                      <button
                        type="button"
                        data-testid="sync-device-qr-btn"
                        onClick={() => setSyncQrDevice(d)}
                        style={{
                          background: "transparent",
                          border: "1px solid var(--border-card)",
                          color: "var(--text-secondary)",
                          fontSize: "0.78rem",
                          padding: "4px 10px",
                          borderRadius: "4px",
                          fontWeight: 600,
                          cursor: "pointer",
                        }}
                      >
                        Sync QR
                      </button>
                      <button
                        type="button"
                        data-testid="revoke-device-btn"
                        onClick={() => setSelectedDeviceForRevoke(d)}
                        style={{
                          background: "transparent",
                          border: "1px solid #dc2626",
                          color: "#dc2626",
                          fontSize: "0.78rem",
                          padding: "4px 10px",
                          borderRadius: "4px",
                          fontWeight: 600,
                          cursor: "pointer",
                        }}
                      >
                        Revoke
                      </button>
                    </div>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <p
        style={{
          fontSize: "0.75rem",
          color: "var(--color-text-muted)",
          margin: "0.5rem 0 0 0",
        }}
      >
        {activeCount} active · {devices.length - activeCount} revoked
      </p>

      <ManifestSyncQrModal
        open={Boolean(syncQrDevice)}
        deviceDid={syncQrDevice?.device_did ?? null}
        deviceName={syncQrDevice?.device_name ?? null}
        onClose={() => setSyncQrDevice(null)}
      />

      {selectedDeviceForRevoke && (
        <RevokeEscalationModal
          open={Boolean(selectedDeviceForRevoke)}
          device={selectedDeviceForRevoke}
          onClose={() => setSelectedDeviceForRevoke(null)}
          onSuccess={() => {
            setSelectedDeviceForRevoke(null);
            onChanged();
          }}
        />
      )}
    </div>
  );
}

const thStyle: CSSProperties = {
  padding: "0.5rem 0.75rem",
  fontWeight: 600,
  color: "var(--text-secondary)",
  borderBottom: "2px solid var(--border-card)",
};

const tdStyle: CSSProperties = {
  padding: "0.65rem 0.75rem",
  verticalAlign: "middle",
};