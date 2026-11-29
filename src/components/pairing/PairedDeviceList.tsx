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

  const handleRemove = async (device: PairedDeviceRecord) => {
    const ok = window.confirm(
      `Permanently remove "${device.device_name}" from the device list? This will erase the record.`
    );
    if (!ok) return;
    try {
      await invoke("pair_remove_device", { deviceId: device.device_id });
      onChanged();
    } catch (err: unknown) {
      window.alert(`Remove device failed: ${err}`);
    }
  };

  return (
    <div style={{ overflowX: "auto" }}>
      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.83rem" }}>
        <thead>
          <tr style={{ textAlign: "left" }}>
            <th style={thStyle}>Device Name</th>
            <th style={thStyle}>{simpleMode ? "Connection ID" : "Device DID"}</th>
            <th style={thStyle}>Paired</th>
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
                    <div style={{ display: "inline-flex", alignItems: "center", gap: "0.5rem" }}>
                      <span style={{ color: "var(--color-text-muted)", fontSize: "0.75rem" }}>
                        {formatPairedDate(d.revoked_at || 0)}
                      </span>
                      <button
                        type="button"
                        data-testid="remove-device-btn"
                        onClick={() => handleRemove(d)}
                        style={{
                          background: "#fef2f2",
                          border: "1px solid #fca5a5",
                          color: "#b91c1c",
                          fontSize: "0.75rem",
                          padding: "3px 8px",
                          borderRadius: "4px",
                          fontWeight: 600,
                          cursor: "pointer",
                        }}
                      >
                        Remove
                      </button>
                    </div>
                  ) : (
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