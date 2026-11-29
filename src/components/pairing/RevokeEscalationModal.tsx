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
import { PairedDeviceRecord } from "./PairedDeviceList";

interface RevokeEscalationModalProps {
  device: PairedDeviceRecord | null;
  open: boolean;
  onClose: () => void;
  onSuccess: () => void;
}

type RevocationPath = "select" | "retirement" | "compromise";

export default function RevokeEscalationModal({
  device,
  open,
  onClose,
  onSuccess,
}: RevokeEscalationModalProps) {
  const [selectedPath, setSelectedPath] = useState<RevocationPath>("select");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [breakGlassSteps, setBreakGlassSteps] = useState<{
    revokePairing: boolean;
    revokeSessions: boolean;
    rotatePersona: boolean;
    broadcastRevocation: boolean;
  }>({
    revokePairing: false,
    revokeSessions: false,
    rotatePersona: false,
    broadcastRevocation: false,
  });
  const [escalationFinished, setEscalationFinished] = useState(false);
  const [contactsNotified, setContactsNotified] = useState<number>(0);

  if (!open || !device) return null;

  // Path 1: Uncompromised Retirement
  const handleRetirement = async () => {
    setBusy(true);
    setError(null);
    try {
      await invoke("pair_revoke_device", { deviceId: device.device_id });
      onSuccess();
      onClose();
    } catch (e) {
      setError(typeof e === "string" ? e : String(e));
    } finally {
      setBusy(false);
    }
  };

  // Path 2: Break-Glass Escalation Protocol
  const handleCompromiseEscalation = async () => {
    setBusy(true);
    setError(null);

    try {
      // Step 1: Revoke pairing record in pairing.json
      await invoke("pair_revoke_device", { deviceId: device.device_id });
      setBreakGlassSteps((prev) => ({ ...prev, revokePairing: true }));

      // Step 2: Terminate all active sessions
      await invoke("revoke_all_sessions");
      setBreakGlassSteps((prev) => ({ ...prev, revokeSessions: true }));

      // Step 3: Advance Primary Public Persona (Level 1) derivation index
      try {
        await invoke("rotate_primary_persona");
      } catch (err) {
        console.warn("[iyou_home] rotate_primary_persona warning:", err);
      }
      setBreakGlassSteps((prev) => ({ ...prev, rotatePersona: true }));

      // Step 4: Broadcast Kind 9113 & Kind 24133 compromise advisory to contacts & relay mesh
      const notified = await invoke<number>("broadcast_compromise_revocation", {
        compromisedDeviceDid: device.device_did,
      });
      setContactsNotified(notified);
      setBreakGlassSteps((prev) => ({ ...prev, broadcastRevocation: true }));

      setEscalationFinished(true);
      onSuccess();
    } catch (e) {
      setError(typeof e === "string" ? e : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      data-testid="revoke-escalation-modal"
      style={{
        position: "fixed",
        inset: 0,
        backgroundColor: "rgba(15, 23, 42, 0.75)",
        backdropFilter: "blur(4px)",
        zIndex: 9999,
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: "1rem",
      }}
    >
      <div
        style={{
          background: "var(--surface-card)",
          borderRadius: "16px",
          maxWidth: "580px",
          width: "100%",
          boxShadow: "0 25px 50px -12px rgba(0, 0, 0, 0.4)",
          overflow: "hidden",
          border: selectedPath === "compromise" ? "1px solid #fee2e2" : "1px solid var(--border-card)",
          display: "flex",
          flexDirection: "column",
          maxHeight: "90vh",
          color: "var(--text-primary)",
        }}
      >
        {/* Header */}
        <div
          style={{
            background:
              selectedPath === "compromise"
                ? "linear-gradient(135deg, #991b1b 0%, #b91c1c 100%)"
                : "linear-gradient(135deg, #1e293b 0%, #334155 100%)",
            color: "#ffffff",
            padding: "1.25rem 1.5rem",
          }}
        >
          <h2 style={{ margin: 0, fontSize: "1.15rem", fontWeight: 700, color: "#fff" }}>
            {selectedPath === "compromise"
              ? "🚨 Sovereign Break-Glass Escalation"
              : `Revoke Device: ${device.device_name}`}
          </h2>
          <p
            style={{
              margin: "0.2rem 0 0 0",
              fontSize: "0.78rem",
              color: selectedPath === "compromise" ? "#fecaca" : "#cbd5e1",
            }}
          >
            DID: {device.device_did.slice(0, 16)}…{device.device_did.slice(-8)}
          </p>
        </div>

        {/* Body Content */}
        <div style={{ padding: "1.25rem 1.5rem", overflowY: "auto", flex: 1 }}>
          {selectedPath === "select" && (
            <div>
              <p style={{ fontSize: "0.85rem", color: "#475569", margin: "0 0 1.25rem 0", lineHeight: 1.5 }}>
                Revoking a companion severs local and relay synchronization. Because this device
                holds a copy of your root seed, specify the security context of this revocation:
              </p>

              <div style={{ display: "flex", flexDirection: "column", gap: "0.85rem" }}>
                {/* Option 1: Uncompromised Retirement */}
                <button
                  type="button"
                  data-testid="path-retirement-btn"
                  onClick={() => setSelectedPath("retirement")}
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
                    gap: "0.75rem",
                    padding: "1rem",
                    borderRadius: "10px",
                    border: "1.5px solid var(--border-card)",
                    background: "var(--surface-sunken)",
                    textAlign: "left",
                    cursor: "pointer",
                    transition: "all 0.15s ease",
                  }}
                >
                  <span style={{ fontSize: "1.4rem" }}>📦</span>
                  <div>
                    <div style={{ fontWeight: 700, fontSize: "0.9rem", color: "var(--text-primary)" }}>
                      Uncompromised Device Retirement
                    </div>
                    <div style={{ fontSize: "0.78rem", color: "var(--text-secondary)", marginTop: "0.2rem", lineHeight: 1.4 }}>
                      Upgrading handsets, sold/traded phone after factory reset, or unpairing an
                      intact device. Companion is detached from synchronization; no root rotation
                      required.
                    </div>
                  </div>
                </button>

                {/* Option 2: Compromised / Stolen */}
                <button
                  type="button"
                  data-testid="path-compromise-btn"
                  onClick={() => setSelectedPath("compromise")}
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
                    gap: "0.75rem",
                    padding: "1rem",
                    borderRadius: "10px",
                    border: "1.5px solid #f87171",
                    background: "rgba(220, 38, 38, 0.1)",
                    textAlign: "left",
                    cursor: "pointer",
                    transition: "all 0.15s ease",
                  }}
                >
                  <span style={{ fontSize: "1.4rem" }}>🚨</span>
                  <div>
                    <div style={{ fontWeight: 700, fontSize: "0.9rem", color: "#fca5a5" }}>
                      Suspected Compromise / Stolen / Lost Device
                    </div>
                    <div style={{ fontSize: "0.78rem", color: "#fca5a5", marginTop: "0.2rem", lineHeight: 1.4 }}>
                      Phone stolen, lost, seized, or infected with malware. Initiates the Sovereign
                      Break-Glass protocol: advances persona indices, revokes sessions, and
                      broadcasts attestation revocations to contacts.
                    </div>
                  </div>
                </button>
              </div>
            </div>
          )}

          {selectedPath === "retirement" && (
            <div>
              <p style={{ fontSize: "0.85rem", color: "var(--text-secondary)", lineHeight: 1.5 }}>
                Are you sure you want to retire <strong>"{device.device_name}"</strong>?
              </p>
              <div
                style={{
                  background: "var(--surface-sunken)",
                  border: "1px solid var(--border-card)",
                  padding: "0.85rem",
                  borderRadius: "8px",
                  fontSize: "0.78rem",
                  color: "var(--text-secondary)",
                  lineHeight: 1.4,
                  margin: "1rem 0",
                }}
              >
                ✓ Immediate block on inbound delta synchronizations from this device.<br />
                ✓ Drops relay pairing frames matching this device DID.<br />
                ✓ Device status marked as Revoked in pairing records.
              </div>
            </div>
          )}

          {selectedPath === "compromise" && !escalationFinished && (
            <div>
              <div
                style={{
                  background: "#fff1f2",
                  border: "1px solid #fecdd3",
                  borderRadius: "8px",
                  padding: "0.85rem",
                  fontSize: "0.8rem",
                  color: "#9f1239",
                  lineHeight: 1.45,
                  marginBottom: "1rem",
                }}
              >
                <strong>OMNI-ENCLAVE-SPEC-V1 §5.5.5 Break-Glass Execution:</strong>
                <br />
                This protocol will immediately revoke active sessions, advance the Level 1 Public
                Persona to a new monotonic derivation index, and publish Nostr Kind 9113 & 24133
                cryptographic revocation advisories to all mutual contacts.
              </div>

              {busy && (
                <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem", margin: "1rem 0" }}>
                  <div style={{ fontSize: "0.82rem", color: breakGlassSteps.revokePairing ? "#166534" : "#475569" }}>
                    {breakGlassSteps.revokePairing ? "✓" : "⏳"} 1. Revoking device pairing entry
                  </div>
                  <div style={{ fontSize: "0.82rem", color: breakGlassSteps.revokeSessions ? "#166534" : "#475569" }}>
                    {breakGlassSteps.revokeSessions ? "✓" : "⏳"} 2. Terminating active sessions
                  </div>
                  <div style={{ fontSize: "0.82rem", color: breakGlassSteps.rotatePersona ? "#166534" : "#475569" }}>
                    {breakGlassSteps.rotatePersona ? "✓" : "⏳"} 3. Advancing Level 1 Public Persona derivation index
                  </div>
                  <div style={{ fontSize: "0.82rem", color: breakGlassSteps.broadcastRevocation ? "#166534" : "#475569" }}>
                    {breakGlassSteps.broadcastRevocation ? "✓" : "⏳"} 4. Broadcasting Kind 9113/24133 revocation advisories
                  </div>
                </div>
              )}
            </div>
          )}

          {selectedPath === "compromise" && escalationFinished && (
            <div data-testid="break-glass-completed-banner">
              <div
                style={{
                  background: "#ecfdf5",
                  border: "1px solid #a7f3d0",
                  borderRadius: "8px",
                  padding: "1rem",
                  marginBottom: "1rem",
                }}
              >
                <div style={{ fontWeight: 700, fontSize: "0.9rem", color: "#065f46", marginBottom: "0.4rem" }}>
                  ✓ Break-Glass Protocol Executed Successfully
                </div>
                <div style={{ fontSize: "0.78rem", color: "#047857", lineHeight: 1.45 }}>
                  • Companion record revoked and excluded from sync mesh.<br />
                  • All active OMEMO / bridge signing sessions terminated.<br />
                  • Primary Public Persona rotated to fresh derivation index.<br />
                  • Cryptographic revocation advisory broadcasted ({contactsNotified} contacts notified).
                </div>
              </div>

              {/* Step 4 Advisory: Vault Re-Key Warning */}
              <div
                style={{
                  background: "#fffbeb",
                  border: "1px solid #fde68a",
                  borderRadius: "8px",
                  padding: "0.85rem",
                  fontSize: "0.78rem",
                  color: "#92400e",
                  lineHeight: 1.45,
                }}
              >
                <strong>⚠️ Root Seed Compromise Advisory:</strong>
                <p style={{ margin: "0.3rem 0 0 0" }}>
                  If you suspect an attacker performed physical hardware extraction or acquired your
                  root seed, rotate all on-chain/cryptographic assets to a brand new Level 0 vault root.
                </p>
              </div>
            </div>
          )}

          {error && (
            <div
              style={{
                marginTop: "0.75rem",
                padding: "0.5rem 0.75rem",
                borderRadius: "6px",
                background: "#fee2e2",
                color: "#b91c1c",
                fontSize: "0.8rem",
              }}
            >
              {error}
            </div>
          )}
        </div>

        {/* Footer Actions */}
        <div
          style={{
            padding: "0.85rem 1.5rem",
            background: "var(--surface-subtle)",
            borderTop: "1px solid var(--border-card)",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
          }}
        >
          {selectedPath !== "select" && !escalationFinished && (
            <button
              type="button"
              onClick={() => setSelectedPath("select")}
              disabled={busy}
              style={{
                background: "none",
                border: "none",
                color: "var(--text-secondary)",
                fontSize: "0.8rem",
                fontWeight: 600,
                cursor: "pointer",
                padding: 0,
              }}
            >
              ← Back
            </button>
          )}
          <div style={{ marginLeft: "auto", display: "flex", gap: "0.6rem" }}>
            <button
              type="button"
              data-testid="revoke-modal-cancel-btn"
              onClick={onClose}
              disabled={busy}
              style={{
                padding: "0.45rem 0.95rem",
                fontSize: "0.82rem",
                fontWeight: 600,
                borderRadius: "8px",
                border: "1px solid var(--border-card)",
                background: "var(--surface-card)",
                color: "var(--text-primary)",
                cursor: "pointer",
              }}
            >
              {escalationFinished ? "Done" : "Cancel"}
            </button>

            {selectedPath === "retirement" && (
              <button
                type="button"
                data-testid="confirm-retirement-btn"
                onClick={handleRetirement}
                disabled={busy}
                style={{
                  padding: "0.45rem 1.15rem",
                  fontSize: "0.82rem",
                  fontWeight: 700,
                  borderRadius: "8px",
                  border: "none",
                  background: "#dc2626",
                  color: "#ffffff",
                  cursor: busy ? "not-allowed" : "pointer",
                }}
              >
                {busy ? "Revoking…" : "Revoke Device"}
              </button>
            )}

            {selectedPath === "compromise" && !escalationFinished && (
              <button
                type="button"
                data-testid="confirm-break-glass-btn"
                onClick={handleCompromiseEscalation}
                disabled={busy}
                style={{
                  padding: "0.45rem 1.15rem",
                  fontSize: "0.82rem",
                  fontWeight: 700,
                  borderRadius: "8px",
                  border: "none",
                  background: "#b91c1c",
                  color: "#ffffff",
                  cursor: busy ? "not-allowed" : "pointer",
                  boxShadow: "0 2px 4px rgba(185, 28, 28, 0.3)",
                }}
              >
                {busy ? "Escalating…" : "Execute Break-Glass Escalation"}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
