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

interface RootCustodyWarningGateProps {
  open: boolean;
  onProceed: () => void;
  onCancel: () => void;
}

export default function RootCustodyWarningGate({
  open,
  onProceed,
  onCancel,
}: RootCustodyWarningGateProps) {
  const [acknowledged, setAcknowledged] = useState(false);
  const [credential, setCredential] = useState("");
  const [biometricVerified, setBiometricVerified] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  const handleBiometricAuth = async () => {
    setError(null);
    setBusy(true);
    try {
      const ok = await invoke<boolean>("biometrics::verify_biometric_auth", {
        reason: "Authorize mobile companion root seed transfer",
      }).catch(async () => {
        // Fallback to verify_biometric_auth command if prefixed syntax differs
        return await invoke<boolean>("verify_biometric_auth", {
          reason: "Authorize mobile companion root seed transfer",
        });
      });
      if (ok) {
        setBiometricVerified(true);
      } else {
        setError("Biometric verification did not succeed.");
      }
    } catch (e) {
      setError(typeof e === "string" ? e : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyAndProceed = async () => {
    if (!acknowledged) {
      setError("You must acknowledge the root custody transfer before proceeding.");
      return;
    }
    setError(null);
    setBusy(true);
    try {
      await invoke("verify_fresh_credentials", {
        credential: credential.trim().length > 0 ? credential.trim() : null,
        biometricVerified,
      });
      onProceed();
    } catch (e) {
      setError(typeof e === "string" ? e : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      data-testid="root-custody-warning-modal"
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
          maxWidth: "600px",
          width: "100%",
          boxShadow: "0 25px 50px -12px rgba(0, 0, 0, 0.4)",
          overflow: "hidden",
          border: "1px solid var(--border-card)",
          display: "flex",
          flexDirection: "column",
          maxHeight: "90vh",
          color: "var(--text-primary)",
        }}
      >
        {/* Header */}
        <div
          style={{
            background: "linear-gradient(135deg, #7f1d1d 0%, #991b1b 100%)",
            color: "#ffffff",
            padding: "1.25rem 1.5rem",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
            <span style={{ fontSize: "1.75rem" }}>⚠️</span>
            <div>
              <h2 style={{ margin: 0, fontSize: "1.2rem", fontWeight: 700, color: "#fff" }}>
                Sovereign Root Custody Warning
              </h2>
              <p
                style={{
                  margin: "0.2rem 0 0 0",
                  fontSize: "0.78rem",
                  color: "#fecaca",
                }}
              >
                Dual-Mode Companion Pairing · OMNI-ENCLAVE-SPEC-V1 §5.5.1
              </p>
            </div>
          </div>
        </div>

        {/* Content Body */}
        <div style={{ padding: "1.25rem 1.5rem", overflowY: "auto", flex: 1 }}>
          <p
            style={{
              fontSize: "0.85rem",
              lineHeight: 1.5,
              color: "var(--text-secondary)",
              margin: "0 0 1rem 0",
            }}
          >
            Full companion pairing transmits your master 32-byte root seed inside an encrypted
            envelope. This grants the companion device complete cryptographic equivalence.
          </p>

          {/* Scope Distinctions Table */}
          <div
            style={{
              display: "flex",
              flexDirection: "column",
              gap: "0.6rem",
              marginBottom: "1.25rem",
            }}
          >
            {/* Scope 1: Full Companion */}
            <div
              style={{
                border: "1.5px solid #dc2626",
                background: "rgba(220, 38, 38, 0.1)",
                borderRadius: "10px",
                padding: "0.75rem 1rem",
              }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  marginBottom: "0.3rem",
                }}
              >
                <span style={{ fontWeight: 700, fontSize: "0.85rem", color: "#fca5a5" }}>
                  Full Companion Pairing (PairingManifestV2)
                </span>
                <span
                  style={{
                    background: "rgba(220, 38, 38, 0.2)",
                    color: "#fca5a5",
                    fontSize: "0.7rem",
                    fontWeight: 700,
                    padding: "2px 8px",
                    borderRadius: "999px",
                  }}
                >
                  Root Seed Custody
                </span>
              </div>
              <p style={{ margin: 0, fontSize: "0.78rem", color: "var(--text-secondary)", lineHeight: 1.4 }}>
                Transfers the master root seed. Full multi-device mirror status with permanent
                cryptographic equivalence—including Level 0 Anchor derivation, seed export, and all
                current and future personas.
              </p>
            </div>

            {/* Scope 2: Dependent Leaf */}
            <div
              style={{
                border: "1px solid var(--border-card)",
                background: "var(--surface-sunken)",
                borderRadius: "10px",
                padding: "0.75rem 1rem",
              }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  marginBottom: "0.3rem",
                }}
              >
                <span style={{ fontWeight: 600, fontSize: "0.82rem", color: "var(--text-primary)" }}>
                  Dependent Leaf Provisioning (RFC-005)
                </span>
                <span
                  style={{
                    background: "var(--surface-card)",
                    color: "var(--text-secondary)",
                    fontSize: "0.7rem",
                    fontWeight: 600,
                    padding: "2px 8px",
                    borderRadius: "999px",
                  }}
                >
                  Non-Custodial Child
                </span>
              </div>
              <p style={{ margin: 0, fontSize: "0.76rem", color: "var(--text-muted)", lineHeight: 1.4 }}>
                Grants an isolated, non-custodial child keypair. The device never possesses or
                derives root seed material.
              </p>
            </div>

            {/* Scope 3: Out-of-Band Auth */}
            <div
              style={{
                border: "1px solid var(--border-card)",
                background: "var(--surface-sunken)",
                borderRadius: "10px",
                padding: "0.75rem 1rem",
              }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  marginBottom: "0.3rem",
                }}
              >
                <span style={{ fontWeight: 600, fontSize: "0.82rem", color: "var(--text-primary)" }}>
                  Out-of-Band Auth Verification (iyouauth://sign)
                </span>
                <span
                  style={{
                    background: "var(--surface-card)",
                    color: "var(--text-secondary)",
                    fontSize: "0.7rem",
                    fontWeight: 600,
                    padding: "2px 8px",
                    borderRadius: "999px",
                  }}
                >
                  Zero Keys Transmitted
                </span>
              </div>
              <p style={{ margin: 0, fontSize: "0.76rem", color: "var(--text-muted)", lineHeight: 1.4 }}>
                Merely signs an ephemeral, single-use authentication challenge and transmits zero
                private key material.
              </p>
            </div>
          </div>

          {/* Mandatory Acknowledgment Checkbox */}
          <label
            style={{
              display: "flex",
              alignItems: "flex-start",
              gap: "0.6rem",
              background: "rgba(245, 158, 11, 0.12)",
              border: "1px solid rgba(245, 158, 11, 0.3)",
              padding: "0.75rem 1rem",
              borderRadius: "8px",
              cursor: "pointer",
              marginBottom: "1rem",
            }}
          >
            <input
              type="checkbox"
              data-testid="custody-ack-checkbox"
              checked={acknowledged}
              onChange={(e) => setAcknowledged(e.target.checked)}
              style={{ marginTop: "0.15rem", cursor: "pointer" }}
            />
            <span style={{ fontSize: "0.82rem", color: "#92400e", fontWeight: 600, lineHeight: 1.4 }}>
              I understand that pairing this mobile companion transfers full custody of my root seed
              with permanent cryptographic equivalence.
            </span>
          </label>

          {/* Fresh Credential Re-Authentication */}
          <div
            style={{
              background: "#f1f5f9",
              borderRadius: "8px",
              padding: "0.85rem 1rem",
              border: "1px solid #e2e8f0",
            }}
          >
            <div
              style={{
                fontSize: "0.8rem",
                fontWeight: 600,
                color: "#1e293b",
                marginBottom: "0.4rem",
              }}
            >
              Mandatory Fresh Re-Authentication
            </div>
            <p style={{ margin: "0 0 0.6rem 0", fontSize: "0.75rem", color: "#64748b" }}>
              To safeguard against unattended workstations, verify your biometric or enter your
              PIN/passphrase before generating pairing frames.
            </p>

            <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
              <input
                type="password"
                data-testid="fresh-credential-input"
                placeholder="Enter PIN or Passphrase"
                value={credential}
                onChange={(e) => setCredential(e.target.value)}
                style={{
                  flex: "1 1 200px",
                  padding: "0.45rem 0.75rem",
                  fontSize: "0.82rem",
                  borderRadius: "6px",
                  border: "1px solid #cbd5e1",
                  background: "#ffffff",
                }}
              />
              <button
                type="button"
                data-testid="verify-biometric-btn"
                onClick={handleBiometricAuth}
                disabled={busy}
                style={{
                  padding: "0.45rem 0.85rem",
                  fontSize: "0.8rem",
                  fontWeight: 600,
                  borderRadius: "6px",
                  border: "1px solid #cbd5e1",
                  background: biometricVerified ? "#dcfce7" : "#ffffff",
                  color: biometricVerified ? "#166534" : "#334155",
                  cursor: busy ? "not-allowed" : "pointer",
                }}
              >
                {biometricVerified ? "✓ Biometric Verified" : "Use Touch ID / Hello"}
              </button>
            </div>
          </div>

          {error && (
            <div
              data-testid="custody-gate-error"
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

        {/* Action Footer */}
        <div
          style={{
            padding: "0.85rem 1.5rem",
            background: "var(--surface-subtle)",
            borderTop: "1px solid var(--border-card)",
            display: "flex",
            justifyContent: "flex-end",
            gap: "0.75rem",
          }}
        >
          <button
            type="button"
            data-testid="custody-gate-cancel-btn"
            onClick={onCancel}
            disabled={busy}
            style={{
              padding: "0.5rem 1rem",
              fontSize: "0.82rem",
              fontWeight: 600,
              borderRadius: "8px",
              border: "1px solid var(--border-card)",
              background: "var(--surface-card)",
              color: "var(--text-primary)",
              cursor: "pointer",
            }}
          >
            Cancel
          </button>
          <button
            type="button"
            data-testid="confirm-pairing-proceed-btn"
            onClick={handleVerifyAndProceed}
            disabled={busy || !acknowledged}
            style={{
              padding: "0.5rem 1.25rem",
              fontSize: "0.82rem",
              fontWeight: 700,
              borderRadius: "8px",
              border: "none",
              background: acknowledged ? "#dc2626" : "#cbd5e1",
              color: "#ffffff",
              cursor: acknowledged && !busy ? "pointer" : "not-allowed",
              boxShadow: acknowledged ? "0 2px 4px rgba(220, 38, 38, 0.25)" : "none",
            }}
          >
            {busy ? "Verifying…" : "Proceed to Pairing"}
          </button>
        </div>
      </div>
    </div>
  );
}
