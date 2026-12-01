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

import { useState, useEffect, useMemo } from "react";
import { invoke } from "@tauri-apps/api/core";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { Profile } from "../../lib/types";
import { useSimpleMode } from "../../context/SimpleModeContext";

interface MyContactQrModalProps {
  isOpen: boolean;
  onClose: () => void;
  profiles: Profile[];
}

export default function MyContactQrModal({
  isOpen,
  onClose,
  profiles,
}: MyContactQrModalProps) {
  const { simpleMode } = useSimpleMode();

  // Guard: Level 0 Master Root Anchor must NEVER be exposed or selectable
  const eligibleProfiles = useMemo(
    () => profiles.filter((p) => p.level >= 1 && p.derivation_index >= 1),
    [profiles],
  );

  const defaultProfile = useMemo(
    () =>
      eligibleProfiles.find((p) => p.level === 1 || p.derivation_index === 1) ||
      eligibleProfiles[0] ||
      null,
    [eligibleProfiles],
  );

  const [selectedProfileId, setSelectedProfileId] = useState<string>("");
  const [qrBase64, setQrBase64] = useState<string | null>(null);
  const [loadingQr, setLoadingQr] = useState(false);
  const [copySuccess, setCopySuccess] = useState(false);
  const [showTechnicalUri, setShowTechnicalUri] = useState(false);

  useEffect(() => {
    if (!selectedProfileId && defaultProfile) {
      setSelectedProfileId(defaultProfile.profile_id);
    }
  }, [defaultProfile, selectedProfileId]);

  const activeProfile = useMemo(
    () =>
      eligibleProfiles.find((p) => p.profile_id === selectedProfileId) ||
      defaultProfile,
    [eligibleProfiles, selectedProfileId, defaultProfile],
  );

  const contactUri = useMemo(() => {
    if (!activeProfile) return "";
    const params = new URLSearchParams();
    params.set("did", activeProfile.did);
    params.set("name", activeProfile.profile_name || "Sovereign Peer");
    if (activeProfile.nostr_pubkey_hex) {
      params.set("pubkey", activeProfile.nostr_pubkey_hex);
    }
    if (activeProfile.handle) {
      params.set("handle", activeProfile.handle.replace(/^@+/, "").trim());
    }
    return `iyoucontact://add?${params.toString()}`;
  }, [activeProfile]);

  useEffect(() => {
    if (!isOpen || !contactUri) {
      setQrBase64(null);
      return;
    }

    let isMounted = true;
    setLoadingQr(true);

    invoke<string>("render_qr_code", { data: contactUri })
      .then((res) => {
        if (!isMounted) return;
        const normalized = res.startsWith("data:")
          ? res
          : `data:image/png;base64,${res}`;
        setQrBase64(normalized);
      })
      .catch((err) => {
        console.error("Failed to generate contact QR code:", err);
      })
      .finally(() => {
        if (isMounted) setLoadingQr(false);
      });

    return () => {
      isMounted = false;
    };
  }, [isOpen, contactUri]);

  if (!isOpen) return null;

  const copyToClipboard = async (text: string) => {
    try {
      await writeText(text);
      setCopySuccess(true);
      setTimeout(() => setCopySuccess(false), 2500);
    } catch {
      try {
        await navigator.clipboard.writeText(text);
        setCopySuccess(true);
        setTimeout(() => setCopySuccess(false), 2500);
      } catch (e) {
        console.error("Clipboard copy failed:", e);
      }
    }
  };

  const handleDownloadQr = () => {
    if (!qrBase64 || !activeProfile) return;
    const a = document.createElement("a");
    a.href = qrBase64;
    a.download = `iyou_contact_${activeProfile.profile_name.toLowerCase().replace(/[^a-z0-9]/g, "_")}.png`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  };

  return (
    <div className="modal-overlay" onClick={onClose} data-testid="my-contact-qr-modal">
      <div
        className="modal-content"
        onClick={(e) => e.stopPropagation()}
        style={{
          maxWidth: "460px",
          width: "92%",
          background: "var(--surface-card)",
          border: "1px solid var(--border-card)",
          borderRadius: "12px",
          padding: "1.5rem",
          boxShadow: "0 12px 32px rgba(0, 0, 0, 0.4)",
          textAlign: "center",
        }}
      >
        {/* Header */}
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: "1rem",
            borderBottom: "1px solid var(--border-card)",
            paddingBottom: "0.75rem",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <span style={{ fontSize: "1.3rem" }}>🪪</span>
            <h3 style={{ margin: 0, fontSize: "1.1rem", color: "var(--text-primary)" }}>
              {simpleMode ? "My Contact Card" : "Sovereign Contact QR"}
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            style={{
              background: "none",
              border: "none",
              boxShadow: "none",
              fontSize: "1.2rem",
              cursor: "pointer",
              color: "var(--text-muted)",
              padding: "0.2rem 0.5rem",
            }}
          >
            ✕
          </button>
        </div>

        {/* Profile Selector */}
        {eligibleProfiles.length > 1 && (
          <div style={{ marginBottom: "1.2rem", textAlign: "left" }}>
            <label
              style={{
                fontSize: "0.78rem",
                color: "var(--text-muted)",
                marginBottom: "0.3rem",
                display: "block",
                fontWeight: 600,
              }}
            >
              {simpleMode ? "Select Profile to Share" : "Active Persona DID"}
            </label>
            <select
              value={selectedProfileId}
              onChange={(e) => setSelectedProfileId(e.target.value)}
              style={{
                width: "100%",
                padding: "0.55rem 0.75rem",
                borderRadius: "6px",
                background: "var(--surface-subtle)",
                border: "1px solid var(--border-card)",
                color: "var(--text-primary)",
                fontSize: "0.88rem",
              }}
            >
              {eligibleProfiles.map((p) => (
                <option key={p.profile_id} value={p.profile_id}>
                  {p.profile_name} {simpleMode ? (p.level === 1 ? "(Main Profile)" : "(Disposable Profile)") : `(L${p.level}, #${p.derivation_index})`}
                </option>
              ))}
            </select>
          </div>
        )}

        {/* Active Profile Badge */}
        {activeProfile && (
          <div
            style={{
              marginBottom: "1rem",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              gap: "0.5rem",
            }}
          >
            <span style={{ fontWeight: 700, fontSize: "1rem", color: "var(--text-primary)" }}>
              {activeProfile.profile_name}
            </span>
            {activeProfile.handle && (
              <span
                className="font-mono"
                style={{
                  fontSize: "0.78rem",
                  padding: "0.12rem 0.5rem",
                  borderRadius: "999px",
                  background: "var(--surface-subtle)",
                  color: "var(--accent-violet-light)",
                  border: "1px solid var(--border-card)",
                  fontWeight: 600,
                }}
              >
                @{activeProfile.handle.replace(/^@+/, "").trim()}
              </span>
            )}
            <span
              style={{
                fontSize: "0.72rem",
                padding: "0.15rem 0.5rem",
                borderRadius: "999px",
                background: activeProfile.level === 1 ? "rgba(124, 58, 237, 0.18)" : "rgba(16, 185, 129, 0.18)",
                color: activeProfile.level === 1 ? "var(--accent-violet)" : "var(--status-unlocked)",
                border: "1px solid " + (activeProfile.level === 1 ? "rgba(124, 58, 237, 0.35)" : "rgba(16, 185, 129, 0.35)"),
                fontWeight: 600,
              }}
            >
              {simpleMode
                ? activeProfile.level === 1
                  ? "Main Profile"
                  : "Disposable Profile"
                : `Level ${activeProfile.level}`}
            </span>
          </div>
        )}

        {/* Quiet-Zone High Contrast QR Box */}
        <div
          data-testid="contact-qr-quiet-zone"
          style={{
            background: "#ffffff",
            padding: "1rem",
            borderRadius: "10px",
            display: "inline-flex",
            alignItems: "center",
            justifyContent: "center",
            boxSizing: "border-box",
            boxShadow: "0 4px 16px rgba(0, 0, 0, 0.25)",
            margin: "0.25rem auto 1rem auto",
          }}
        >
          {loadingQr ? (
            <div
              style={{
                width: 200,
                height: 200,
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                color: "#4b5563",
                fontSize: "0.85rem",
              }}
            >
              Generating QR…
            </div>
          ) : qrBase64 ? (
            <img
              src={qrBase64}
              alt={`Contact QR code for ${activeProfile?.profile_name || "contact"}`}
              style={{
                width: 200,
                height: 200,
                display: "block",
                imageRendering: "pixelated",
              }}
            />
          ) : (
            <div
              style={{
                width: 200,
                height: 200,
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                color: "#dc2626",
                fontSize: "0.85rem",
              }}
            >
              Failed to load QR
            </div>
          )}
        </div>

        <p
          style={{
            fontSize: "0.82rem",
            color: "var(--text-muted)",
            margin: "0 0 1rem 0",
            lineHeight: 1.4,
          }}
        >
          {simpleMode
            ? "Scan with another iyou device to establish a verified peer contact."
            : "Cryptographic peer contact deep link with verified DID and Nostr pubkey."}
        </p>

        {/* Technical URI Toggle / Display */}
        {simpleMode ? (
          <div style={{ marginBottom: "1rem" }}>
            <button
              type="button"
              onClick={() => setShowTechnicalUri(!showTechnicalUri)}
              style={{
                background: "none",
                border: "none",
                color: "var(--accent-violet)",
                fontSize: "0.78rem",
                cursor: "pointer",
                padding: "0.2rem",
                textDecoration: "underline",
              }}
            >
              {showTechnicalUri ? "Hide Technical URI" : "Show Technical URI"}
            </button>
            {showTechnicalUri && (
              <pre
                style={{
                  marginTop: "0.5rem",
                  padding: "0.5rem",
                  background: "var(--surface-sunken)",
                  border: "1px solid var(--border-card)",
                  borderRadius: "6px",
                  fontSize: "0.7rem",
                  color: "var(--text-mono)",
                  wordBreak: "break-all",
                  whiteSpace: "pre-wrap",
                  textAlign: "left",
                }}
              >
                {contactUri}
              </pre>
            )}
          </div>
        ) : (
          <div style={{ marginBottom: "1rem", textAlign: "left" }}>
            <div style={{ fontSize: "0.72rem", color: "var(--text-muted)", marginBottom: "0.2rem" }}>
              URI Payload:
            </div>
            <pre
              style={{
                margin: 0,
                padding: "0.5rem",
                background: "var(--surface-sunken)",
                border: "1px solid var(--border-card)",
                borderRadius: "6px",
                fontSize: "0.7rem",
                color: "var(--text-mono)",
                wordBreak: "break-all",
                whiteSpace: "pre-wrap",
              }}
            >
              {contactUri}
            </pre>
          </div>
        )}

        {/* Action Buttons */}
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "1fr 1fr",
            gap: "0.75rem",
          }}
        >
          <button
            type="button"
            onClick={() => copyToClipboard(contactUri)}
            style={{
              padding: "0.6rem 0.9rem",
              background: "var(--accent-violet)",
              color: "#ffffff",
              border: "none",
              borderRadius: "6px",
              fontWeight: 600,
              fontSize: "0.85rem",
              cursor: "pointer",
            }}
          >
            {copySuccess ? "✓ Copied Link" : "📋 Copy Contact Link"}
          </button>
          <button
            type="button"
            onClick={handleDownloadQr}
            disabled={!qrBase64}
            style={{
              padding: "0.6rem 0.9rem",
              background: "var(--surface-subtle)",
              color: "var(--text-primary)",
              border: "1px solid var(--border-card)",
              borderRadius: "6px",
              fontWeight: 600,
              fontSize: "0.85rem",
              cursor: qrBase64 ? "pointer" : "not-allowed",
              opacity: qrBase64 ? 1 : 0.5,
            }}
          >
            💾 Download QR PNG
          </button>
        </div>
      </div>
    </div>
  );
}
