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
import { createPortal } from "react-dom";
import { invoke } from "@tauri-apps/api/core";

interface ManifestSyncQrModalProps {
  open: boolean;
  deviceDid: string | null;
  deviceName?: string | null;
  onClose: () => void;
}

interface ManifestSyncQrResponse {
  uri: string;
  qr_png_b64: string;
}

export default function ManifestSyncQrModal({
  open,
  deviceDid,
  deviceName,
  onClose,
}: ManifestSyncQrModalProps) {
  const [data, setData] = useState<ManifestSyncQrResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);
  const [qrEnlarged, setQrEnlarged] = useState(false);

  const load = useCallback(async () => {
    if (!deviceDid) return;
    setLoading(true);
    setError(null);
    setData(null);
    setCopied(false);
    setQrEnlarged(false);
    try {
      const res = await invoke<ManifestSyncQrResponse>("pair_export_manifest_sync_qr", {
        deviceDid,
      });
      setData(res);
    } catch (e) {
      setError(typeof e === "string" ? e : e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [deviceDid]);

  useEffect(() => {
    if (open) void load();
  }, [open, load]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open || typeof document === "undefined") return null;

  return createPortal(
    <div
      className="modal-overlay"
      data-testid="manifest-sync-qr-modal"
      role="dialog"
      aria-modal="true"
      aria-label="Sync Update QR Code"
      onClick={onClose}
    >
      <div
        className="modal-content"
        onClick={(e) => e.stopPropagation()}
        style={{
          maxWidth: "540px",
          width: "100%",
          background: "var(--surface-card)",
          border: "1px solid var(--border-card)",
          borderRadius: "12px",
          padding: "1.35rem 1.5rem",
          color: "var(--text-primary)",
        }}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            marginBottom: "0.75rem",
          }}
        >
          <h3 style={{ margin: 0, fontSize: "1.05rem", color: "var(--text-primary)" }}>
            {"\uD83D\uDCD8"} Sync Update to Mobile (QR)
          </h3>
          <button
            type="button"
            data-testid="close-manifest-sync-modal-btn"
            aria-label="Close sync QR modal"
            onClick={onClose}
            style={{
              background: "transparent",
              border: "none",
              color: "var(--text-muted)",
              fontSize: "1rem",
              cursor: "pointer",
              padding: "0.2rem 0.45rem",
            }}
          >
            {"\u2715"}
          </button>
        </div>

        <p style={{ fontSize: "0.82rem", color: "var(--text-secondary)", lineHeight: 1.5, margin: "0 0 1rem 0" }}>
          Scan this code with your paired mobile companion to deliver the latest
          persona snapshot
          {deviceName ? (
            <>
              {" "}to <strong>{deviceName}</strong>
            </>
          ) : null}
          . The payload is encrypted to your shared vault key.
        </p>

        {loading && <p className="muted">Preparing encrypted sync QR…</p>}
        {error && (
          <p data-testid="manifest-sync-qr-error" role="alert" style={{ color: "var(--status-danger)", fontSize: "0.83rem" }}>
            {error}
          </p>
        )}

        {data && (
          <div style={{ textAlign: "center" }}>
            {data.qr_png_b64 ? (
              <div
                data-testid="manifest-sync-qr-container"
                style={{
                  display: "inline-block",
                  width: qrEnlarged ? "min(500px, 84vmin)" : undefined,
                  boxSizing: "border-box",
                }}
              >
                <img
                  src={data.qr_png_b64}
                  alt="Manifest sync QR code"
                  data-testid="manifest-sync-qr-img"
                  style={{
                    width: qrEnlarged ? "min(500px, 84vmin)" : "min(340px, 76vw)",
                    height: qrEnlarged ? "min(500px, 84vmin)" : "min(340px, 76vw)",
                    maxWidth: "100%",
                    background: "#ffffff",
                    padding: "16px",
                    borderRadius: 8,
                    boxSizing: "border-box",
                    imageRendering: "pixelated",
                    display: "block",
                  }}
                />
              </div>
            ) : (
              <p className="muted">QR rendering unavailable — copy the URI below.</p>
            )}
            <div style={{ display: "flex", gap: "0.5rem", justifyContent: "center", marginTop: "1rem", flexWrap: "wrap" }}>
              <button
                type="button"
                data-testid="enlarge-qr-btn"
                onClick={() => setQrEnlarged((v) => !v)}
                style={{
                  background: "var(--surface-sunken)",
                  border: "1px solid var(--border-card)",
                  color: "var(--text-primary)",
                  borderRadius: "6px",
                  cursor: "pointer",
                  fontWeight: 600,
                  fontSize: "0.78rem",
                  padding: "0.45rem 0.8rem",
                }}
              >
                {qrEnlarged ? "Shrink QR" : "Enlarge QR"}
              </button>
              <button
                type="button"
                data-testid="copy-manifest-sync-uri-btn"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(data.uri);
                    setCopied(true);
                    window.setTimeout(() => setCopied(false), 2000);
                  } catch {
                    setCopied(false);
                  }
                }}
                style={{
                  background: "var(--surface-sunken)",
                  border: "1px solid var(--border-card)",
                  color: "var(--text-primary)",
                  borderRadius: "6px",
                  cursor: "pointer",
                  fontWeight: 600,
                  fontSize: "0.78rem",
                  padding: "0.45rem 0.8rem",
                }}
              >
                {copied ? "\u2705 Copied URI" : "\uD83D\uDCCB Copy Sync URI"}
              </button>
              <button
                type="button"
                data-testid="refresh-manifest-sync-qr-btn"
                onClick={() => void load()}
                style={{
                  background: "transparent",
                  border: "1px solid var(--border-card)",
                  color: "var(--text-secondary)",
                  borderRadius: "6px",
                  cursor: "pointer",
                  fontWeight: 600,
                  fontSize: "0.78rem",
                  padding: "0.45rem 0.8rem",
                }}
              >
                {"\uD83D\uDD04"} Regenerate
              </button>
            </div>
          </div>
        )}
      </div>
    </div>,
    document.body,
  );
}
