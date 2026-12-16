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

import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { listen } from "@tauri-apps/api/event";
import { Profile } from "../lib/types";

export interface ShareProgressPayload {
  chunk: number;
  total_chunks: number;
  bytes_processed: number;
  total_bytes: number;
}

export interface EnclaveShareResult {
  share_url: string;
  blossom_sha256: string;
  payload_type: "FILE" | "DIRECTORY" | string;
  encrypted_size_bytes: number;
  chunk_count: number;
  local_pinned: boolean;
  remote_uploaded: boolean;
  registered: boolean;
  sender_did: string;
  passphrase_protected: boolean;
  share_id?: string | null;
}

interface EncryptedFileSharePanelProps {
  activeProfile?: Profile | null;
  onCancel?: () => void;
  compact?: boolean;
}

const EXPIRY_PRESETS: Array<{ label: string; hours: number }> = [
  { label: "24h", hours: 24 },
  { label: "7d", hours: 168 },
  { label: "30d", hours: 720 },
];

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export default function EncryptedFileSharePanel({
  activeProfile,
  onCancel,
  compact = false,
}: EncryptedFileSharePanelProps) {
  const [sourcePath, setSourcePath] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [expiresInHours, setExpiresInHours] = useState<number>(168);
  const [burnAfterOne, setBurnAfterOne] = useState(false);
  const [isDragOver, setIsDragOver] = useState(false);
  const [busy, setBusy] = useState(false);
  const [shareProgress, setShareProgress] = useState<ShareProgressPayload | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [result, setResult] = useState<EnclaveShareResult | null>(null);
  const [copied, setCopied] = useState(false);

  const isLevel0AirGapped =
    activeProfile != null &&
    (activeProfile.level === 0 ||
      activeProfile.derivation_index === 0 ||
      activeProfile.is_system_reserved === true);

  // Subscribe to backend multi-chunk share progress telemetry.
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let cancelled = false;
    try {
      const p = listen<ShareProgressPayload>("enclave://share-progress", (event) => {
        if (!cancelled && event.payload && typeof event.payload.chunk === "number") {
          setShareProgress(event.payload);
        }
      });
      Promise.resolve(p as unknown)
        .then((fn) => {
          if (typeof fn === "function") {
            if (cancelled) fn();
            else unlisten = fn as () => void;
          }
        })
        .catch(() => {});
    } catch {
      // Non-Tauri browser or test runtime — progress simply stays hidden.
    }
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, []);

  // Subscribe to native Tauri OS file/folder drag-and-drop events.
  useEffect(() => {
    let unlisten: (() => void) | null = null;
    let active = true;
    (async () => {
      try {
        const webview = getCurrentWebview();
        if (webview && typeof webview.onDragDropEvent === "function") {
          const fn = await webview.onDragDropEvent((event) => {
            if (!active) return;
            if (event.payload.type === "over" || event.payload.type === "enter") {
              setIsDragOver(true);
            } else if (event.payload.type === "drop") {
              setIsDragOver(false);
              const firstPath = event.payload.paths?.[0];
              if (firstPath) {
                setSourcePath(firstPath);
                setErrorMessage(null);
                setResult(null);
              }
            } else {
              setIsDragOver(false);
            }
          });
          if (active) {
            unlisten = fn;
          } else {
            fn();
          }
        }
      } catch {
        // Non-Tauri browser or test runtime — dialog & path input remain active.
      }
    })();
    return () => {
      active = false;
      if (unlisten) {
        try {
          unlisten();
        } catch {
          // ignore cleanup failure
        }
      }
    };
  }, []);

  const handlePickTarget = async (directory: boolean) => {
    setErrorMessage(null);
    try {
      const selected = await open({
        directory,
        multiple: false,
        title: directory
          ? "Select folder to encrypt for file.iyou.me"
          : "Select file to encrypt for file.iyou.me",
      });
      if (typeof selected === "string" && selected.trim()) {
        setSourcePath(selected);
        setResult(null);
      } else if (Array.isArray(selected) && selected[0]) {
        setSourcePath(selected[0]);
        setResult(null);
      }
    } catch (err: unknown) {
      setErrorMessage(`Could not open native picker: ${String(err)}`);
    }
  };

  const handleCreateShare = async () => {
    if (!sourcePath.trim() || isLevel0AirGapped) return;
    setBusy(true);
    setShareProgress(null);
    setErrorMessage(null);
    setCopied(false);

    try {
      const res = await invoke<EnclaveShareResult>("create_encrypted_file_share", {
        sourcePath: sourcePath.trim(),
        passphrase: passphrase.trim() ? passphrase.trim() : null,
        expiresInHours,
        maxDownloads: burnAfterOne ? 1 : null,
        uploadRemote: true,
        profileId: activeProfile?.profile_id ?? null,
      });
      setResult(res);
      // Clear optional passphrase input from React memory after sealing.
      setPassphrase("");
    } catch (err: unknown) {
      setErrorMessage(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCopyLink = async () => {
    if (!result?.share_url) return;
    try {
      await writeText(result.share_url);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      try {
        await navigator.clipboard.writeText(result.share_url);
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
      } catch {
        setErrorMessage("Could not write link to clipboard.");
      }
    }
  };

  return (
    <div
      data-testid="encrypted-file-share-panel"
      style={{
        display: "flex",
        flexDirection: "column",
        gap: compact ? "0.75rem" : "0.95rem",
      }}
    >
      {isLevel0AirGapped && (
        <div
          data-testid="file-share-level0-warning"
          role="alert"
          style={{
            padding: "0.7rem 0.9rem",
            borderRadius: "8px",
            background: "rgba(239, 68, 68, 0.14)",
            border: "1px solid rgba(239, 68, 68, 0.35)",
            color: "var(--status-danger)",
            fontSize: "0.82rem",
            lineHeight: 1.45,
          }}
        >
          <strong>Level 0 Anchor Air-Gap:</strong> Switch to a Level 1 Primary or Level 2 Burner
          persona before encrypting and registering files with <code>file.iyou.me</code>.
        </div>
      )}

      {/* Drop Zone + Native Picker */}
      <div
        data-testid="file-share-dropzone"
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragOver(true);
        }}
        onDragLeave={() => setIsDragOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setIsDragOver(false);
          const dropped = e.dataTransfer?.files?.[0] as (File & { path?: string }) | undefined;
          if (dropped?.path) {
            setSourcePath(dropped.path);
            setResult(null);
            setErrorMessage(null);
          }
        }}
        style={{
          border: `2px dashed ${isDragOver ? "var(--accent-violet)" : "var(--border-card)"}`,
          borderRadius: "10px",
          padding: compact ? "1rem" : "1.25rem 1rem",
          textAlign: "center",
          background: isDragOver ? "rgba(124, 58, 237, 0.08)" : "var(--surface-sunken)",
          transition: "border-color 0.15s ease, background 0.15s ease",
        }}
      >
        <div style={{ fontSize: "1.6rem", marginBottom: "0.35rem" }}>🔐</div>
        <div style={{ fontWeight: 600, color: "var(--text-primary)", fontSize: "0.9rem" }}>
          Drop any local file or folder here
        </div>
        <div style={{ fontSize: "0.76rem", color: "var(--text-muted)", marginTop: "0.2rem" }}>
          Encrypted locally in Rust (<code>IYOUFILE v1</code> for payloads up to 8 MiB;{" "}
          <code>IYOUFILE_CHUNKED_V2</code> streaming 4 MiB chunks beyond that). The decryption key
          stays strictly in the local <code>#</code> URL fragment.
        </div>

        <div
          style={{
            display: "flex",
            justifyContent: "center",
            gap: "0.5rem",
            marginTop: "0.8rem",
            flexWrap: "wrap",
          }}
        >
          <button
            type="button"
            data-testid="file-share-pick-file-btn"
            disabled={busy}
            onClick={() => handlePickTarget(false)}
            style={{
              padding: "0.42rem 0.85rem",
              borderRadius: "6px",
              border: "1px solid var(--border-card)",
              background: "var(--surface-card)",
              color: "var(--text-primary)",
              fontSize: "0.8rem",
              fontWeight: 600,
              cursor: busy ? "not-allowed" : "pointer",
            }}
          >
            📄 Select File
          </button>
          <button
            type="button"
            data-testid="file-share-pick-folder-btn"
            disabled={busy}
            onClick={() => handlePickTarget(true)}
            style={{
              padding: "0.42rem 0.85rem",
              borderRadius: "6px",
              border: "1px solid var(--border-card)",
              background: "var(--surface-card)",
              color: "var(--text-primary)",
              fontSize: "0.8rem",
              fontWeight: 600,
              cursor: busy ? "not-allowed" : "pointer",
            }}
          >
            📁 Select Folder
          </button>
        </div>

        <div style={{ marginTop: "0.75rem" }}>
          <input
            type="text"
            aria-label="Local file or folder path"
            data-testid="file-share-path-input"
            value={sourcePath}
            onChange={(e) => {
              setSourcePath(e.target.value);
              setErrorMessage(null);
            }}
            placeholder="/path/to/file-or-folder"
            style={{
              width: "100%",
              padding: "0.48rem 0.65rem",
              borderRadius: "6px",
              border: "1px solid var(--border-card)",
              background: "var(--surface-card)",
              color: "var(--text-primary)",
              fontSize: "0.8rem",
              fontFamily: "monospace",
              boxSizing: "border-box",
            }}
          />
        </div>
      </div>

      {/* Controls Grid: Passphrase + Expiry + Burn-after-1 */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr", gap: "0.7rem" }}>
        <div>
          <label
            htmlFor="file-share-passphrase-input"
            style={{
              display: "block",
              fontSize: "0.8rem",
              fontWeight: 600,
              color: "var(--text-primary)",
              marginBottom: "0.25rem",
            }}
          >
            Secondary Passphrase <span style={{ color: "var(--text-muted)", fontWeight: 400 }}>(optional — PBKDF2 + AES-256-KW)</span>
          </label>
          <div style={{ display: "flex", gap: "0.4rem" }}>
            <input
              id="file-share-passphrase-input"
              data-testid="file-share-passphrase-input"
              type={showPassphrase ? "text" : "password"}
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="Leave blank for direct #dek link"
              autoComplete="off"
              style={{
                flex: 1,
                padding: "0.48rem 0.65rem",
                borderRadius: "6px",
                border: "1px solid var(--border-card)",
                background: "var(--surface-sunken)",
                color: "var(--text-primary)",
                fontSize: "0.82rem",
                boxSizing: "border-box",
              }}
            />
            <button
              type="button"
              onClick={() => setShowPassphrase((v) => !v)}
              aria-label={showPassphrase ? "Hide passphrase" : "Show passphrase"}
              style={{
                padding: "0.42rem 0.65rem",
                borderRadius: "6px",
                border: "1px solid var(--border-card)",
                background: "var(--surface-subtle)",
                color: "var(--text-secondary)",
                fontSize: "0.78rem",
                cursor: "pointer",
              }}
            >
              {showPassphrase ? "Hide" : "Show"}
            </button>
          </div>
        </div>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: "0.6rem",
          }}
        >
          {/* Expiry Presets */}
          <div style={{ display: "flex", alignItems: "center", gap: "0.4rem" }}>
            <span style={{ fontSize: "0.8rem", fontWeight: 600, color: "var(--text-secondary)" }}>
              Expiry:
            </span>
            {EXPIRY_PRESETS.map((preset) => {
              const active = expiresInHours === preset.hours;
              return (
                <button
                  key={preset.hours}
                  type="button"
                  data-testid={`file-share-expiry-${preset.label}`}
                  onClick={() => setExpiresInHours(preset.hours)}
                  style={{
                    padding: "0.3rem 0.65rem",
                    borderRadius: "999px",
                    border: active
                      ? "1px solid var(--accent-violet)"
                      : "1px solid var(--border-card)",
                    background: active ? "rgba(124, 58, 237, 0.18)" : "var(--surface-subtle)",
                    color: active ? "var(--text-primary)" : "var(--text-secondary)",
                    fontSize: "0.78rem",
                    fontWeight: active ? 700 : 500,
                    cursor: "pointer",
                  }}
                >
                  {preset.label}
                </button>
              );
            })}
          </div>

          {/* Burn after 1 download toggle */}
          <label
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "0.4rem",
              fontSize: "0.8rem",
              fontWeight: 600,
              color: "var(--text-primary)",
              cursor: "pointer",
            }}
          >
            <input
              type="checkbox"
              data-testid="file-share-burn-toggle"
              checked={burnAfterOne}
              onChange={(e) => setBurnAfterOne(e.target.checked)}
            />
            <span>🔥 Burn after 1 download</span>
          </label>
        </div>
      </div>

      {errorMessage && (
        <div
          data-testid="file-share-error"
          role="alert"
          style={{
            padding: "0.65rem 0.85rem",
            borderRadius: "8px",
            background: "rgba(239, 68, 68, 0.14)",
            border: "1px solid rgba(239, 68, 68, 0.35)",
            color: "var(--status-danger)",
            fontSize: "0.82rem",
          }}
        >
          {errorMessage}
        </div>
      )}

      {/* Multi-Chunk Progress Telemetry */}
      {shareProgress && (
        <div
          data-testid="share-progress"
          role="status"
          style={{
            padding: "0.65rem 0.85rem",
            borderRadius: "8px",
            background: "rgba(124, 58, 237, 0.10)",
            border: "1px solid rgba(124, 58, 237, 0.35)",
            display: "flex",
            flexDirection: "column",
            gap: "0.4rem",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.8rem", color: "var(--text-primary)" }}>
            <span>
              Chunk {shareProgress.chunk} / {shareProgress.total_chunks}
            </span>
            <span style={{ color: "var(--text-muted)" }}>
              {formatBytes(shareProgress.bytes_processed)} / {formatBytes(shareProgress.total_bytes)}
            </span>
          </div>
          <div
            style={{
              height: "6px",
              borderRadius: "999px",
              background: "var(--surface-sunken)",
              overflow: "hidden",
            }}
          >
            <div
              style={{
                height: "100%",
                width: `${
                  shareProgress.total_bytes > 0
                    ? Math.min(100, Math.max(0, (shareProgress.bytes_processed / shareProgress.total_bytes) * 100))
                    : 0
                }%`,
                background: "var(--accent-violet)",
                transition: "width 0.2s ease",
              }}
            />
          </div>
        </div>
      )}

      {/* Share Result Card */}
      {result && (
        <div
          data-testid="file-share-result"
          style={{
            padding: "0.85rem",
            borderRadius: "8px",
            background: "rgba(16, 185, 129, 0.10)",
            border: "1px solid rgba(16, 185, 129, 0.35)",
            display: "flex",
            flexDirection: "column",
            gap: "0.6rem",
          }}
        >
          <div style={{ display: "flex", flexWrap: "wrap", gap: "0.4rem", fontSize: "0.74rem" }}>
            {result.local_pinned && (
              <span
                data-testid="badge-local-pinned"
                style={{
                  padding: "0.18rem 0.5rem",
                  borderRadius: "999px",
                  background: "rgba(16, 185, 129, 0.2)",
                  color: "var(--status-unlocked)",
                  fontWeight: 700,
                }}
              >
                ✓ Pinned Local :9002
              </span>
            )}
            {result.remote_uploaded && (
              <span
                data-testid="badge-remote-uploaded"
                style={{
                  padding: "0.18rem 0.5rem",
                  borderRadius: "999px",
                  background: "rgba(16, 185, 129, 0.2)",
                  color: "var(--status-unlocked)",
                  fontWeight: 700,
                }}
              >
                ✓ Uploaded cdn.iyou.me
              </span>
            )}
            {result.registered && (
              <span
                data-testid="badge-registered"
                style={{
                  padding: "0.18rem 0.5rem",
                  borderRadius: "999px",
                  background: "rgba(16, 185, 129, 0.2)",
                  color: "var(--status-unlocked)",
                  fontWeight: 700,
                }}
              >
                ✓ Registered file.iyou.me
              </span>
            )}
            {result.passphrase_protected && (
              <span
                style={{
                  padding: "0.18rem 0.5rem",
                  borderRadius: "999px",
                  background: "rgba(124, 58, 237, 0.2)",
                  color: "var(--text-primary)",
                  fontWeight: 600,
                }}
              >
                🔐 Passphrase Wrapped
              </span>
            )}
          </div>

          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "0.45rem",
            }}
          >
            <input
              type="text"
              readOnly
              aria-label="Encrypted share URL"
              data-testid="file-share-url-output"
              value={result.share_url}
              onFocus={(e) => e.currentTarget.select()}
              style={{
                flex: 1,
                padding: "0.48rem 0.6rem",
                borderRadius: "6px",
                border: "1px solid var(--border-card)",
                background: "var(--surface-card)",
                color: "var(--text-primary)",
                fontFamily: "monospace",
                fontSize: "0.78rem",
              }}
            />
            <button
              type="button"
              data-testid="file-share-copy-btn"
              onClick={handleCopyLink}
              style={{
                padding: "0.48rem 0.85rem",
                borderRadius: "6px",
                border: "none",
                background: "var(--accent-violet)",
                color: "#ffffff",
                fontWeight: 700,
                fontSize: "0.8rem",
                cursor: "pointer",
                whiteSpace: "nowrap",
              }}
            >
              {copied ? "✓ Copied" : "📋 Copy Link"}
            </button>
          </div>

          <div style={{ fontSize: "0.74rem", color: "var(--text-muted)" }}>
            {result.payload_type} · {formatBytes(result.encrypted_size_bytes)} ·{" "}
            {result.chunk_count} chunk{result.chunk_count === 1 ? "" : "s"} ·{" "}
            <code>{result.blossom_sha256.slice(0, 16)}…</code>
          </div>
        </div>
      )}

      {/* Action Buttons */}
      <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.5rem" }}>
        {onCancel && (
          <button
            type="button"
            onClick={onCancel}
            disabled={busy}
            style={{
              padding: "0.5rem 1rem",
              borderRadius: "6px",
              border: "1px solid var(--border-card)",
              background: "var(--surface-subtle)",
              color: "var(--text-secondary)",
              cursor: "pointer",
            }}
          >
            Close
          </button>
        )}
        <button
          type="button"
          data-testid="file-share-submit-btn"
          onClick={handleCreateShare}
          disabled={busy || !sourcePath.trim() || isLevel0AirGapped}
          style={{
            padding: "0.5rem 1.25rem",
            borderRadius: "6px",
            border: "none",
            background: "var(--accent-violet)",
            color: "#ffffff",
            fontWeight: 600,
            cursor:
              busy || !sourcePath.trim() || isLevel0AirGapped ? "not-allowed" : "pointer",
            opacity: busy || !sourcePath.trim() || isLevel0AirGapped ? 0.6 : 1,
          }}
        >
          {busy ? "Encrypting & Registering…" : "🔒 Encrypt & Share Link"}
        </button>
      </div>
    </div>
  );
}
