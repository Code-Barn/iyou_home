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

import { useState, useEffect, useRef } from "react";
import type { ChangeEvent } from "react";
import { invoke } from "@tauri-apps/api/core";
import jsQR from "jsqr";
import { useSimpleMode } from "../../context/SimpleModeContext";

async function decodeQrFromImageFile(file: File): Promise<string | null> {
  let width = 0;
  let height = 0;
  let source: CanvasImageSource;
  let revokeUrl: string | null = null;

  if (typeof createImageBitmap === "function") {
    const bitmap = await createImageBitmap(file);
    width = bitmap.width;
    height = bitmap.height;
    source = bitmap;
  } else {
    const objectUrl = URL.createObjectURL(file);
    revokeUrl = objectUrl;
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("Could not load the selected image file."));
      el.src = objectUrl;
    });
    width = img.naturalWidth || img.width;
    height = img.naturalHeight || img.height;
    source = img;
  }

  try {
    if (!width || !height) {
      return null;
    }
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      throw new Error("Unable to initialize 2D canvas for QR decoding.");
    }
    ctx.drawImage(source, 0, 0, width, height);
    const imageData = ctx.getImageData(0, 0, width, height);
    const decoded = jsQR(imageData.data, imageData.width, imageData.height);
    return decoded?.data ?? null;
  } finally {
    if (revokeUrl) {
      URL.revokeObjectURL(revokeUrl);
    }
    if ("close" in source && typeof (source as ImageBitmap).close === "function") {
      (source as ImageBitmap).close();
    }
  }
}

interface ScanQrModalProps {
  isOpen: boolean;
  onClose: () => void;
  onRefresh: () => void | Promise<void>;
  onPairRequest?: (payload: string) => void;
}

export default function ScanQrModal({
  isOpen,
  onClose,
  onRefresh,
  onPairRequest,
}: ScanQrModalProps) {
  const { simpleMode } = useSimpleMode();
  const supportsLiveCameraScan =
    typeof navigator !== "undefined" &&
    Boolean(navigator.mediaDevices?.getUserMedia) &&
    typeof window !== "undefined" &&
    "BarcodeDetector" in window;

  const [activeTab, setActiveTab] = useState<"camera" | "paste">("paste");
  const [inputText, setInputText] = useState("");
  const [busy, setBusy] = useState(false);
  const [decodingImage, setDecodingImage] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  // Camera & image file input state
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [cameraError, setCameraError] = useState<string | null>(null);

  // Stop camera tracks cleanly
  const stopCamera = () => {
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
  };

  useEffect(() => {
    if (!isOpen) {
      stopCamera();
      setInputText("");
      setError(null);
      setSuccessMessage(null);
      return;
    }

    if (activeTab === "camera") {
      let cancelled = false;
      setCameraError(null);

      if (!navigator.mediaDevices?.getUserMedia) {
        setCameraError("Camera capture is not supported in this runtime environment. Use Paste mode instead.");
        return;
      }

      navigator.mediaDevices
        .getUserMedia({ video: { facingMode: "environment" } })
        .then((stream) => {
          if (cancelled) {
            stream.getTracks().forEach((t) => t.stop());
            return;
          }
          streamRef.current = stream;
          if (videoRef.current) {
            videoRef.current.srcObject = stream;
            videoRef.current.play().catch(() => {});
          }

          // If BarcodeDetector is supported in Chromium/WebKit
          if ("BarcodeDetector" in window) {
            try {
              const detector = new (window as any).BarcodeDetector({
                formats: ["qr_code"],
              });
              const interval = setInterval(async () => {
                if (!videoRef.current || cancelled) return;
                try {
                  const barcodes = await detector.detect(videoRef.current);
                  if (barcodes && barcodes.length > 0 && barcodes[0].rawValue) {
                    clearInterval(interval);
                    stopCamera();
                    handleProcessPayload(barcodes[0].rawValue);
                  }
                } catch {
                  // frame detection skip
                }
              }, 400);

              return () => clearInterval(interval);
            } catch {
              // BarcodeDetector failed to init
            }
          }
        })
        .catch((err) => {
          if (!cancelled) {
            setCameraError(
              err.name === "NotAllowedError"
                ? "Camera permission denied. Allow camera access or paste the contact URI directly."
                : `Camera unavailable (${err.message || String(err)}). Paste payload below.`
            );
          }
        });

      return () => {
        cancelled = true;
        stopCamera();
      };
    } else {
      stopCamera();
    }
  }, [isOpen, activeTab]);

  if (!isOpen) return null;

  const handleProcessPayload = async (rawPayload: string) => {
    const trimmed = rawPayload.trim();
    if (!trimmed) {
      setError("Please paste a contact link, pairing code, or disclosure card.");
      return;
    }

    setBusy(true);
    setError(null);
    setSuccessMessage(null);

    try {
      // 1. Contact Deep Link (`iyoucontact://add?...`)
      if (trimmed.startsWith("iyoucontact://")) {
        let did = "";
        let name = "Sovereign Peer";
        let pubkey = "";

        try {
          const url = new URL(trimmed);
          did = url.searchParams.get("did") || "";
          name = url.searchParams.get("name") || name;
          pubkey = url.searchParams.get("pubkey") || "";
        } catch {
          // Fallback regex parsing if URL parser fails on custom scheme
          const didMatch = trimmed.match(/[?&]did=([^&]+)/);
          const nameMatch = trimmed.match(/[?&]name=([^&]+)/);
          const pubkeyMatch = trimmed.match(/[?&]pubkey=([^&]+)/);
          if (didMatch) did = decodeURIComponent(didMatch[1]);
          if (nameMatch) name = decodeURIComponent(nameMatch[1]);
          if (pubkeyMatch) pubkey = decodeURIComponent(pubkeyMatch[1]);
        }

        if (!did) {
          throw new Error("Invalid contact link: missing 'did' parameter");
        }

        const contactPayload = {
          peer_id: did,
          display_name: name,
          trust_level: "Level1",
          disclosed_aliases: pubkey ? [pubkey] : [],
          created_at: 0,
          updated_at: 0,
        };

        await invoke("upsert_contact", { contact: contactPayload });
        setSuccessMessage(`✓ Peer contact '${name}' added successfully!`);
        setInputText("");
        await onRefresh();
        return;
      }

      // 2. Companion Device Pairing (`iyouhome://pair?...` or pairing URI)
      if (trimmed.startsWith("iyouhome://pair") || trimmed.startsWith("iyoupair://")) {
        if (onPairRequest) {
          onPairRequest(trimmed);
          onClose();
          return;
        }
        setSuccessMessage("✓ Pairing code recognized. Launching Companion Pairing…");
        return;
      }

      // 3. Verifiable Credential / Selective Disclosure Card JSON
      if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
        const storedContact = await invoke<any>("import_disclosure_card", {
          cardJson: trimmed,
          disclosureJson: trimmed,
          disclosure_json: trimmed,
        });

        const peerName = storedContact?.display_name || "Peer";
        setSuccessMessage(`✓ Verified Disclosure Card for '${peerName}' imported successfully!`);
        setInputText("");
        await onRefresh();
        return;
      }

      // 4. Raw did:key / did:peer fallback
      if (trimmed.startsWith("did:")) {
        const contactPayload = {
          peer_id: trimmed,
          display_name: simpleMode ? "Verified Contact" : "Peer Identity",
          trust_level: "Level1",
          disclosed_aliases: [],
          created_at: 0,
          updated_at: 0,
        };
        await invoke("upsert_contact", { contact: contactPayload });
        setSuccessMessage(`✓ Contact with DID '${trimmed.slice(0, 16)}…' added!`);
        setInputText("");
        await onRefresh();
        return;
      }

      throw new Error("Unrecognized payload format. Provide an 'iyoucontact://add?...' link or Disclosure Card JSON.");
    } catch (err: any) {
      setError(err?.message || String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleImageFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setDecodingImage(true);
    setError(null);
    setSuccessMessage(null);

    try {
      const decodedPayload = await decodeQrFromImageFile(file);
      if (!decodedPayload) {
        setError("No QR code found in the selected image. Try a clearer screenshot or paste the URI directly.");
        return;
      }

      setActiveTab("paste");
      setInputText(decodedPayload);
      await handleProcessPayload(decodedPayload);
    } catch (err: any) {
      setError(err?.message || "Failed to decode QR code from the selected image.");
    } finally {
      setDecodingImage(false);
      e.target.value = "";
    }
  };

  return (
    <div className="modal-overlay" onClick={onClose} data-testid="scan-qr-modal">
      <div
        className="modal-content"
        onClick={(e) => e.stopPropagation()}
        style={{
          maxWidth: "520px",
          width: "92%",
          background: "var(--surface-card)",
          border: "1px solid var(--border-card)",
          borderRadius: "12px",
          padding: "1.5rem",
          boxShadow: "0 12px 32px rgba(0, 0, 0, 0.4)",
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
            <span style={{ fontSize: "1.3rem" }}>📷</span>
            <h3 style={{ margin: 0, fontSize: "1.1rem", color: "var(--text-primary)" }}>
              {simpleMode ? "Add Verified Contact" : "Scan or Import QR Payload"}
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

        {/* Mode Selector Tabs */}
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            gap: "0.5rem",
            marginBottom: "1rem",
            borderBottom: "1px solid var(--border-card)",
            paddingBottom: "0.5rem",
          }}
        >
          <button
            type="button"
            onClick={() => setActiveTab("paste")}
            style={{
              padding: "0.45rem 0.9rem",
              background: activeTab === "paste" ? "var(--pill-active-bg)" : "var(--surface-subtle)",
              color: activeTab === "paste" ? "var(--pill-active-fg)" : "var(--text-secondary)",
              border: "1px solid " + (activeTab === "paste" ? "var(--accent-violet)" : "var(--border-card)"),
              borderRadius: "6px",
              fontWeight: 600,
              fontSize: "0.82rem",
              cursor: "pointer",
            }}
          >
            📋 Paste URI / Card
          </button>

          <button
            type="button"
            data-testid="load-qr-image-btn"
            disabled={busy || decodingImage}
            onClick={() => fileInputRef.current?.click()}
            style={{
              padding: "0.45rem 0.9rem",
              background: "var(--surface-subtle)",
              color: "var(--text-primary)",
              border: "1px solid var(--border-card)",
              borderRadius: "6px",
              fontWeight: 600,
              fontSize: "0.82rem",
              cursor: busy || decodingImage ? "not-allowed" : "pointer",
              opacity: busy || decodingImage ? 0.65 : 1,
            }}
          >
            {decodingImage ? "⏳ Decoding QR…" : "🖼️ Load QR Image"}
          </button>
          <input
            ref={fileInputRef}
            type="file"
            accept="image/*"
            data-testid="qr-image-file-input"
            onChange={handleImageFileChange}
            style={{ display: "none" }}
          />

          {supportsLiveCameraScan && (
            <button
              type="button"
              onClick={() => setActiveTab("camera")}
              style={{
                padding: "0.45rem 0.9rem",
                background: activeTab === "camera" ? "var(--pill-active-bg)" : "var(--surface-subtle)",
                color: activeTab === "camera" ? "var(--pill-active-fg)" : "var(--text-secondary)",
                border: "1px solid " + (activeTab === "camera" ? "var(--accent-violet)" : "var(--border-card)"),
                borderRadius: "6px",
                fontWeight: 600,
                fontSize: "0.82rem",
                cursor: "pointer",
              }}
            >
              📷 Camera Scanner
            </button>
          )}
        </div>

        {/* Feedback Banners */}
        {error && (
          <div
            style={{
              padding: "0.65rem 0.9rem",
              borderRadius: "6px",
              background: "rgba(239, 68, 68, 0.12)",
              border: "1px solid rgba(239, 68, 68, 0.35)",
              color: "var(--status-danger)",
              fontSize: "0.82rem",
              marginBottom: "1rem",
            }}
          >
            {error}
          </div>
        )}

        {successMessage && (
          <div
            style={{
              padding: "0.65rem 0.9rem",
              borderRadius: "6px",
              background: "rgba(16, 185, 129, 0.12)",
              border: "1px solid rgba(16, 185, 129, 0.35)",
              color: "var(--status-unlocked)",
              fontSize: "0.82rem",
              marginBottom: "1rem",
              fontWeight: 600,
            }}
          >
            {successMessage}
          </div>
        )}

        {/* TAB 1: Camera Scanner */}
        {activeTab === "camera" && (
          <div style={{ textAlign: "center" }}>
            {cameraError ? (
              <div
                style={{
                  padding: "1.5rem",
                  background: "var(--surface-subtle)",
                  borderRadius: "8px",
                  border: "1px dashed var(--border-card)",
                  color: "var(--text-muted)",
                  fontSize: "0.85rem",
                  marginBottom: "1rem",
                }}
              >
                <div style={{ fontSize: "1.8rem", marginBottom: "0.5rem" }}>📷</div>
                <div style={{ color: "var(--text-primary)", fontWeight: 600, marginBottom: "0.25rem" }}>
                  Camera Scanner Notice
                </div>
                <div>{cameraError}</div>
              </div>
            ) : (
              <div
                style={{
                  position: "relative",
                  width: "100%",
                  maxHeight: "260px",
                  borderRadius: "8px",
                  overflow: "hidden",
                  background: "#000",
                  marginBottom: "1rem",
                }}
              >
                <video
                  ref={videoRef}
                  style={{ width: "100%", height: "260px", objectFit: "cover" }}
                  playsInline
                  muted
                />
                <div
                  style={{
                    position: "absolute",
                    inset: "20px",
                    border: "2px solid rgba(124, 58, 237, 0.75)",
                    borderRadius: "8px",
                    pointerEvents: "none",
                  }}
                />
              </div>
            )}
            <p style={{ fontSize: "0.78rem", color: "var(--text-muted)", margin: 0 }}>
              Align the peer contact QR code inside the viewfinder to automatically scan and import.
            </p>
          </div>
        )}

        {/* TAB 2: Paste / Input */}
        {activeTab === "paste" && (
          <div>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleProcessPayload(inputText);
              }}
            >
              <div style={{ marginBottom: "1rem" }}>
                <label
                  style={{
                    display: "block",
                    fontSize: "0.78rem",
                    fontWeight: 600,
                    color: "var(--text-secondary)",
                    marginBottom: "0.35rem",
                  }}
                >
                  Contact URI, Pairing Code, or Card JSON
                </label>
                <textarea
                  value={inputText}
                  onChange={(e) => setInputText(e.target.value)}
                  placeholder="Paste iyoucontact://add?did=... or Selective Disclosure Card JSON here…"
                  rows={6}
                  style={{
                    width: "100%",
                    padding: "0.65rem",
                    borderRadius: "6px",
                    background: "var(--surface-sunken)",
                    border: "1px solid var(--border-card)",
                    color: "var(--text-mono)",
                    fontSize: "0.82rem",
                    fontFamily: "monospace",
                    boxSizing: "border-box",
                  }}
                />
              </div>

              <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.75rem" }}>
                <button
                  type="button"
                  onClick={() => setInputText("")}
                  style={{
                    padding: "0.55rem 1rem",
                    background: "var(--surface-subtle)",
                    color: "var(--text-secondary)",
                    border: "1px solid var(--border-card)",
                    borderRadius: "6px",
                    fontSize: "0.85rem",
                    cursor: "pointer",
                  }}
                >
                  Clear
                </button>
                <button
                  type="submit"
                  disabled={busy || !inputText.trim()}
                  style={{
                    padding: "0.55rem 1.25rem",
                    background: "var(--accent-violet)",
                    color: "#ffffff",
                    border: "none",
                    borderRadius: "6px",
                    fontWeight: 600,
                    fontSize: "0.85rem",
                    cursor: busy || !inputText.trim() ? "not-allowed" : "pointer",
                    opacity: busy || !inputText.trim() ? 0.6 : 1,
                  }}
                >
                  {busy ? "Importing…" : "Validate & Import"}
                </button>
              </div>
            </form>
          </div>
        )}
      </div>
    </div>
  );
}
