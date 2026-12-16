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

import { useState, useRef, useEffect } from "react";
import { createPortal } from "react-dom";
import { invoke } from "@tauri-apps/api/core";
import { Profile } from "../lib/types";
import EncryptedFileSharePanel from "./EncryptedFileSharePanel";

interface QuickDispatchModalProps {
  isOpen: boolean;
  onClose: () => void;
  activeProfile?: Profile | null;
  /** Tab to activate when the modal opens (tray quick-share deep-open). */
  initialTab?: "note" | "media" | "poll" | "file_share" | "share";
}

type DispatchTab = "note" | "media" | "poll" | "file_share";

export const OUTBOX_RELAY_ENDPOINTS = [
  "ws://127.0.0.1:9003",
  "wss://relay.iyou.me",
] as const;

export const RELAY_ENDPOINTS = OUTBOX_RELAY_ENDPOINTS;

export function extractHashtags(text: string): string[] {
  const matches = text.matchAll(/(?:^|\s)#([a-zA-Z0-9_\-]+)/g);
  const tags: string[] = [];
  for (const match of matches) {
    const slug = match[1].toLowerCase();
    if (!tags.includes(slug)) {
      tags.push(slug);
    }
  }
  return tags;
}

export function generateUuid(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === "x" ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

export function mapFidelityTier(tier: string): "1" | "2" | "3" {
  switch (tier.toLowerCase()) {
    case "hardware":
    case "sovereign":
    case "3":
      return "3";
    case "institutional":
    case "vetted":
    case "2":
      return "2";
    case "social":
    case "1":
    default:
      return "1";
  }
}

async function computeSha256Hex(buffer: ArrayBuffer): Promise<string> {
  const hashBuffer = await crypto.subtle.digest("SHA-256", buffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function publishToRelay(relayUrl: string, event: any, timeoutMs = 3000): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    try {
      if (typeof WebSocket === "undefined") {
        resolve(false);
        return;
      }
      let settled = false;
      let ws: WebSocket | null = null;
      let timer: ReturnType<typeof setTimeout> | null = null;

      const cleanup = () => {
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        if (ws) {
          try {
            ws.onopen = null;
            ws.onerror = null;
            ws.onmessage = null;
            ws.onclose = null;
            ws.close();
          } catch {
            // ignore
          }
          ws = null;
        }
      };

      const finish = (result: boolean) => {
        if (!settled) {
          settled = true;
          cleanup();
          resolve(result);
        }
      };

      timer = setTimeout(() => {
        finish(false);
      }, timeoutMs);

      ws = new WebSocket(relayUrl);

      ws.onopen = () => {
        try {
          ws?.send(JSON.stringify(["EVENT", event]));
          // Wait briefly for potential NIP-01 OK confirmation before closing
          setTimeout(() => {
            finish(true);
          }, 600);
        } catch {
          finish(false);
        }
      };

      ws.onmessage = (msg) => {
        try {
          const parsed = JSON.parse(msg.data);
          if (Array.isArray(parsed) && parsed[0] === "OK" && parsed[1] === event?.id) {
            finish(parsed[2] === true);
          }
        } catch {
          // ignore
        }
      };

      ws.onerror = () => {
        finish(false);
      };

      ws.onclose = () => {
        finish(false);
      };
    } catch {
      resolve(false);
    }
  });
}

export function broadcastToRelays(
  event: any,
  customRelays?: string[],
  timeoutMs = 2500,
): Promise<PromiseSettledResult<boolean>[]> {
  // Always include closed-ecosystem relays: local enclave relay (:9003) and ecosystem mesh relay (relay.iyou.me)
  const relays = Array.from(
    new Set([
      "ws://127.0.0.1:9003",
      "wss://relay.iyou.me",
      ...(customRelays || RELAY_ENDPOINTS),
    ]),
  );

  // Parallel multi-relay broadcast so delay or network timeout on one endpoint does not prevent delivery to the others
  return Promise.allSettled(relays.map((url) => publishToRelay(url, event, timeoutMs)));
}

export default function QuickDispatchModal({
  isOpen,
  onClose,
  activeProfile: propActiveProfile,
  initialTab,
}: QuickDispatchModalProps) {
  const [localActiveProfile, setLocalActiveProfile] = useState<Profile | null>(null);
  const activeProfile = propActiveProfile !== undefined ? propActiveProfile : localActiveProfile;
  const [tab, setTab] = useState<DispatchTab>("note");

  // Deep-open requests (e.g. system tray "Encrypted Share") land directly
  // on the requested tab; "share" aliases the Encrypted Share tab.
  useEffect(() => {
    if (isOpen && initialTab) {
      setTab(initialTab === "share" ? "file_share" : initialTab);
    }
  }, [isOpen, initialTab]);
  const [busy, setBusy] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    if (propActiveProfile !== undefined || !isOpen) return;
    (async () => {
      try {
        const [profiles, did] = await Promise.all([
          invoke<Profile[]>("list_profiles"),
          invoke<string | null>("get_active_did"),
        ]);
        if (profiles && profiles.length > 0) {
          const match =
            (did ? profiles.find((p) => p.did === did) : null) ||
            profiles.find((p) => p.active === true) ||
            profiles.find((p) => p.level === 1) ||
            profiles[0];
          setLocalActiveProfile(match || null);
        }
      } catch {
        // silent
      }
    })();
  }, [propActiveProfile, isOpen]);

  // Note State (Kind 1)
  const [noteContent, setNoteContent] = useState("");

  // Media State (Kind 1063)
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [mediaAlt, setMediaAlt] = useState("");
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Civic Poll State (Kind 30023)
  const [pollTitle, setPollTitle] = useState("");
  const [pollDescription, setPollDescription] = useState("");
  const [pollOptions, setPollOptions] = useState<string[]>(["Option 1", "Option 2"]);
  const [minFidelity, setMinFidelity] = useState("social");
  const [durationHours, setDurationHours] = useState(24);

  if (!isOpen) return null;

  const handleAddOption = () => {
    if (pollOptions.length < 8) {
      setPollOptions([...pollOptions, `Option ${pollOptions.length + 1}`]);
    }
  };

  const handleRemoveOption = (index: number) => {
    if (pollOptions.length > 2) {
      setPollOptions(pollOptions.filter((_, i) => i !== index));
    }
  };

  const handleOptionChange = (index: number, val: string) => {
    const updated = [...pollOptions];
    updated[index] = val;
    setPollOptions(updated);
  };

  const handleDispatchNote = async () => {
    if (!noteContent.trim()) return;
    if (activeProfile && (activeProfile.level === 0 || activeProfile.derivation_index === 0)) {
      setErrorMessage("Cannot sign events with Level 0 Anchor identity. Please switch to an active L1 or L2 persona.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage("Signing with Primary Identity...");

    try {
      const hashtags = extractHashtags(noteContent);
      const tTags = Array.from(new Set([...hashtags, "iyou"])).map((slug) => ["t", slug]);
      const tags: string[][] = [
        ...tTags,
        ["client", "iyou"],
      ];

      const signedEvent = await invoke<any>("dispatch_nostr_event", {
        kind: 1,
        content: noteContent.trim(),
        tags,
        profileId: activeProfile?.profile_id,
      });

      setStatusMessage("Signed by Primary Identity → Double-Broadcasting to Relays");
      broadcastToRelays(signedEvent);
      await new Promise((resolve) => setTimeout(resolve, 80));

      const shortId = signedEvent?.id ? signedEvent.id.slice(0, 8) : "ok";
      setStatusMessage(`✅ Event published to mesh (ID: ${shortId}...)`);
      setNoteContent("");
      setTimeout(() => {
        onClose();
        setStatusMessage(null);
      }, 1200);
    } catch (err: any) {
      setErrorMessage(`Dispatch failed: ${err.toString()}`);
    } finally {
      setBusy(false);
    }
  };

  const handleDispatchMedia = async () => {
    if (!selectedFile) return;
    if (activeProfile && (activeProfile.level === 0 || activeProfile.derivation_index === 0)) {
      setErrorMessage("Cannot sign events with Level 0 Anchor identity. Please switch to an active L1 or L2 persona.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage("Signing with Primary Identity...");

    try {
      const fileBytes = await selectedFile.arrayBuffer();
      const sha256 = await computeSha256Hex(fileBytes);

      const tags = [
        ["url", `http://127.0.0.1:9002/${sha256}`],
        ["m", selectedFile.type || "application/octet-stream"],
        ["x", sha256],
        ["size", String(selectedFile.size)],
        ["alt", mediaAlt.trim() || selectedFile.name],
      ];

      const signedEvent = await invoke<any>("dispatch_nostr_event", {
        kind: 1063,
        content: mediaAlt.trim() || selectedFile.name,
        tags,
        profileId: activeProfile?.profile_id,
      });

      setStatusMessage("Signed by Primary Identity → Uploading to Blossom...");
      // Upload raw binary to local Blossom Personal Data Store
      try {
        await fetch(`http://127.0.0.1:9002/${sha256}`, {
          method: "PUT",
          headers: {
            "Content-Type": selectedFile.type || "application/octet-stream",
          },
          body: fileBytes,
        });
      } catch {
        // Blossom local daemon might be offline; continue to broadcast event
      }

      setStatusMessage("Signed by Primary Identity → Uploading to Blossom → Double-Broadcasting to Relays");
      broadcastToRelays(signedEvent);
      await new Promise((resolve) => setTimeout(resolve, 80));

      const shortId = signedEvent?.id ? signedEvent.id.slice(0, 8) : "ok";
      setStatusMessage(`✅ Media drop published to mesh (ID: ${shortId}...)`);
      setSelectedFile(null);
      setMediaAlt("");
      setTimeout(() => {
        onClose();
        setStatusMessage(null);
      }, 1200);
    } catch (err: any) {
      setErrorMessage(`Media upload failed: ${err.toString()}`);
    } finally {
      setBusy(false);
    }
  };

  const handleDispatchPoll = async () => {
    if (!pollTitle.trim() || pollOptions.some((opt) => !opt.trim())) return;
    if (activeProfile && (activeProfile.level === 0 || activeProfile.derivation_index === 0)) {
      setErrorMessage("Cannot sign events with Level 0 Anchor identity. Please switch to an active L1 or L2 persona.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage("Signing with Primary Identity...");

    try {
      const pollUuid = generateUuid();
      const expiresTs = Math.floor(Date.now() / 1000) + durationHours * 3600;

      const tags: string[][] = [
        ["d", pollUuid],
        ["title", pollTitle.trim()],
        ["fidelity_min", mapFidelityTier(minFidelity)],
        ...pollOptions
          .map((opt) => opt.trim())
          .filter(Boolean)
          .map((opt) => ["option", opt]),
        ["expires", String(expiresTs)],
        ["org", "iyou"],
        ["alt", `Civic Poll: ${pollTitle.trim()}`],
      ];

      const signedEvent = await invoke<any>("dispatch_nostr_event", {
        kind: 30023,
        content: pollDescription.trim(),
        tags,
        profileId: activeProfile?.profile_id,
      });

      setStatusMessage("Signed by Primary Identity → Seating in iyou_poly...");
      // Direct Ingest Webhook: seat the poll immediately in iyou_poly's database
      try {
        await fetch("http://127.0.0.1:8002/api/nostr/ingest/", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify(signedEvent),
        });
      } catch {
        // Fail-safe: iyou_poly daemon may be offline or unreachable
      }

      setStatusMessage("Signed by Primary Identity → Double-Broadcasting to Relays");
      broadcastToRelays(signedEvent);
      await new Promise((resolve) => setTimeout(resolve, 80));

      const shortId = signedEvent?.id ? signedEvent.id.slice(0, 8) : "ok";
      setStatusMessage(`✅ Civic Poll published to mesh (ID: ${shortId}...)`);
      setPollTitle("");
      setPollDescription("");
      setPollOptions(["Option 1", "Option 2"]);
      setTimeout(() => {
        onClose();
        setStatusMessage(null);
      }, 1200);
    } catch (err: any) {
      setErrorMessage(`Poll dispatch failed: ${err.toString()}`);
    } finally {
      setBusy(false);
    }
  };

  const modalContent = (
    <div
      data-testid="quick-dispatch-modal-overlay"
      style={{
        position: "fixed",
        inset: 0,
        backgroundColor: "rgba(15, 23, 42, 0.75)",
        backdropFilter: "blur(6px)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        zIndex: 900,
        padding: "1rem",
      }}
    >
      <div
        style={{
          background: "var(--surface-card)",
          borderRadius: "14px",
          width: "100%",
          maxWidth: "580px",
          boxShadow: "0 20px 25px -5px rgba(0, 0, 0, 0.4)",
          border: "1px solid var(--border-card)",
          overflow: "hidden",
          display: "flex",
          flexDirection: "column",
        }}
      >
        {/* Header */}
        <div
          style={{
            padding: "1rem 1.25rem",
            background: "linear-gradient(135deg, #1e1b4b 0%, #312e81 100%)",
            color: "#ffffff",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <span style={{ fontSize: "1.2rem" }}>✍️</span>
            <div>
              <div style={{ fontWeight: 700, fontSize: "1rem" }}>Quick Dispatcher</div>
              <div style={{ fontSize: "0.75rem", color: "#c7d2fe" }}>
                Dual-Broadcast to Local Relay & Mesh Nodes
              </div>
            </div>
          </div>
          <button
            onClick={onClose}
            style={{
              background: "transparent",
              border: "none",
              color: "#c7d2fe",
              fontSize: "1.25rem",
              cursor: "pointer",
              padding: "0.25rem",
            }}
          >
            ✕
          </button>
        </div>

        {/* Tab Selector */}
        <div
          style={{
            display: "flex",
            borderBottom: "1px solid var(--border-card)",
            background: "var(--pill-track-bg)",
          }}
        >
          <button
            onClick={() => setTab("note")}
            style={{
              flex: 1,
              padding: "0.75rem",
              border: "none",
              borderBottom: tab === "note" ? "2px solid var(--accent-violet)" : "none",
              background: tab === "note" ? "var(--pill-active-bg)" : "transparent",
              fontWeight: tab === "note" ? 700 : 500,
              color: tab === "note" ? "var(--pill-active-fg)" : "var(--pill-inactive-fg)",
              cursor: "pointer",
              fontSize: "0.88rem",
            }}
          >
            📝 Note (Kind 1)
          </button>
          <button
            onClick={() => setTab("media")}
            style={{
              flex: 1,
              padding: "0.75rem",
              border: "none",
              borderBottom: tab === "media" ? "2px solid var(--accent-violet)" : "none",
              background: tab === "media" ? "var(--pill-active-bg)" : "transparent",
              fontWeight: tab === "media" ? 700 : 500,
              color: tab === "media" ? "var(--pill-active-fg)" : "var(--pill-inactive-fg)",
              cursor: "pointer",
              fontSize: "0.88rem",
            }}
          >
            🖼️ Media (Kind 1063)
          </button>
          <button
            onClick={() => setTab("poll")}
            style={{
              flex: 1,
              padding: "0.75rem",
              border: "none",
              borderBottom: tab === "poll" ? "2px solid var(--accent-violet)" : "none",
              background: tab === "poll" ? "var(--pill-active-bg)" : "transparent",
              fontWeight: tab === "poll" ? 700 : 500,
              color: tab === "poll" ? "var(--pill-active-fg)" : "var(--pill-inactive-fg)",
              cursor: "pointer",
              fontSize: "0.88rem",
            }}
          >
            🗳️ Civic Poll (Kind 30023)
          </button>
          <button
            data-testid="dispatch-tab-file-share"
            onClick={() => setTab("file_share")}
            style={{
              flex: 1,
              padding: "0.75rem",
              border: "none",
              borderBottom: tab === "file_share" ? "2px solid var(--accent-violet)" : "none",
              background: tab === "file_share" ? "var(--pill-active-bg)" : "transparent",
              fontWeight: tab === "file_share" ? 700 : 500,
              color: tab === "file_share" ? "var(--pill-active-fg)" : "var(--pill-inactive-fg)",
              cursor: "pointer",
              fontSize: "0.88rem",
            }}
          >
            🔒 Encrypted Share
          </button>
        </div>

        {/* Modal Body */}
        <div style={{ padding: "1.25rem", maxHeight: "65vh", overflowY: "auto", color: "var(--text-primary)" }}>
          {/* Active Signing Identity Badge */}
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              padding: "0.55rem 0.85rem",
              background: "var(--surface-subtle)",
              borderRadius: "8px",
              marginBottom: "1rem",
              border: "1px solid var(--border-card)",
              fontSize: "0.82rem",
              flexWrap: "wrap",
              gap: "0.5rem",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: "0.45rem" }}>
              <span style={{ fontSize: "1.1rem" }}>
                {activeProfile?.level === 1
                  ? "👤"
                  : activeProfile && activeProfile.level >= 2
                    ? "🎭"
                    : "🛡️"}
              </span>
              <span style={{ color: "var(--text-secondary)" }}>
                Posting as:{" "}
                <strong style={{ color: "var(--text-primary)" }}>
                  {activeProfile
                    ? `[${activeProfile.name || activeProfile.profile_name} (L${activeProfile.level === 1 ? "1" : activeProfile.level === 0 ? "0" : "2"})]`
                    : "[Primary Identity (L1)]"}
                </strong>
              </span>
            </div>
            {activeProfile?.nostr_pubkey_hex && (
              <span
                style={{
                  fontFamily: "monospace",
                  color: "var(--text-muted)",
                  fontSize: "0.75rem",
                  background: "var(--surface-sunken)",
                  padding: "0.15rem 0.4rem",
                  borderRadius: "4px",
                }}
                title={activeProfile.nostr_pubkey_hex}
              >
                {activeProfile.nostr_pubkey_hex.length > 18
                  ? `${activeProfile.nostr_pubkey_hex.slice(0, 10)}...${activeProfile.nostr_pubkey_hex.slice(-6)}`
                  : activeProfile.nostr_pubkey_hex}
              </span>
            )}
          </div>

          {statusMessage && (
            <div
              style={{
                marginBottom: "1rem",
                padding: "0.75rem 1rem",
                background: "rgba(16, 185, 129, 0.15)",
                color: "var(--status-unlocked)",
                borderRadius: "6px",
                border: "1px solid rgba(16, 185, 129, 0.3)",
                fontSize: "0.88rem",
                fontWeight: 600,
              }}
            >
              {statusMessage}
            </div>
          )}

          {errorMessage && (
            <div
              style={{
                marginBottom: "1rem",
                padding: "0.75rem 1rem",
                background: "rgba(239, 68, 68, 0.15)",
                color: "var(--status-danger)",
                borderRadius: "6px",
                border: "1px solid rgba(239, 68, 68, 0.3)",
                fontSize: "0.88rem",
              }}
            >
              {errorMessage}
            </div>
          )}

          {/* TAB 1: Kind 1 Note */}
          {tab === "note" && (
            <div>
              <label
                style={{
                  display: "block",
                  fontSize: "0.85rem",
                  fontWeight: 600,
                  color: "var(--text-primary)",
                  marginBottom: "0.35rem",
                }}
              >
                Broadcast Thought or Announcement
              </label>
              <textarea
                rows={5}
                value={noteContent}
                onChange={(e) => setNoteContent(e.target.value)}
                placeholder="What's happening across the sovereign mesh?"
                maxLength={500}
                style={{
                  width: "100%",
                  padding: "0.75rem",
                  borderRadius: "8px",
                  border: "1px solid var(--border-card)",
                  background: "var(--surface-sunken)",
                  color: "var(--text-primary)",
                  fontSize: "0.95rem",
                  fontFamily: "inherit",
                  resize: "vertical",
                  boxSizing: "border-box",
                }}
              />
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  fontSize: "0.75rem",
                  color: "var(--text-muted)",
                  marginTop: "0.25rem",
                }}
              >
                <span>
                  Signed via{" "}
                  {activeProfile
                    ? `${activeProfile.name || activeProfile.profile_name} (L${activeProfile.level === 1 ? "1" : activeProfile.level === 0 ? "0" : "2"})`
                    : "Level 1 Active Persona"}
                </span>
                <span>{noteContent.length} / 500</span>
              </div>

              <div style={{ marginTop: "1.25rem", display: "flex", justifyContent: "flex-end", gap: "0.5rem" }}>
                <button
                  type="button"
                  onClick={onClose}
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
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={handleDispatchNote}
                  disabled={busy || !noteContent.trim()}
                  style={{
                    padding: "0.5rem 1.25rem",
                    borderRadius: "6px",
                    border: "none",
                    background: "var(--accent-violet)",
                    color: "#ffffff",
                    fontWeight: 600,
                    cursor: busy || !noteContent.trim() ? "not-allowed" : "pointer",
                    opacity: busy || !noteContent.trim() ? 0.6 : 1,
                  }}
                >
                  {busy ? "Signing & Sending…" : "Dispatch Note"}
                </button>
              </div>
            </div>
          )}

          {/* TAB 2: Kind 1063 Media */}
          {tab === "media" && (
            <div>
              <div
                onClick={() => fileInputRef.current?.click()}
                onDragOver={(e) => e.preventDefault()}
                onDrop={(e) => {
                  e.preventDefault();
                  if (e.dataTransfer.files?.[0]) {
                    setSelectedFile(e.dataTransfer.files[0]);
                  }
                }}
                style={{
                  border: "2px dashed var(--border-card)",
                  borderRadius: "10px",
                  padding: "1.75rem 1rem",
                  textAlign: "center",
                  background: "var(--surface-sunken)",
                  cursor: "pointer",
                  marginBottom: "1rem",
                }}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  style={{ display: "none" }}
                  onChange={(e) => {
                    if (e.target.files?.[0]) {
                      setSelectedFile(e.target.files[0]);
                    }
                  }}
                />
                <div style={{ fontSize: "2rem", marginBottom: "0.5rem" }}>📤</div>
                {selectedFile ? (
                  <div>
                    <div style={{ fontWeight: 600, color: "var(--text-primary)", fontSize: "0.95rem" }}>
                      {selectedFile.name}
                    </div>
                    <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginTop: "0.2rem" }}>
                      {(selectedFile.size / 1024).toFixed(1)} KB · {selectedFile.type || "binary"}
                    </div>
                  </div>
                ) : (
                  <div>
                    <div style={{ fontWeight: 600, color: "var(--text-primary)" }}>
                      Drop file here or click to browse
                    </div>
                    <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginTop: "0.25rem" }}>
                      Files are SHA-256 hashed and uploaded directly to local Blossom PDS
                    </div>
                  </div>
                )}
              </div>

              <div style={{ marginBottom: "1rem" }}>
                <label
                  style={{
                    display: "block",
                    fontSize: "0.85rem",
                    fontWeight: 600,
                    color: "var(--text-primary)",
                    marginBottom: "0.25rem",
                  }}
                >
                  Media Caption / Alt Text
                </label>
                <input
                  type="text"
                  value={mediaAlt}
                  onChange={(e) => setMediaAlt(e.target.value)}
                  placeholder="Describe the media payload"
                  style={{
                    width: "100%",
                    padding: "0.6rem 0.75rem",
                    borderRadius: "6px",
                    border: "1px solid var(--border-card)",
                    background: "var(--surface-sunken)",
                    color: "var(--text-primary)",
                    fontSize: "0.9rem",
                    boxSizing: "border-box",
                  }}
                />
              </div>

              <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.5rem" }}>
                <button
                  type="button"
                  onClick={onClose}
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
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={handleDispatchMedia}
                  disabled={busy || !selectedFile}
                  style={{
                    padding: "0.5rem 1.25rem",
                    borderRadius: "6px",
                    border: "none",
                    background: "var(--accent-violet)",
                    color: "#ffffff",
                    fontWeight: 600,
                    cursor: busy || !selectedFile ? "not-allowed" : "pointer",
                    opacity: busy || !selectedFile ? 0.6 : 1,
                  }}
                >
                  {busy ? "Uploading & Signing…" : "Dispatch Media"}
                </button>
              </div>
            </div>
          )}

          {/* TAB 3: Kind 30023 Civic Poll */}
          {tab === "poll" && (
            <div>
              <div style={{ marginBottom: "0.85rem" }}>
                <label
                  style={{
                    display: "block",
                    fontSize: "0.85rem",
                    fontWeight: 600,
                    color: "var(--text-primary)",
                    marginBottom: "0.25rem",
                  }}
                >
                  Poll Question / Title
                </label>
                <input
                  type="text"
                  value={pollTitle}
                  onChange={(e) => setPollTitle(e.target.value)}
                  placeholder="e.g. Upgrade quorum threshold for Protocol v2.1?"
                  style={{
                    width: "100%",
                    padding: "0.6rem 0.75rem",
                    borderRadius: "6px",
                    border: "1px solid var(--border-card)",
                    background: "var(--surface-sunken)",
                    color: "var(--text-primary)",
                    fontSize: "0.9rem",
                    boxSizing: "border-box",
                  }}
                />
              </div>

              <div style={{ marginBottom: "0.85rem" }}>
                <label
                  style={{
                    display: "block",
                    fontSize: "0.85rem",
                    fontWeight: 600,
                    color: "var(--text-primary)",
                    marginBottom: "0.25rem",
                  }}
                >
                  Context & Details (Optional)
                </label>
                <textarea
                  rows={2}
                  value={pollDescription}
                  onChange={(e) => setPollDescription(e.target.value)}
                  placeholder="Provide background context or references for voters"
                  style={{
                    width: "100%",
                    padding: "0.6rem 0.75rem",
                    borderRadius: "6px",
                    border: "1px solid var(--border-card)",
                    background: "var(--surface-sunken)",
                    color: "var(--text-primary)",
                    fontSize: "0.9rem",
                    fontFamily: "inherit",
                    boxSizing: "border-box",
                  }}
                />
              </div>

              <div style={{ marginBottom: "0.85rem" }}>
                <label
                  style={{
                    display: "block",
                    fontSize: "0.85rem",
                    fontWeight: 600,
                    color: "var(--text-primary)",
                    marginBottom: "0.35rem",
                  }}
                >
                  Voting Options
                </label>
                {pollOptions.map((opt, idx) => (
                  <div key={idx} style={{ display: "flex", gap: "0.4rem", marginBottom: "0.4rem" }}>
                    <input
                      type="text"
                      value={opt}
                      onChange={(e) => handleOptionChange(idx, e.target.value)}
                      placeholder={`Option ${idx + 1}`}
                      style={{
                        flex: 1,
                        padding: "0.5rem 0.65rem",
                        borderRadius: "6px",
                        border: "1px solid var(--border-card)",
                        background: "var(--surface-sunken)",
                        color: "var(--text-primary)",
                        fontSize: "0.88rem",
                      }}
                    />
                    {pollOptions.length > 2 && (
                      <button
                        type="button"
                        onClick={() => handleRemoveOption(idx)}
                        style={{
                          background: "rgba(239, 68, 68, 0.15)",
                          border: "1px solid rgba(239, 68, 68, 0.3)",
                          color: "var(--status-danger)",
                          borderRadius: "6px",
                          padding: "0.4rem 0.6rem",
                          cursor: "pointer",
                          fontSize: "0.8rem",
                        }}
                      >
                        ✕
                      </button>
                    )}
                  </div>
                ))}
                {pollOptions.length < 8 && (
                  <button
                    type="button"
                    onClick={handleAddOption}
                    style={{
                      background: "transparent",
                      border: "1px dashed var(--border-card)",
                      color: "var(--text-secondary)",
                      borderRadius: "6px",
                      padding: "0.35rem 0.75rem",
                      cursor: "pointer",
                      fontSize: "0.8rem",
                      marginTop: "0.2rem",
                    }}
                  >
                    + Add Option
                  </button>
                )}
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.75rem", marginBottom: "1rem" }}>
                <div>
                  <label
                    htmlFor="min-fidelity-select"
                    style={{
                      display: "block",
                      fontSize: "0.82rem",
                      fontWeight: 600,
                      color: "var(--text-primary)",
                      marginBottom: "0.25rem",
                    }}
                  >
                    Minimum Fidelity Tier
                  </label>
                  <select
                    id="min-fidelity-select"
                    value={minFidelity}
                    onChange={(e) => setMinFidelity(e.target.value)}
                    style={{
                      width: "100%",
                      padding: "0.5rem 0.65rem",
                      borderRadius: "6px",
                      border: "1px solid var(--border-card)",
                      background: "var(--surface-sunken)",
                      color: "var(--text-primary)",
                      fontSize: "0.85rem",
                    }}
                  >
                    <option value="social">Social (Self-Issued / L1)</option>
                    <option value="institutional">Institutional (KYC / Org)</option>
                    <option value="hardware">Hardware (Secure Enclave / PRF)</option>
                  </select>
                </div>
                <div>
                  <label
                    style={{
                      display: "block",
                      fontSize: "0.82rem",
                      fontWeight: 600,
                      color: "var(--text-primary)",
                      marginBottom: "0.25rem",
                    }}
                  >
                    Poll Duration
                  </label>
                  <select
                    value={durationHours}
                    onChange={(e) => setDurationHours(Number(e.target.value))}
                    style={{
                      width: "100%",
                      padding: "0.5rem 0.65rem",
                      borderRadius: "6px",
                      border: "1px solid var(--border-card)",
                      background: "var(--surface-sunken)",
                      color: "var(--text-primary)",
                      fontSize: "0.85rem",
                    }}
                  >
                    <option value={24}>24 Hours</option>
                    <option value={48}>48 Hours</option>
                    <option value={168}>7 Days</option>
                  </select>
                </div>
              </div>

              <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.5rem" }}>
                <button
                  type="button"
                  onClick={onClose}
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
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={handleDispatchPoll}
                  disabled={busy || !pollTitle.trim() || pollOptions.some((o) => !o.trim())}
                  style={{
                    padding: "0.5rem 1.25rem",
                    borderRadius: "6px",
                    border: "none",
                    background: "var(--accent-violet)",
                    color: "#ffffff",
                    fontWeight: 600,
                    cursor: busy || !pollTitle.trim() ? "not-allowed" : "pointer",
                    opacity: busy || !pollTitle.trim() ? 0.6 : 1,
                  }}
                >
                  {busy ? "Signing & Creating…" : "Create Civic Poll"}
                </button>
              </div>
            </div>
          )}

          {/* TAB 4: Native Encrypted File & Folder Drop (file.iyou.me) */}
          {tab === "file_share" && (
            <EncryptedFileSharePanel activeProfile={activeProfile} onCancel={onClose} />
          )}
        </div>
      </div>
    </div>
  );

  return typeof document !== "undefined"
    ? createPortal(modalContent, document.body)
    : modalContent;
}
