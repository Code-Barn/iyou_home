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

import { useEffect } from "react";
import { createPortal } from "react-dom";

interface ShortcutHelpModalProps {
  isOpen: boolean;
  onClose: () => void;
  showDevMode?: boolean;
}

interface ShortcutRow {
  keys: string[];
  description: string;
  devOnly?: boolean;
}

const SHORTCUTS: ShortcutRow[] = [
  { keys: ["Cmd / Ctrl", "L"], description: "Lock enclave immediately" },
  { keys: ["Cmd / Ctrl", "1"], description: "Switch to Enclave" },
  { keys: ["Cmd / Ctrl", "2"], description: "Switch to Vault & Security" },
  { keys: ["Cmd / Ctrl", "3"], description: "Switch to Node Services" },
  {
    keys: ["Cmd / Ctrl", "4"],
    description: "Switch to Developer Tools / Manual Signer",
    devOnly: true,
  },
  { keys: ["?"], description: "Toggle this keyboard shortcuts cheat-sheet" },
  { keys: ["Esc"], description: "Close shortcuts modal" },
];

export default function ShortcutHelpModal({
  isOpen,
  onClose,
  showDevMode = false,
}: ShortcutHelpModalProps) {
  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen || typeof document === "undefined") return null;

  const visibleShortcuts = SHORTCUTS.filter((s) => !s.devOnly || showDevMode);

  return createPortal(
    <div
      className="modal-overlay"
      data-testid="shortcut-help-modal"
      role="dialog"
      aria-modal="true"
      aria-label="Workstation Keyboard Shortcuts"
      onClick={onClose}
    >
      <div
        className="modal-content"
        onClick={(e) => e.stopPropagation()}
        style={{
          maxWidth: "460px",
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
            {"\u2328\uFE0F"} Workstation Keyboard Shortcuts
          </h3>
          <button
            type="button"
            data-testid="close-shortcut-modal-btn"
            aria-label="Close shortcuts modal"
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

        <p
          style={{
            margin: "0 0 1rem 0",
            fontSize: "0.8rem",
            color: "var(--text-muted)",
          }}
        >
          Shortcuts are ignored while typing in text inputs or when the enclave lock overlay is active.
        </p>

        <div style={{ display: "flex", flexDirection: "column", gap: "0.55rem" }}>
          {visibleShortcuts.map((row) => (
            <div
              key={row.description}
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "1rem",
                padding: "0.5rem 0.7rem",
                borderRadius: "8px",
                background: "var(--surface-sunken)",
                border: "1px solid var(--border-card)",
              }}
            >
              <span style={{ fontSize: "0.84rem", color: "var(--text-secondary)" }}>
                {row.description}
              </span>
              <span style={{ display: "inline-flex", alignItems: "center", gap: "0.25rem", flexShrink: 0 }}>
                {row.keys.map((k, idx) => (
                  <span key={k} style={{ display: "inline-flex", alignItems: "center", gap: "0.25rem" }}>
                    {idx > 0 && (
                      <span style={{ fontSize: "0.72rem", color: "var(--text-muted)" }}>+</span>
                    )}
                    <kbd
                      style={{
                        display: "inline-block",
                        padding: "0.18rem 0.45rem",
                        borderRadius: "5px",
                        background: "var(--surface-card)",
                        border: "1px solid var(--border-card)",
                        color: "var(--text-primary)",
                        fontFamily: "var(--font-mono, monospace)",
                        fontSize: "0.74rem",
                        fontWeight: 600,
                      }}
                    >
                      {k}
                    </kbd>
                  </span>
                ))}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>,
    document.body,
  );
}
