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

import { useState, useRef, useEffect, useId } from "react";
import type { ReactNode } from "react";

export interface InfoTooltipProps {
  /** Short topic name used for accessible aria-label. */
  label: string;
  /** Concise explanation displayed in the tooltip popover. */
  content: ReactNode;
  /** Preferred vertical placement relative to the `?` button. */
  placement?: "top" | "bottom";
  /** Horizontal alignment relative to the `?` button. */
  align?: "left" | "center" | "right";
}

/**
 * Reusable, accessible `?` inline help tooltip aligned with OMNI-ENCLAVE-UI-V1.
 * Supports hover, click-to-pin, keyboard focus, Escape-to-close, and outside-click dismissal.
 */
export default function InfoTooltip({
  label,
  content,
  placement = "top",
  align = "center",
}: InfoTooltipProps) {
  const [pinned, setPinned] = useState(false);
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const containerRef = useRef<HTMLSpanElement | null>(null);
  const tooltipId = useId();

  const isOpen = pinned || hovered || focused;

  useEffect(() => {
    if (!isOpen) return;

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setPinned(false);
        setHovered(false);
        setFocused(false);
      }
    };

    const handlePointerDown = (e: MouseEvent) => {
      if (
        containerRef.current &&
        !containerRef.current.contains(e.target as Node)
      ) {
        setPinned(false);
        setHovered(false);
        setFocused(false);
      }
    };

    document.addEventListener("keydown", handleKeyDown);
    document.addEventListener("mousedown", handlePointerDown);
    return () => {
      document.removeEventListener("keydown", handleKeyDown);
      document.removeEventListener("mousedown", handlePointerDown);
    };
  }, [isOpen]);

  const horizontalStyle =
    align === "left"
      ? { left: 0 }
      : align === "right"
        ? { right: 0 }
        : { left: "50%", transform: "translateX(-50%)" };

  const verticalStyle =
    placement === "bottom"
      ? { top: "calc(100% + 8px)" }
      : { bottom: "calc(100% + 8px)" };

  return (
    <span
      ref={containerRef}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      style={{
        position: "relative",
        display: "inline-flex",
        alignItems: "center",
        verticalAlign: "middle",
        marginLeft: "0.35rem",
      }}
    >
      <button
        type="button"
        aria-label={`Help: ${label}`}
        aria-expanded={isOpen}
        aria-describedby={isOpen ? tooltipId : undefined}
        onClick={(e) => {
          e.preventDefault();
          e.stopPropagation();
          setPinned((prev) => !prev);
        }}
        onFocus={() => setFocused(true)}
        onBlur={() => setFocused(false)}
        style={{
          width: "18px",
          height: "18px",
          minWidth: "18px",
          padding: 0,
          borderRadius: "9999px",
          display: "inline-flex",
          alignItems: "center",
          justifyContent: "center",
          fontSize: "0.7rem",
          fontWeight: 700,
          lineHeight: 1,
          background: isOpen ? "var(--accent-violet)" : "var(--surface-subtle)",
          color: isOpen ? "#ffffff" : "var(--text-secondary)",
          border: isOpen
            ? "1px solid var(--accent-violet-light)"
            : "1px solid var(--border-card)",
          boxShadow: "none",
          cursor: "pointer",
          transition: "all 0.15s ease",
        }}
      >
        ?
      </button>

      {isOpen && (
        <span
          id={tooltipId}
          role="tooltip"
          onClick={(e) => {
            e.preventDefault();
            e.stopPropagation();
          }}
          style={{
            position: "absolute",
            ...verticalStyle,
            ...horizontalStyle,
            zIndex: 1200,
            width: "260px",
            maxWidth: "75vw",
            padding: "0.65rem 0.8rem",
            borderRadius: "8px",
            background: "var(--surface-card)",
            border: "1px solid var(--border-card)",
            color: "var(--text-primary)",
            boxShadow: "0 8px 24px rgba(0, 0, 0, 0.25)",
            fontSize: "0.78rem",
            fontWeight: 400,
            lineHeight: 1.45,
            textAlign: "left",
            whiteSpace: "normal",
            pointerEvents: "auto",
          }}
        >
          {content}
        </span>
      )}
    </span>
  );
}
