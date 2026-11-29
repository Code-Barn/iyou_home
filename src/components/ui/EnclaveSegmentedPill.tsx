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

export interface EnclaveSegmentedPillOption<T extends string | number> {
  value: T;
  label: string;
  badge?: string | number;
  icon?: string;
}

export interface EnclaveSegmentedPillProps<T extends string | number> {
  options: readonly EnclaveSegmentedPillOption<T>[] | EnclaveSegmentedPillOption<T>[];
  value: T;
  onChange: (value: T) => void;
  size?: "sm" | "md";
  className?: string;
  darkMode?: boolean;
  disabled?: boolean;
  ariaLabel?: string;
}

/**
 * Custom high-contrast segmented pill track matching OMNI-ENCLAVE-UI-V1 §2.1.
 *
 * Binds directly to authoritative CSS variables (--pill-track-bg, --pill-active-bg,
 * --pill-active-fg) ensuring crisp legibility across both Daylight and Obsidian Slate modes,
 * banning washed-out platform default contrasts.
 */
export default function EnclaveSegmentedPill<T extends string | number>({
  options,
  value,
  onChange,
  size = "md",
  className = "",
  darkMode,
  disabled = false,
  ariaLabel,
}: EnclaveSegmentedPillProps<T>) {
  const isSmall = size === "sm";

  // Use explicit darkMode override if specified; otherwise defer to theme CSS variables.
  const trackBg = darkMode !== undefined ? (darkMode ? "#111827" : "#e2e8f0") : "var(--pill-track-bg, #111827)";
  const trackBorder = darkMode !== undefined ? (darkMode ? "#334155" : "#cbd5e1") : "var(--pill-track-border, #334155)";

  return (
    <div
      role="radiogroup"
      aria-label={ariaLabel}
      className={`enclave-segmented-track ${className}`}
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: "4px",
        padding: "3px",
        borderRadius: "9999px",
        background: trackBg,
        border: `1px solid ${trackBorder}`,
        boxShadow: "inset 0 1px 2px rgba(0, 0, 0, 0.1)",
        userSelect: "none",
        opacity: disabled ? 0.6 : 1,
        pointerEvents: disabled ? "none" : "auto",
      }}
    >
      {options.map((opt) => {
        const isSelected = opt.value === value;
        const activeBg = darkMode !== undefined
          ? (darkMode ? "#ffffff" : "#1e1b4b")
          : "var(--pill-active-bg, #ffffff)";
        const activeFg = darkMode !== undefined
          ? (darkMode ? "#0b0f19" : "#ffffff")
          : "var(--pill-active-fg, #0b0f19)";
        const inactiveFg = darkMode !== undefined
          ? (darkMode ? "#94a3b8" : "#475569")
          : "var(--pill-inactive-fg, #e2e8f0)";

        return (
          <button
            key={String(opt.value)}
            type="button"
            role="radio"
            aria-checked={isSelected}
            disabled={disabled}
            onClick={() => onChange(opt.value)}
            style={{
              display: "inline-flex",
              alignItems: "center",
              justifyContent: "center",
              gap: "6px",
              padding: isSmall ? "4px 10px" : "6px 14px",
              borderRadius: "9999px",
              border: "none",
              fontSize: isSmall ? "0.76rem" : "0.84rem",
              fontWeight: isSelected ? 700 : 500,
              cursor: disabled ? "not-allowed" : "pointer",
              transition: "all 0.15s ease",
              background: isSelected ? activeBg : "transparent",
              color: isSelected ? activeFg : inactiveFg,
              boxShadow: isSelected
                ? "0 1px 3px rgba(0, 0, 0, 0.2), 0 1px 2px rgba(0, 0, 0, 0.12)"
                : "none",
              whiteSpace: "nowrap",
            }}
          >
            {opt.icon && <span>{opt.icon}</span>}
            <span>{opt.label}</span>
            {opt.badge !== undefined && (
              <span
                style={{
                  fontSize: "0.7rem",
                  padding: "1px 6px",
                  borderRadius: "999px",
                  background: isSelected
                    ? "rgba(0, 0, 0, 0.15)"
                    : "rgba(255, 255, 255, 0.12)",
                  fontWeight: 600,
                }}
              >
                {opt.badge}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
