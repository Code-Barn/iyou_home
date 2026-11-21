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
 * Enforces crisp legibility across both Daylight and Obsidian Slate modes,
 * banning washed-out platform default contrasts.
 */
export default function EnclaveSegmentedPill<T extends string | number>({
  options,
  value,
  onChange,
  size = "md",
  className = "",
  darkMode = false,
  disabled = false,
  ariaLabel,
}: EnclaveSegmentedPillProps<T>) {
  const isSmall = size === "sm";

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
        background: darkMode ? "#111827" : "#e2e8f0",
        border: darkMode ? "1px solid #334155" : "1px solid #cbd5e1",
        boxShadow: "inset 0 1px 2px rgba(0, 0, 0, 0.05)",
        userSelect: "none",
        opacity: disabled ? 0.6 : 1,
        pointerEvents: disabled ? "none" : "auto",
      }}
    >
      {options.map((opt) => {
        const isSelected = opt.value === value;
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
              background: isSelected
                ? darkMode
                  ? "#ffffff"
                  : "#1e1b4b"
                : "transparent",
              color: isSelected
                ? darkMode
                  ? "#0b0f19"
                  : "#ffffff"
                : darkMode
                  ? "#94a3b8"
                  : "#475569",
              boxShadow: isSelected
                ? "0 1px 3px rgba(0, 0, 0, 0.15), 0 1px 2px rgba(0, 0, 0, 0.1)"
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
                    ? darkMode
                      ? "rgba(11, 15, 25, 0.15)"
                      : "rgba(255, 255, 255, 0.25)"
                    : darkMode
                      ? "rgba(255, 255, 255, 0.08)"
                      : "rgba(0, 0, 0, 0.08)",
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
