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

import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { sha256Hex } from "../../lib/appLock";

export interface PendingUnlockRequest {
  origin: string | null;
  action: string;
  pendingCount: number;
  nonce?: number;
}

interface AppLockOverlayProps {
  /** SHA-256 of the registered 6-digit PIN, or null when unset. */
  pinHash: string | null;
  /** Biometric enrollment marker or legacy PRF hash, or null when not enrolled. */
  prfHash: string | null;
  /** Configured inactivity auto-lock in minutes (0 = never). */
  autoLockMinutes: number;
  /** Anti-coercion lock mode: "biometric_only" | "passphrase_only" | "biometric_plus_passphrase". */
  lockMode?: "biometric_only" | "passphrase_only" | "biometric_plus_passphrase";
  /** Optional browser/bridge request currently waiting for unlock. */
  pendingUnlockRequest?: PendingUnlockRequest | null;
  /** Invoked when the user cancels pending locked requests. */
  onCancelPendingUnlock?: () => void;
  /** Invoked once the user authenticates successfully. */
  onUnlock: () => void;
}

function formatNativeBiometricError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  if (raw.includes("ERR_BIOMETRIC_CANCELLED")) {
    return "Touch ID / biometric verification was cancelled. Try again or use another unlock option.";
  }
  if (raw.includes("ERR_BIOMETRIC_NOT_ENROLLED") || raw.includes("LAErrorBiometryNotEnrolled")) {
    return "Touch ID is not enrolled on this Mac. Configure Touch ID in System Settings or unlock with PIN / Master Seed.";
  }
  if (raw.includes("ERR_BIOMETRIC_UNAVAILABLE")) {
    return "Biometric hardware is currently unavailable. Unlock with your PIN or Master Seed recovery below.";
  }
  if (raw.includes("ERR_BIOMETRIC_LOCKOUT")) {
    return "Touch ID is temporarily locked out. Unlock macOS with your login password, or use PIN / Master Seed below.";
  }
  return raw || "Biometric verification failed. Please try again.";
}

export default function AppLockOverlay({
  pinHash,
  prfHash,
  autoLockMinutes,
  lockMode = "biometric_only",
  pendingUnlockRequest = null,
  onCancelPendingUnlock,
  onUnlock,
}: AppLockOverlayProps) {
  const [pin, setPin] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [biometricBusy, setBiometricBusy] = useState(false);
  const [cancelBusy, setCancelBusy] = useState(false);
  const [biometricPassed2FA, setBiometricPassed2FA] = useState(false);
  const [showPinFallback, setShowPinFallback] = useState(false);

  // Non-bricking Master Seed recovery state
  const [seedInput, setSeedInput] = useState("");
  const [seedBusy, setSeedBusy] = useState(false);
  const [seedError, setSeedError] = useState<string | null>(null);

  const inputRef = useRef<HTMLInputElement>(null);
  const biometricBusyRef = useRef(false);
  const lastAutoTriggeredWakeRef = useRef<string | null>(null);

  const isPassphraseOnly = lockMode === "passphrase_only";
  const isTwoFactor = lockMode === "biometric_plus_passphrase";
  const isBiometricOnly = lockMode === "biometric_only";
  const hasPin = typeof pinHash === "string" && pinHash.length > 0;
  const biometricAvailable =
    !isPassphraseOnly && typeof prfHash === "string" && prfHash.length > 0;

  // Determine whether the 6-digit PIN form should be visible right now:
  // - passphrase_only: always show PIN form
  // - biometric_plus_passphrase: show PIN form only after Step 1 biometrics succeed (or if biometrics aren't enrolled)
  // - biometric_only: hide PIN form by default when biometrics are enrolled; reveal only if user clicks "Use PIN instead"
  const showPinForm =
    isPassphraseOnly ||
    (isTwoFactor && (biometricPassed2FA || !biometricAvailable)) ||
    (isBiometricOnly && (!biometricAvailable || showPinFallback));

  useEffect(() => {
    if (showPinForm) {
      inputRef.current?.focus();
    }
  }, [showPinForm, biometricPassed2FA]);

  const handleUnlock = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      if (isTwoFactor && !biometricPassed2FA) {
        setError("Biometric authentication required before PIN entry (2FA).");
        return;
      }
      if (pinHash) {
        const digest = await sha256Hex(pin);
        if (digest !== pinHash) {
          setPin("");
          setError("Incorrect PIN. Try again.");
          return;
        }
      }
      try {
        await invoke("enclave_unlock", {
          credential: pin,
        });
        onUnlock();
        return;
      } catch (backendErr: any) {
        setError(backendErr?.message ?? String(backendErr) ?? "Unlock failed");
      }
    } finally {
      setBusy(false);
    }
  };

  const handleBiometric = async () => {
    if (biometricBusy || biometricBusyRef.current || isPassphraseOnly) return;
    biometricBusyRef.current = true;
    setBiometricBusy(true);
    setError(null);
    try {
      if (!prfHash) {
        setError("Biometrics are not enrolled. Use your PIN or Master Seed recovery below.");
        return;
      }
      // Invoke native OS biometrics directly (macOS LocalAuthentication LAContext with
      // automatic macOS user-password failover). Never fall through to browser WebAuthn
      // PRF on native enrollments, which throws NotAllowedError in WKWebView `.app` bundles.
      const success = await invoke<boolean>("verify_biometric_auth", {
        reason: "Unlock iyou_home App Lock",
      });
      if (success) {
        if (isTwoFactor) {
          setBiometricPassed2FA(true);
          setError(null);
          return;
        }
        await invoke("enclave_unlock", {
          credential: null,
        });
        onUnlock();
        return;
      }
      setError("Biometric verification failed. Please try again.");
    } catch (err: unknown) {
      setError(formatNativeBiometricError(err));
    } finally {
      biometricBusyRef.current = false;
      setBiometricBusy(false);
    }
  };

  // Auto-trigger native biometrics at most once per `enclave://unlock-requested`
  // wake event when biometrics are available (strictly guarded against loops).
  useEffect(() => {
    if (!pendingUnlockRequest || pendingUnlockRequest.pendingCount <= 0) {
      lastAutoTriggeredWakeRef.current = null;
      return;
    }
    if (!biometricAvailable) return;
    if (isTwoFactor && biometricPassed2FA) return;
    const wakeKey =
      pendingUnlockRequest.nonce !== undefined
        ? `nonce:${pendingUnlockRequest.nonce}`
        : `req:${pendingUnlockRequest.origin ?? ""}:${pendingUnlockRequest.action}`;
    if (lastAutoTriggeredWakeRef.current === wakeKey) return;
    lastAutoTriggeredWakeRef.current = wakeKey;
    void handleBiometric();
  }, [pendingUnlockRequest, biometricAvailable, isTwoFactor, biometricPassed2FA]);

  const handleCancelPendingRequests = async () => {
    if (cancelBusy) return;
    setCancelBusy(true);
    try {
      await invoke("cancel_locked_waiters");
      onCancelPendingUnlock?.();
    } catch {
      onCancelPendingUnlock?.();
    } finally {
      setCancelBusy(false);
    }
  };

  const handleSeedRecovery = async (e: React.FormEvent) => {
    e.preventDefault();
    if (seedBusy || !seedInput.trim()) return;
    setSeedBusy(true);
    setSeedError(null);
    setError(null);
    try {
      await invoke("enclave_unlock_with_seed", {
        seedInput: seedInput.trim(),
      });
      setSeedInput("");
      onUnlock();
    } catch (err: unknown) {
      setSeedError(err instanceof Error ? err.message : String(err));
    } finally {
      setSeedBusy(false);
    }
  };

  return (
    <div
      className="app-lock-overlay"
      data-testid="app-lock-overlay"
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 9999,
        background:
          "linear-gradient(160deg, #0f172a 0%, #1e1b4b 55%, #312e81 100%)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: "2rem",
        fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
        color: "#e0e7ff",
      }}
    >
      <div
        style={{
          background: "rgba(255,255,255,0.05)",
          border: "1px solid rgba(199, 210, 254, 0.25)",
          borderRadius: "16px",
          padding: "2.25rem",
          maxWidth: "420px",
          width: "100%",
          textAlign: "center",
          backdropFilter: "blur(8px)",
        }}
      >
        <div
          style={{
            fontSize: "2.5rem",
            marginBottom: "0.5rem",
            color: "#c7d2fe",
          }}
        >
          {"\uD83D\uDD13"}
        </div>
        <h2 style={{ margin: "0 0 0.25rem 0", color: "#fff" }}>iyou_home is locked</h2>
        <p
          style={{
            fontSize: "0.85rem",
            color: "#a5b4fc",
            margin: "0 0 1.25rem 0",
          }}
        >
          {autoLockMinutes > 0
            ? `Auto-locks after ${autoLockMinutes} minute${autoLockMinutes === 1 ? "" : "s"} of inactivity.`
            : "Unlock to continue."}
        </p>

        {/* Contextual Banner when a satellite tab is waiting on unlock */}
        {pendingUnlockRequest && pendingUnlockRequest.pendingCount > 0 && (
          <div
            data-testid="unlock-request-banner"
            role="status"
            style={{
              marginBottom: "1.15rem",
              padding: "0.8rem 0.9rem",
              borderRadius: "10px",
              background:
                "linear-gradient(135deg, rgba(245, 158, 11, 0.18) 0%, rgba(139, 92, 246, 0.18) 100%)",
              border: "1px solid rgba(251, 191, 36, 0.45)",
              textAlign: "left",
              color: "#fef3c7",
              fontSize: "0.82rem",
              lineHeight: 1.45,
            }}
          >
            <div style={{ marginBottom: "0.55rem" }}>
              <strong style={{ color: "#fde68a" }}>
                {pendingUnlockRequest.origin?.trim() || "A connected app"}
              </strong>{" "}
              is waiting for you to unlock iyou_home to{" "}
              <strong style={{ color: "#fff" }}>{pendingUnlockRequest.action}</strong>
              {pendingUnlockRequest.pendingCount > 1 && (
                <span
                  style={{
                    marginLeft: "0.4rem",
                    fontSize: "0.72rem",
                    color: "#c7d2fe",
                  }}
                >
                  (+{pendingUnlockRequest.pendingCount - 1} more waiting)
                </span>
              )}
            </div>
            <button
              type="button"
              data-testid="cancel-unlock-request-btn"
              onClick={handleCancelPendingRequests}
              disabled={cancelBusy}
              style={{
                background: "rgba(15, 23, 42, 0.55)",
                border: "1px solid rgba(251, 191, 36, 0.45)",
                color: "#fde68a",
                borderRadius: "6px",
                padding: "0.3rem 0.65rem",
                fontSize: "0.75rem",
                fontWeight: 600,
                cursor: cancelBusy ? "not-allowed" : "pointer",
                opacity: cancelBusy ? 0.6 : 1,
              }}
            >
              {cancelBusy ? "Cancelling…" : "Cancel Request"}
            </button>
          </div>
        )}

        {/* Primary Biometric Action for biometric_only & Step 1 of biometric_plus_passphrase */}
        {biometricAvailable && (!isTwoFactor || !biometricPassed2FA) && (
          <div style={{ marginBottom: showPinForm ? "1rem" : "0.25rem" }}>
            {isTwoFactor && (
              <p
                data-testid="two-factor-step1-hint"
                style={{
                  fontSize: "0.8rem",
                  color: "#c7d2fe",
                  margin: "0 0 0.75rem 0",
                }}
              >
                Step 1 of 2: Verify with Touch ID / Biometrics first.
              </p>
            )}
            <button
              type="button"
              data-testid="biometric-unlock-btn"
              onClick={handleBiometric}
              disabled={biometricBusy}
              style={{
                width: "100%",
                background: "#6366f1",
                border: "none",
                color: "#fff",
                fontWeight: 700,
                padding: "0.8rem",
                borderRadius: "8px",
                cursor: biometricBusy ? "not-allowed" : "pointer",
                opacity: biometricBusy ? 0.65 : 1,
                fontSize: "0.95rem",
              }}
            >
              {biometricBusy ? "Verifying…" : "\uD83D\uDC64 Unlock with Touch ID / Biometrics"}
            </button>
          </div>
        )}

        {/* Step 2 badge when 2FA biometrics succeeded */}
        {isTwoFactor && biometricPassed2FA && (
          <div
            data-testid="two-factor-step2-badge"
            style={{
              marginBottom: "0.9rem",
              padding: "0.5rem 0.75rem",
              borderRadius: "8px",
              background: "rgba(16, 185, 129, 0.16)",
              border: "1px solid rgba(16, 185, 129, 0.45)",
              color: "#6ee7b7",
              fontSize: "0.82rem",
              fontWeight: 600,
            }}
          >
            {"\u2713"} Biometrics verified — Step 2 of 2: enter your 6-digit PIN
          </div>
        )}

        {/* 6-digit PIN Form (hidden by default in biometric_only when biometrics are enrolled) */}
        {showPinForm && (
          <form
            data-testid="pin-unlock-form"
            onSubmit={(e) => {
              e.preventDefault();
              handleUnlock();
            }}
          >
            <label
              style={{
                display: "block",
                fontSize: "0.78rem",
                color: "#a5b4fc",
                marginBottom: "0.35rem",
                textAlign: "left",
              }}
            >
              Enter your 6-digit PIN
            </label>
            <input
              ref={inputRef}
              type="password"
              inputMode="numeric"
              autoComplete="current-password"
              maxLength={6}
              value={pin}
              onChange={(e) => setPin(e.target.value.replace(/\D/g, ""))}
              placeholder="••••••"
              disabled={busy}
              style={{
                width: "100%",
                padding: "0.75rem",
                borderRadius: "8px",
                border: "1px solid #6366f1",
                background: "#0f172a",
                color: "#fff",
                textAlign: "center",
                fontSize: "1.5rem",
                letterSpacing: "0.5em",
                boxSizing: "border-box",
              }}
            />
            <button
              type="submit"
              disabled={busy || pin.length !== 6}
              style={{
                width: "100%",
                marginTop: "0.75rem",
                background: "#6366f1",
                color: "#fff",
                border: "none",
                fontWeight: 700,
                padding: "0.75rem",
                borderRadius: "8px",
                opacity: busy || pin.length !== 6 ? 0.5 : 1,
                cursor: busy || pin.length !== 6 ? "not-allowed" : "pointer",
              }}
            >
              {busy ? "Checking…" : "Unlock"}
            </button>
          </form>
        )}

        {/* Subtle PIN fallback toggle in biometric_only mode (only when a PIN is configured) */}
        {isBiometricOnly && biometricAvailable && hasPin && (
          <button
            type="button"
            data-testid="toggle-pin-fallback-btn"
            onClick={() => {
              setShowPinFallback((prev) => !prev);
              setError(null);
            }}
            style={{
              marginTop: "0.75rem",
              background: "transparent",
              border: "none",
              color: "#a5b4fc",
              fontSize: "0.82rem",
              textDecoration: "underline",
              cursor: "pointer",
              padding: "0.25rem 0.5rem",
            }}
          >
            {showPinFallback ? "Hide PIN input" : "Use PIN instead"}
          </button>
        )}

        {error && (
          <div
            data-testid="app-lock-error"
            role="alert"
            style={{
              marginTop: "1rem",
              background: "#fef2f2",
              border: "1px solid #fecaca",
              color: "#b91c1c",
              borderRadius: "8px",
              padding: "0.75rem 1rem",
              fontSize: "0.85rem",
            }}
          >
            {error}
          </div>
        )}

        {/* Non-bricking Master Seed Recovery Disclosure */}
        <details
          data-testid="seed-recovery-disclosure"
          style={{
            marginTop: "1.25rem",
            paddingTop: "0.85rem",
            borderTop: "1px solid rgba(199, 210, 254, 0.2)",
            textAlign: "left",
          }}
        >
          <summary
            style={{
              cursor: "pointer",
              fontSize: "0.8rem",
              color: "#a5b4fc",
              textAlign: "center",
              userSelect: "none",
            }}
          >
            Trouble unlocking? Recover with Master Seed
          </summary>
          <form onSubmit={handleSeedRecovery} style={{ marginTop: "0.75rem" }}>
            <label
              htmlFor="seed-recovery-input"
              style={{
                display: "block",
                fontSize: "0.76rem",
                color: "#c7d2fe",
                marginBottom: "0.35rem",
              }}
            >
              Enter your Base58 or 64-char hex Master Seed:
            </label>
            <input
              id="seed-recovery-input"
              type="password"
              data-testid="seed-recovery-input"
              value={seedInput}
              onChange={(e) => {
                setSeedInput(e.target.value);
                setSeedError(null);
              }}
              placeholder="Paste Master Seed…"
              disabled={seedBusy}
              style={{
                width: "100%",
                padding: "0.6rem 0.75rem",
                borderRadius: "8px",
                border: "1px solid rgba(199, 210, 254, 0.35)",
                background: "#0f172a",
                color: "#fff",
                fontFamily: "monospace",
                fontSize: "0.85rem",
                boxSizing: "border-box",
              }}
            />
            {seedError && (
              <div
                data-testid="seed-recovery-error"
                style={{
                  marginTop: "0.5rem",
                  background: "#fef2f2",
                  border: "1px solid #fecaca",
                  color: "#b91c1c",
                  borderRadius: "6px",
                  padding: "0.5rem 0.75rem",
                  fontSize: "0.8rem",
                }}
              >
                {seedError}
              </div>
            )}
            <button
              type="submit"
              data-testid="seed-recovery-submit"
              disabled={seedBusy || !seedInput.trim()}
              style={{
                width: "100%",
                marginTop: "0.6rem",
                background: "rgba(199, 210, 254, 0.14)",
                border: "1px solid rgba(199, 210, 254, 0.4)",
                color: "#e0e7ff",
                fontWeight: 600,
                padding: "0.6rem",
                borderRadius: "8px",
                fontSize: "0.82rem",
                cursor: seedBusy || !seedInput.trim() ? "not-allowed" : "pointer",
                opacity: seedBusy || !seedInput.trim() ? 0.55 : 1,
              }}
            >
              {seedBusy ? "Verifying Master Seed…" : "Unlock with Master Seed"}
            </button>
          </form>
        </details>
      </div>
    </div>
  );
}
