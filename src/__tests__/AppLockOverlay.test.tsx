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

import { render, screen, fireEvent, waitFor, act } from "@testing-library/react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import AppLockOverlay from "../components/auth/AppLockOverlay";
import { sha256Hex } from "../lib/appLock";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

describe("AppLockOverlay lock modes, native biometrics & Master Seed recovery", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockInvoke.mockResolvedValue(true);
  });

  it("hides 6-digit PIN input by default in biometric_only mode and reveals it on 'Use PIN instead'", async () => {
    const pinHash = await sha256Hex("123456");
    const onUnlock = vi.fn();

    render(
      <AppLockOverlay
        pinHash={pinHash}
        prfHash="native_biometrics_enrolled"
        autoLockMinutes={15}
        lockMode="biometric_only"
        onUnlock={onUnlock}
      />,
    );

    expect(screen.getByTestId("biometric-unlock-btn")).toBeInTheDocument();
    expect(screen.queryByTestId("pin-unlock-form")).not.toBeInTheDocument();
    expect(screen.queryByPlaceholderText("••••••")).not.toBeInTheDocument();

    const toggleBtn = screen.getByTestId("toggle-pin-fallback-btn");
    expect(toggleBtn).toHaveTextContent("Use PIN instead");

    fireEvent.click(toggleBtn);
    expect(screen.getByTestId("pin-unlock-form")).toBeInTheDocument();
    expect(screen.getByPlaceholderText("••••••")).toBeInTheDocument();
  });

  it("surfaces clean native biometric error without falling through to WebAuthn NotAllowedError", async () => {
    const getSpy = vi.fn().mockRejectedValue(
      new DOMException("Blocked in WKWebView", "NotAllowedError"),
    );
    Object.defineProperty(globalThis.navigator, "credentials", {
      value: { get: getSpy, create: vi.fn() },
      configurable: true,
    });

    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === "verify_biometric_auth") {
        return Promise.reject(new Error("ERR_BIOMETRIC_UNAVAILABLE: Touch ID unavailable"));
      }
      return Promise.resolve(true);
    });

    const onUnlock = vi.fn();
    render(
      <AppLockOverlay
        pinHash={null}
        prfHash="native_biometrics_enrolled"
        autoLockMinutes={15}
        lockMode="biometric_only"
        onUnlock={onUnlock}
      />,
    );

    expect(screen.queryByTestId("toggle-pin-fallback-btn")).not.toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByTestId("biometric-unlock-btn"));
    });

    await waitFor(() => {
      const errBanner = screen.getByTestId("app-lock-error");
      expect(errBanner).toHaveTextContent(/Biometric hardware is currently unavailable/i);
      expect(errBanner).not.toHaveTextContent(/cancelled or timed out/i);
    });

    expect(getSpy).not.toHaveBeenCalled();
    expect(onUnlock).not.toHaveBeenCalled();
  });

  it("enforces two-step biometric_plus_passphrase unlock sequentially", async () => {
    const pin = "654321";
    const pinHash = await sha256Hex(pin);
    const onUnlock = vi.fn();

    render(
      <AppLockOverlay
        pinHash={pinHash}
        prfHash="native_biometrics_enrolled"
        autoLockMinutes={15}
        lockMode="biometric_plus_passphrase"
        onUnlock={onUnlock}
      />,
    );

    // Step 1: Biometrics shown, PIN hidden
    expect(screen.getByTestId("two-factor-step1-hint")).toBeInTheDocument();
    expect(screen.queryByTestId("pin-unlock-form")).not.toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByTestId("biometric-unlock-btn"));
    });

    // Step 2: PIN form revealed after biometrics succeed
    await waitFor(() => {
      expect(screen.getByTestId("two-factor-step2-badge")).toBeInTheDocument();
      expect(screen.getByTestId("pin-unlock-form")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByPlaceholderText("••••••"), {
      target: { value: pin },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Unlock" }));
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("enclave_unlock", {
        credential: pin,
      });
      expect(onUnlock).toHaveBeenCalledTimes(1);
    });
  });

  it("hides biometric button in passphrase_only mode", async () => {
    const pinHash = await sha256Hex("123456");

    render(
      <AppLockOverlay
        pinHash={pinHash}
        prfHash="native_biometrics_enrolled"
        autoLockMinutes={15}
        lockMode="passphrase_only"
        onUnlock={vi.fn()}
      />,
    );

    expect(screen.queryByTestId("biometric-unlock-btn")).not.toBeInTheDocument();
    expect(screen.getByTestId("pin-unlock-form")).toBeInTheDocument();
  });

  it("supports non-bricking Master Seed recovery via enclave_unlock_with_seed", async () => {
    const onUnlock = vi.fn();
    mockInvoke.mockImplementation((cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "enclave_unlock_with_seed") {
        if (args?.seedInput === "wrong-seed") {
          return Promise.reject(new Error("Recovery seed does not match this enclave's Master Seed"));
        }
        return Promise.resolve(undefined);
      }
      return Promise.resolve(true);
    });

    render(
      <AppLockOverlay
        pinHash={null}
        prfHash="native_biometrics_enrolled"
        autoLockMinutes={15}
        lockMode="biometric_only"
        onUnlock={onUnlock}
      />,
    );

    expect(screen.getByTestId("seed-recovery-disclosure")).toBeInTheDocument();

    const seedInput = screen.getByTestId("seed-recovery-input");
    const submitBtn = screen.getByTestId("seed-recovery-submit");

    // Wrong seed surfaces inline error
    fireEvent.change(seedInput, { target: { value: "wrong-seed" } });
    await act(async () => {
      fireEvent.click(submitBtn);
    });

    await waitFor(() => {
      expect(screen.getByTestId("seed-recovery-error")).toHaveTextContent(/does not match/i);
      expect(onUnlock).not.toHaveBeenCalled();
    });

    // Valid seed unlocks enclave
    fireEvent.change(seedInput, { target: { value: "valid-base58-master-seed" } });
    await act(async () => {
      fireEvent.click(submitBtn);
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("enclave_unlock_with_seed", {
        seedInput: "valid-base58-master-seed",
      });
      expect(onUnlock).toHaveBeenCalledTimes(1);
    });
  });

  it("renders contextual unlock banner when a satellite request is waiting and cancels via cancel_locked_waiters", async () => {
    const onCancelPendingUnlock = vi.fn();
    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === "cancel_locked_waiters") return Promise.resolve(1);
      return Promise.resolve(true);
    });

    render(
      <AppLockOverlay
        pinHash={null}
        prfHash={null}
        autoLockMinutes={15}
        lockMode="passphrase_only"
        pendingUnlockRequest={{
          origin: "https://wun.iyou.me",
          action: "switch persona",
          pendingCount: 2,
          nonce: 1,
        }}
        onCancelPendingUnlock={onCancelPendingUnlock}
        onUnlock={vi.fn()}
      />,
    );

    const banner = screen.getByTestId("unlock-request-banner");
    expect(banner).toHaveTextContent(
      /https:\/\/wun\.iyou\.me is waiting for you to unlock iyou_home to switch persona/i,
    );
    expect(banner).toHaveTextContent(/\+1 more waiting/i);

    await act(async () => {
      fireEvent.click(screen.getByTestId("cancel-unlock-request-btn"));
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("cancel_locked_waiters");
      expect(onCancelPendingUnlock).toHaveBeenCalledTimes(1);
    });
  });

  it("auto-triggers native biometrics at most once per wake event without looping on cancel", async () => {
    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === "verify_biometric_auth") {
        return Promise.reject(new Error("ERR_BIOMETRIC_CANCELLED: User cancelled"));
      }
      return Promise.resolve(true);
    });

    const { rerender } = render(
      <AppLockOverlay
        pinHash={null}
        prfHash="native_biometrics_enrolled"
        autoLockMinutes={15}
        lockMode="biometric_only"
        pendingUnlockRequest={{
          origin: "https://wun.iyou.me",
          action: "sign event",
          pendingCount: 1,
          nonce: 1,
        }}
        onUnlock={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("app-lock-error")).toHaveTextContent(/cancelled/i);
    });
    expect(mockInvoke).toHaveBeenCalledWith("verify_biometric_auth", {
      reason: "Unlock iyou_home App Lock",
    });
    expect(
      mockInvoke.mock.calls.filter(([cmd]) => cmd === "verify_biometric_auth"),
    ).toHaveLength(1);

    // Re-rendering with the same wake nonce MUST NOT re-trigger biometrics
    rerender(
      <AppLockOverlay
        pinHash={null}
        prfHash="native_biometrics_enrolled"
        autoLockMinutes={15}
        lockMode="biometric_only"
        pendingUnlockRequest={{
          origin: "https://wun.iyou.me",
          action: "sign event",
          pendingCount: 1,
          nonce: 1,
        }}
        onUnlock={vi.fn()}
      />,
    );

    expect(
      mockInvoke.mock.calls.filter(([cmd]) => cmd === "verify_biometric_auth"),
    ).toHaveLength(1);

    // A brand new wake event (nonce: 2) triggers biometrics once more
    rerender(
      <AppLockOverlay
        pinHash={null}
        prfHash="native_biometrics_enrolled"
        autoLockMinutes={15}
        lockMode="biometric_only"
        pendingUnlockRequest={{
          origin: "https://poly.iyou.me",
          action: "sign governance ballot",
          pendingCount: 1,
          nonce: 2,
        }}
        onUnlock={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(
        mockInvoke.mock.calls.filter(([cmd]) => cmd === "verify_biometric_auth"),
      ).toHaveLength(2);
    });
  });
});
