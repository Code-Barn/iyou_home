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

import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import RootCustodyWarningGate from "../components/pairing/RootCustodyWarningGate";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

describe("RootCustodyWarningGate (OMNI-ENCLAVE-SPEC-V1 §5.5.1)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockInvoke.mockResolvedValue(true);
  });

  it("renders scope distinctions contrasting full companion vs dependent leaf vs OOB auth", () => {
    render(<RootCustodyWarningGate open={true} onProceed={() => {}} onCancel={() => {}} />);

    expect(screen.getByText(/Sovereign Root Custody Warning/i)).toBeInTheDocument();
    expect(screen.getByText(/Full Companion Pairing \(PairingManifestV2\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Dependent Leaf Provisioning \(RFC-005\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Out-of-Band Auth Verification \(iyouauth:\/\/sign\)/i)).toBeInTheDocument();
  });

  it("disables Proceed button until mandatory acknowledgment checkbox is checked", () => {
    render(<RootCustodyWarningGate open={true} onProceed={() => {}} onCancel={() => {}} />);

    const proceedBtn = screen.getByTestId("confirm-pairing-proceed-btn");
    expect(proceedBtn).toBeDisabled();

    const checkbox = screen.getByTestId("custody-ack-checkbox");
    fireEvent.click(checkbox);

    expect(proceedBtn).toBeEnabled();
  });

  it("verifies fresh credentials via verify_fresh_credentials before proceeding", async () => {
    const onProceed = vi.fn();
    render(<RootCustodyWarningGate open={true} onProceed={onProceed} onCancel={() => {}} />);

    const checkbox = screen.getByTestId("custody-ack-checkbox");
    fireEvent.click(checkbox);

    const input = screen.getByTestId("fresh-credential-input");
    fireEvent.change(input, { target: { value: "123456" } });

    const proceedBtn = screen.getByTestId("confirm-pairing-proceed-btn");
    fireEvent.click(proceedBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("verify_fresh_credentials", {
        credential: "123456",
        biometricVerified: false,
      });
      expect(onProceed).toHaveBeenCalled();
    });
  });

  it("supports biometric verification button", async () => {
    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd.includes("verify_biometric_auth")) return Promise.resolve(true);
      if (cmd === "verify_fresh_credentials") return Promise.resolve(true);
      return Promise.resolve(true);
    });

    const onProceed = vi.fn();
    render(<RootCustodyWarningGate open={true} onProceed={onProceed} onCancel={() => {}} />);

    const bioBtn = screen.getByTestId("verify-biometric-btn");
    fireEvent.click(bioBtn);

    await waitFor(() => {
      expect(screen.getByText(/✓ Biometric Verified/i)).toBeInTheDocument();
    });

    const checkbox = screen.getByTestId("custody-ack-checkbox");
    fireEvent.click(checkbox);

    const proceedBtn = screen.getByTestId("confirm-pairing-proceed-btn");
    fireEvent.click(proceedBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("verify_fresh_credentials", {
        credential: null,
        biometricVerified: true,
      });
      expect(onProceed).toHaveBeenCalled();
    });
  });
});
