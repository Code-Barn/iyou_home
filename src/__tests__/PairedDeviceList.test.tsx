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
import PairedDeviceList, { PairedDeviceRecord } from "../components/pairing/PairedDeviceList";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

describe("PairedDeviceList (OMNI-ENCLAVE-SPEC-V1 §5.5)", () => {
  const devices: PairedDeviceRecord[] = [
    {
      device_id: "active-dev-1",
      device_did: "did:key:z6MkuActiveDevice1",
      device_name: "Active iPad",
      paired_at: 1763712000,
      last_seen_at: 1763715600,
      revoked_at: null,
      reauthorized_at: 1763714000,
    },
    {
      device_id: "revoked-dev-2",
      device_did: "did:key:z6MkuRevokedDevice2",
      device_name: "Old Stolen iPhone",
      paired_at: 1763000000,
      last_seen_at: 1763005000,
      revoked_at: 1763100000,
    },
  ];

  beforeEach(() => {
    vi.clearAllMocks();
    mockInvoke.mockResolvedValue(true);
  });

  it("renders active and revoked devices with badges and re-authorized timestamp", () => {
    render(<PairedDeviceList devices={devices} onChanged={() => {}} />);

    expect(screen.getByText("Active iPad")).toBeInTheDocument();
    expect(screen.getByText("Old Stolen iPhone")).toBeInTheDocument();
    expect(screen.getByText("Active")).toBeInTheDocument();
    expect(screen.getByText("Revoked")).toBeInTheDocument();
    expect(screen.getByText(/Re-authorized/i)).toBeInTheDocument();
  });

  it("opens RevokeEscalationModal when Revoke button is clicked on active device", () => {
    render(<PairedDeviceList devices={devices} onChanged={() => {}} />);

    const revokeBtn = screen.getByTestId("revoke-device-btn");
    fireEvent.click(revokeBtn);

    expect(screen.getByTestId("revoke-escalation-modal")).toBeInTheDocument();
    expect(screen.getByTestId("path-retirement-btn")).toBeInTheDocument();
    expect(screen.getByTestId("path-compromise-btn")).toBeInTheDocument();
  });

  it("uses inline two-step confirmation (no window.confirm) to invoke pair_remove_device", async () => {
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(false);
    const alertSpy = vi.spyOn(window, "alert").mockImplementation(() => {});
    const onChanged = vi.fn();

    render(<PairedDeviceList devices={devices} onChanged={onChanged} />);

    // Step 1: clicking Remove reveals Confirm Revoke / Cancel without calling window.confirm
    fireEvent.click(screen.getByTestId("remove-device-btn"));
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(mockInvoke).not.toHaveBeenCalled();

    const confirmBtn = screen.getByTestId("confirm-remove-device-btn");
    expect(screen.getByTestId("cancel-remove-device-btn")).toBeInTheDocument();

    // Step 2: clicking Confirm Revoke invokes pair_remove_device
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("pair_remove_device", {
        deviceId: "revoked-dev-2",
      });
      expect(onChanged).toHaveBeenCalled();
    });
    expect(alertSpy).not.toHaveBeenCalled();
  });

  it("displays an inline error banner instead of window.alert when pair_remove_device fails", async () => {
    const alertSpy = vi.spyOn(window, "alert").mockImplementation(() => {});
    mockInvoke.mockRejectedValueOnce(new Error("ERR_ENCLAVE_LOCKED"));

    render(<PairedDeviceList devices={devices} onChanged={vi.fn()} />);

    fireEvent.click(screen.getByTestId("remove-device-btn"));
    fireEvent.click(screen.getByTestId("confirm-remove-device-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("remove-device-error")).toHaveTextContent(/ERR_ENCLAVE_LOCKED/);
    });
    expect(alertSpy).not.toHaveBeenCalled();
  });
});
