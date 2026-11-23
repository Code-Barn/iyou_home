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
import RevokeEscalationModal from "../components/pairing/RevokeEscalationModal";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

describe("RevokeEscalationModal (OMNI-ENCLAVE-SPEC-V1 §5.5.5)", () => {
  const sampleDevice = {
    device_id: "dev-uuid-1234",
    device_did: "did:key:z6MkuSampleDevice123",
    device_name: "Alice's Stolen iPhone",
    paired_at: 1763712000,
    last_seen_at: 1763715600,
    revoked_at: null,
  };

  beforeEach(() => {
    vi.clearAllMocks();
    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === "pair_revoke_device") return Promise.resolve(true);
      if (cmd === "revoke_all_sessions") return Promise.resolve(true);
      if (cmd === "rotate_primary_persona") return Promise.resolve(true);
      if (cmd === "broadcast_compromise_revocation") return Promise.resolve(5);
      return Promise.resolve(null);
    });
  });

  it("renders both retirement and compromise forks", () => {
    render(
      <RevokeEscalationModal
        device={sampleDevice}
        open={true}
        onClose={() => {}}
        onSuccess={() => {}}
      />
    );

    expect(screen.getByText(/Revoke Device: Alice's Stolen iPhone/i)).toBeInTheDocument();
    expect(screen.getByTestId("path-retirement-btn")).toBeInTheDocument();
    expect(screen.getByTestId("path-compromise-btn")).toBeInTheDocument();
  });

  it("executes Path 1 (Uncompromised Retirement) calling pair_revoke_device without escalation", async () => {
    const onSuccess = vi.fn();
    const onClose = vi.fn();

    render(
      <RevokeEscalationModal
        device={sampleDevice}
        open={true}
        onClose={onClose}
        onSuccess={onSuccess}
      />
    );

    fireEvent.click(screen.getByTestId("path-retirement-btn"));

    expect(screen.getByText(/Are you sure you want to retire/i)).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("confirm-retirement-btn"));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("pair_revoke_device", {
        deviceId: "dev-uuid-1234",
      });
      expect(mockInvoke).not.toHaveBeenCalledWith("revoke_all_sessions");
      expect(mockInvoke).not.toHaveBeenCalledWith("rotate_primary_persona");
      expect(mockInvoke).not.toHaveBeenCalledWith("broadcast_compromise_revocation", expect.anything());
      expect(onSuccess).toHaveBeenCalled();
      expect(onClose).toHaveBeenCalled();
    });
  });

  it("executes Path 2 (Compromise / Break-Glass) calling 4-step escalation protocol", async () => {
    const onSuccess = vi.fn();

    render(
      <RevokeEscalationModal
        device={sampleDevice}
        open={true}
        onClose={() => {}}
        onSuccess={onSuccess}
      />
    );

    fireEvent.click(screen.getByTestId("path-compromise-btn"));

    expect(screen.getByText(/Break-Glass Execution/i)).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("confirm-break-glass-btn"));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("pair_revoke_device", {
        deviceId: "dev-uuid-1234",
      });
      expect(mockInvoke).toHaveBeenCalledWith("revoke_all_sessions");
      expect(mockInvoke).toHaveBeenCalledWith("rotate_primary_persona");
      expect(mockInvoke).toHaveBeenCalledWith("broadcast_compromise_revocation", {
        compromisedDeviceDid: "did:key:z6MkuSampleDevice123",
      });
    });

    expect(await screen.findByTestId("break-glass-completed-banner")).toBeInTheDocument();
    expect(screen.getByText(/Root Seed Compromise Advisory/i)).toBeInTheDocument();
    expect(onSuccess).toHaveBeenCalled();
  });
});
