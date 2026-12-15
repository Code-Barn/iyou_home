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

import { render, screen, waitFor, act } from "@testing-library/react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import DevicePairing from "../components/DevicePairing";

const mockInvoke = vi.fn();
const mockListen = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: (...args: unknown[]) => mockListen(...args),
}));

type ListenHandler = (event: { payload: unknown }) => void;

describe("DevicePairing (sync mesh observability)", () => {
  const listeners: Record<string, ListenHandler> = {};
  const seenAt = 1763715600;
  const devices = [
    {
      device_id: "dev-seen-1",
      device_did: "did:key:z6MkuSeenDevice1",
      device_name: "Seen Phone",
      paired_at: 1763712000,
      last_seen_at: seenAt,
      revoked_at: null,
    },
    {
      device_id: "dev-never-2",
      device_did: "did:key:z6MkuNeverDevice2",
      device_name: "Never Phone",
      paired_at: 1763712000,
      last_seen_at: 0,
      revoked_at: null,
    },
  ];

  beforeEach(() => {
    vi.clearAllMocks();
    for (const key of Object.keys(listeners)) delete listeners[key];
    mockListen.mockImplementation((event: string, cb: ListenHandler) => {
      listeners[event] = cb;
      return Promise.resolve(vi.fn());
    });
    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === "pair_list_devices") return Promise.resolve(devices);
      if (cmd === "get_pairing_mesh_status") {
        return Promise.resolve({ state: "subscribed", relay: "wss://relay.iyou.me", error: null });
      }
      return Promise.resolve(null);
    });
  });

  it("shows the Sync Relay pill from get_pairing_mesh_status and updates on pair://mesh-status", async () => {
    render(<DevicePairing />);

    const pill = await screen.findByTestId("sync-relay-pill");
    await waitFor(() => expect(pill).toHaveTextContent(/Subscribed · relay\.iyou\.me/));
    expect(mockInvoke).toHaveBeenCalledWith("get_pairing_mesh_status");

    await waitFor(() => expect(listeners["pair://mesh-status"]).toBeDefined());
    act(() => {
      listeners["pair://mesh-status"]({
        payload: { state: "reconnecting", relay: "wss://relay.iyou.me", error: null },
      });
    });
    await waitFor(() => expect(screen.getByTestId("sync-relay-pill")).toHaveTextContent(/Reconnecting\.\.\./));
  });

  it("displays a typed pair://sync-delta success banner including re-index notices", async () => {
    render(<DevicePairing />);
    await screen.findByText("Seen Phone");

    await waitFor(() => expect(listeners["pair://sync-delta"]).toBeDefined());
    act(() => {
      listeners["pair://sync-delta"]({
        payload: {
          item_id: "delta-1",
          personas_imported: 1,
          contacts_imported: 2,
          success: true,
          reindexed: [{ profile_id: "mobile_burner", from_index: 2, to_index: 4 }],
          error: null,
        },
      });
    });

    const banner = await screen.findByTestId("sync-delta-banner");
    expect(banner).toHaveTextContent(/Mobile sync imported: 1 persona\(s\), 2 contact\(s\)/);
    expect(banner).toHaveTextContent(/index 2 -> 4/);
  });

  it("displays a pair://sync-delta ERR_ENCLAVE_LOCKED rejection banner", async () => {
    render(<DevicePairing />);
    await screen.findByText("Seen Phone");

    await waitFor(() => expect(listeners["pair://sync-delta"]).toBeDefined());
    act(() => {
      listeners["pair://sync-delta"]({
        payload: {
          item_id: "delta-locked",
          personas_imported: 0,
          contacts_imported: 0,
          success: false,
          reindexed: [],
          error: "ERR_ENCLAVE_LOCKED",
        },
      });
    });

    const banner = await screen.findByTestId("sync-delta-banner");
    expect(banner).toHaveTextContent(/ERR_ENCLAVE_LOCKED/);
    expect(banner).toHaveTextContent(/unlock iyou_home/i);
  });

  it("renders last_seen_at per device (formatted timestamp and Never)", async () => {
    render(<DevicePairing />);
    await screen.findByText("Seen Phone");

    const lastSeen = screen.getAllByTestId("device-last-seen");
    const texts = lastSeen.map((el) => el.textContent ?? "");
    expect(texts).toContain(new Date(seenAt * 1000).toLocaleString());
    expect(texts).toContain("Never");
    expect(screen.getByText(/Last Seen/)).toBeInTheDocument();
  });

  it("keeps the inbound Receive Mobile Sync (Offline QR / URI) panel visible with inbound/outbound labels", async () => {
    render(<DevicePairing />);
    await screen.findByText("Seen Phone");

    expect(screen.getByTestId("receive-mobile-sync-panel")).toBeInTheDocument();
    expect(screen.getByText(/Receive Mobile Sync \(Offline QR \/ URI\)/)).toBeInTheDocument();
    expect(screen.getByTestId("import-offline-delta-btn")).toBeInTheDocument();
    expect(screen.getAllByText(/Inbound \(Mobile → Desktop\)/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Outbound \(Desktop → Mobile\)/).length).toBeGreaterThan(0);
  });
});
