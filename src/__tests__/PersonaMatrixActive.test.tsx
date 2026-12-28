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
import { vi, describe, it, expect, beforeEach } from "vitest";
import PersonaMatrix from "../components/enclave/PersonaMatrix";
import type { Profile } from "../lib/types";

const mockProfiles: Profile[] = [
  {
    profile_id: "anchor",
    profile_name: "Anchor Root",
    derivation_index: 0,
    did: "did:key:z6MkAnchor00000000000000000000000000",
    level: 0,
    is_system_reserved: true,
  },
  {
    profile_id: "primary",
    profile_name: "Primary Persona",
    derivation_index: 1,
    did: "did:key:z6MkPrimary11111111111111111111111111",
    level: 1,
    is_system_reserved: false,
  },
  {
    profile_id: "burner_one",
    profile_name: "Burner One",
    derivation_index: 2,
    did: "did:key:z6MkBurner22222222222222222222222222",
    level: 2,
    is_system_reserved: false,
  },
  {
    profile_id: "burner_two",
    profile_name: "Burner Two",
    derivation_index: 3,
    did: "did:key:z6MkBurner33333333333333333333333333",
    level: 2,
    is_system_reserved: false,
  },
];

const mockOpenExternalUrl = vi.hoisted(() => vi.fn().mockResolvedValue(undefined));

const mockInvoke = vi.hoisted(() =>
  vi.fn((cmd: string, _args?: Record<string, unknown>) => {
    switch (cmd) {
      case "list_roles":
        return Promise.resolve([]);
      case "list_businesses":
        return Promise.resolve([]);
      case "set_active_profile":
        return Promise.resolve();
      case "reconcile_profile_handles":
        return Promise.resolve({ checked: 2, updated: 1, cleared: 0, updated_profiles: [] });
      default:
        return Promise.resolve();
    }
  }),
);

vi.mock("@tauri-apps/api/core", () => ({
  invoke: mockInvoke,
}));

vi.mock("@tauri-apps/plugin-clipboard-manager", () => ({
  writeText: vi.fn().mockResolvedValue(undefined),
}));

vi.mock("../lib/externalLauncher", () => ({
  openExternalUrl: mockOpenExternalUrl,
}));

describe("PersonaMatrix - Active Persona Visual Clarity", () => {
  beforeEach(() => {
    mockInvoke.mockClear();
    mockOpenExternalUrl.mockClear();
  });

  it("renders active card with glowing border ring-2 ring-emerald-500 and ACTIVE IDENTITY badge", async () => {
    const onRefresh = vi.fn();
    // Primary is active
    render(
      <PersonaMatrix
        profiles={mockProfiles}
        activeDid="did:key:z6MkPrimary11111111111111111111111111"
        onRefresh={onRefresh}
      />,
    );

    // Primary card should have active identity pill badge
    const activeBadge = screen.getByText("ACTIVE IDENTITY");
    expect(activeBadge).toBeInTheDocument();
    expect(activeBadge).toHaveClass("active-identity-pill");

    // The primary persona card container should have the glowing border classes
    const primaryCard = activeBadge.closest(".persona-card");
    expect(primaryCard).toBeInTheDocument();
    expect(primaryCard).toHaveClass("ring-2");
    expect(primaryCard).toHaveClass("ring-emerald-500");

    // Inactive burner cards must have distinct 'Set as Active' buttons
    const setAsActiveBtns = screen.getAllByRole("button", { name: "Set as Active" });
    expect(setAsActiveBtns.length).toBe(2); // burner_one and burner_two
  });

  it("highlights active burner persona with ring-2 ring-emerald-500 and ACTIVE IDENTITY badge", async () => {
    const onRefresh = vi.fn();
    // Burner one is active
    render(
      <PersonaMatrix
        profiles={mockProfiles}
        activeDid="did:key:z6MkBurner22222222222222222222222222"
        onRefresh={onRefresh}
      />,
    );

    // Active identity badge on Burner One
    const activeBadge = screen.getByText("ACTIVE IDENTITY");
    expect(activeBadge).toBeInTheDocument();

    const activeCard = activeBadge.closest(".persona-card");
    expect(activeCard).toBeInTheDocument();
    expect(activeCard).toHaveClass("ring-2");
    expect(activeCard).toHaveClass("ring-emerald-500");

    // Primary and burner_two should have 'Set as Active' buttons
    const setAsActiveBtns = screen.getAllByRole("button", { name: "Set as Active" });
    expect(setAsActiveBtns.length).toBe(2); // primary and burner_two
  });

  it("calls set_active_profile when Set as Active is clicked on an inactive persona", async () => {
    const onRefresh = vi.fn();
    const onSetActive = vi.fn();

    render(
      <PersonaMatrix
        profiles={mockProfiles}
        activeDid="did:key:z6MkPrimary11111111111111111111111111"
        onRefresh={onRefresh}
        onSetActiveProfile={onSetActive}
      />,
    );

    const setAsActiveBtns = screen.getAllByRole("button", { name: "Set as Active" });
    // Click Set as Active on the first inactive burner
    await act(async () => {
      fireEvent.click(setAsActiveBtns[0]);
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("set_active_profile", {
        profileId: "burner_one",
      });
      expect(onSetActive).toHaveBeenCalledWith(
        expect.objectContaining({ profile_id: "burner_one" }),
      );
    });
  });

  it("renders read-only @handle/nip05 or Unclaimed state, routes claims to iyou_link, blocks local handle edits, and keeps Level 0 air-gapped", async () => {
    const onRefresh = vi.fn();
    const onSetActive = vi.fn();
    const profilesWithHandle: Profile[] = [
      mockProfiles[0],
      {
        ...mockProfiles[1],
        handle: "dcbyers13",
        nip05: "dcbyers13@iyou.me",
      },
      mockProfiles[2],
    ];

    render(
      <PersonaMatrix
        profiles={profilesWithHandle}
        activeDid="did:key:z6MkPrimary11111111111111111111111111"
        onRefresh={onRefresh}
        onSetActiveProfile={onSetActive}
      />,
    );

    // L1 displays existing @handle and nip05 badges read-only
    expect(screen.getByTestId("persona-handle-badge-primary")).toHaveTextContent("@dcbyers13");
    expect(screen.getByTestId("persona-nip05-badge-primary")).toHaveTextContent("dcbyers13@iyou.me");
    expect(screen.queryByTestId("persona-handle-unclaimed-primary")).not.toBeInTheDocument();

    // Unclaimed L2 displays explicit "Unclaimed" badge
    expect(screen.getByTestId("persona-handle-unclaimed-burner_one")).toHaveTextContent("Unclaimed");
    expect(screen.queryByTestId("persona-handle-badge-burner_one")).not.toBeInTheDocument();

    // Free-form local handle editors must NOT exist (preventing local handle forgery)
    expect(screen.queryByTestId("edit-handle-btn-primary")).not.toBeInTheDocument();
    expect(screen.queryByTestId("edit-handle-btn-burner_one")).not.toBeInTheDocument();
    expect(screen.queryByTestId("handle-input-primary")).not.toBeInTheDocument();
    expect(screen.queryByTestId("handle-input-burner_one")).not.toBeInTheDocument();
    expect(screen.queryByText("Set @Handle")).not.toBeInTheDocument();
    expect(screen.queryByText("Edit @Handle")).not.toBeInTheDocument();

    // Level 0 Anchor must NEVER show handle badges, Unclaimed, or claim actions
    expect(screen.queryByTestId("persona-handle-badge-anchor")).not.toBeInTheDocument();
    expect(screen.queryByTestId("persona-handle-unclaimed-anchor")).not.toBeInTheDocument();
    expect(screen.queryByTestId("claim-handle-link-btn-anchor")).not.toBeInTheDocument();

    // Claim / Manage on iyou_link opens https://link.iyou.me/manager via externalLauncher
    const claimBtn = screen.getByTestId("claim-handle-link-btn-burner_one");
    expect(claimBtn).toHaveTextContent("Claim / Manage on iyou_link ↗");
    await act(async () => {
      fireEvent.click(claimBtn);
    });
    expect(mockOpenExternalUrl).toHaveBeenCalledWith("https://link.iyou.me/manager");
    expect(mockInvoke).not.toHaveBeenCalledWith("set_profile_metadata", expect.anything());
  });

  it("renders [N] collision handles with DNS-safe nip05 and invokes reconcile_profile_handles on Sync from iyou_link (including cleared handles)", async () => {
    const onRefresh = vi.fn();
    const onSetActive = vi.fn();
    const profilesWithCollision: Profile[] = [
      mockProfiles[0],
      {
        ...mockProfiles[1],
        handle: "dcbyers13[1]",
        nip05: "dcbyers13_1@iyou.me",
      },
      mockProfiles[2],
    ];

    render(
      <PersonaMatrix
        profiles={profilesWithCollision}
        activeDid="did:key:z6MkPrimary11111111111111111111111111"
        onRefresh={onRefresh}
        onSetActiveProfile={onSetActive}
      />,
    );

    // L1 displays [N] handle and DNS-safe nip05
    expect(screen.getByTestId("persona-handle-badge-primary")).toHaveTextContent("@dcbyers13[1]");
    expect(screen.getByTestId("persona-nip05-badge-primary")).toHaveTextContent("dcbyers13_1@iyou.me");

    // Sync from iyou_link button appears only on non-L0 profiles (primary + burner_one = 2)
    const syncBtns = screen.getAllByTestId("sync-handle-registrar-btn");
    expect(syncBtns.length).toBe(2);

    await act(async () => {
      fireEvent.click(syncBtns[0]);
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("reconcile_profile_handles");
    });
    expect(await screen.findByText(/Synced 1 handle from iyou_link/i)).toBeInTheDocument();
    expect(onRefresh).toHaveBeenCalled();

    // When authoritative 404 clears an unverified handle, report the clear clearly
    mockInvoke.mockImplementationOnce(() =>
      Promise.resolve({ checked: 2, updated: 1, cleared: 1, updated_profiles: [] }),
    );
    await act(async () => {
      fireEvent.click(syncBtns[1]);
    });
    expect(
      await screen.findByText(/Cleared 1 unverified handle not claimed on iyou_link/i),
    ).toBeInTheDocument();
  });
});
