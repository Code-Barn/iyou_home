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
import DisclosureModal from "../components/enclave/DisclosureModal";
import GlobalStatusBar from "../components/GlobalStatusBar";
import ProjectZero from "../components/enclave/ProjectZero";
import { Profile, PeerContact } from "../lib/types";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

describe("Lock Posture, Disclosure L0 Guard & QR Integration", () => {
  const mockProfiles: Profile[] = [
    {
      profile_id: "root-anchor-p0",
      profile_name: "Master Root Anchor L0",
      did: "did:key:z6MkuRoot0000000000000000000000000000000000000",
      derivation_index: 0,
      level: 0,
      is_system_reserved: true,
      nostr_pubkey_hex: "root_nostr_pubkey_0000",
    },
    {
      profile_id: "personal-p1",
      profile_name: "Personal Persona L1",
      did: "did:key:z6MkuPersonal1111111111111111111111111111111111",
      derivation_index: 1,
      level: 1,
      is_system_reserved: false,
      nostr_pubkey_hex: "personal_nostr_pubkey_1111",
    },
    {
      profile_id: "alias-p2",
      profile_name: "Secondary Alias L2",
      did: "did:key:z6MkuAlias2222222222222222222222222222222222222",
      derivation_index: 2,
      level: 2,
      is_system_reserved: false,
      nostr_pubkey_hex: "alias_nostr_pubkey_2222",
    },
  ];

  const mockContacts: PeerContact[] = [
    {
      peer_id: "did:key:z6MkuPeerContact9999",
      display_name: "Trusted Peer",
      trust_level: "Level1",
      disclosed_aliases: [],
      created_at: 1000,
      updated_at: 1000,
    },
  ];

  beforeEach(() => {
    vi.clearAllMocks();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "get_enclave_status") {
        return { locked: false, active_profile: "personal-p1" };
      }
      if (cmd === "get_profiles" || cmd === "list_profiles") return mockProfiles;
      if (cmd === "get_contacts" || cmd === "list_contacts") return mockContacts;
      if (cmd === "get_credentials" || cmd === "list_credentials") return [];
      if (cmd === "pair_list_devices") return [];
      if (cmd === "render_qr_code") return "data:image/png;base64,mockqr";
      return null;
    });
  });

  describe("DisclosureModal Level 0 Anti-Exposure Guard", () => {
    it("excludes Level 0 Master Root Anchor from signing profile select and alias checklist", async () => {
      render(
        <DisclosureModal
          isOpen={true}
          onClose={vi.fn()}
          profiles={mockProfiles}
          contacts={mockContacts}
          onRefresh={vi.fn()}
        />
      );

      // Level 0 Master Root Anchor must NEVER appear in the signing dropdown options
      const profileSelect = screen.getAllByRole("combobox")[0];
      const optionTexts = Array.from(profileSelect.querySelectorAll("option")).map(
        (o) => o.textContent
      );
      expect(optionTexts.some((t) => t?.includes("Master Root Anchor"))).toBe(false);
      expect(optionTexts.some((t) => t?.includes("Personal Persona L1"))).toBe(true);
      expect(optionTexts.some((t) => t?.includes("Secondary Alias L2"))).toBe(true);

      // Level 0 Master Root Anchor must NEVER appear in the alias disclosure checklist
      expect(screen.queryByText(/Master Root Anchor L0/)).not.toBeInTheDocument();
      expect(screen.queryByText(/root_nostr_pubkey_0000/)).not.toBeInTheDocument();
    });
  });

  describe("GlobalStatusBar Lock State Machine & Interactivity", () => {
    it("shows unlocked posture and triggers onLock when lock button is clicked", async () => {
      const onLock = vi.fn();
      render(
        <GlobalStatusBar
          onNavigateEnclave={vi.fn()}
          activeProfile={mockProfiles[1]}
          simpleMode={false}
          isLocked={false}
          onLock={onLock}
        />
      );

      // Click the lock action button
      const lockButton = screen.getByRole("button", { name: /🔒 Lock$/i });
      fireEvent.click(lockButton);

      await waitFor(() => {
        expect(onLock).toHaveBeenCalledTimes(1);
      });
    });

    it("shows locked posture badge and triggers onUnlockRequest when clicked in Simple Mode", () => {
      const onUnlockRequest = vi.fn();
      render(
        <GlobalStatusBar
          onNavigateEnclave={vi.fn()}
          activeProfile={mockProfiles[1]}
          simpleMode={true}
          isLocked={true}
          onUnlockRequest={onUnlockRequest}
        />
      );

      const lockedBadge = screen.getByTestId("enclave-locked-pill");
      expect(lockedBadge).toHaveTextContent("🔒 Safe Locked · Unlock");

      fireEvent.click(lockedBadge);
      expect(onUnlockRequest).toHaveBeenCalledTimes(1);
    });

    it("shows locked posture badge with Enclave Locked in Tech Mode", () => {
      render(
        <GlobalStatusBar
          onNavigateEnclave={vi.fn()}
          activeProfile={mockProfiles[1]}
          simpleMode={false}
          isLocked={true}
        />
      );

      const lockedBadge = screen.getByTestId("enclave-locked-pill");
      expect(lockedBadge).toHaveTextContent("🔒 Enclave Locked · Unlock");
    });
  });

  describe("ProjectZero Fail-Closed on Lock Posture", () => {
    it("renders Scan QR and My Contact QR action triggers in ProjectZero", async () => {
      render(<ProjectZero isLocked={false} />);

      expect(screen.getByRole("button", { name: /📷 Scan QR/i })).toBeInTheDocument();
      expect(screen.getByRole("button", { name: /🪪 My Contact QR/i })).toBeInTheDocument();
    });

    it("opens and closes My Contact QR modal when clicking trigger button", async () => {
      render(<ProjectZero isLocked={false} />);

      const myQrBtn = screen.getByRole("button", { name: /🪪 My Contact QR/i });
      fireEvent.click(myQrBtn);

      expect(await screen.findByTestId("my-contact-qr-modal")).toBeInTheDocument();

      const closeBtn = screen.getByRole("button", { name: /Close/i });
      fireEvent.click(closeBtn);

      await waitFor(() => {
        expect(screen.queryByTestId("my-contact-qr-modal")).not.toBeInTheDocument();
      });
    });

    it("opens and closes Scan QR modal when clicking trigger button", async () => {
      render(<ProjectZero isLocked={false} />);

      const scanQrBtn = screen.getByRole("button", { name: /📷 Scan QR/i });
      fireEvent.click(scanQrBtn);

      expect(await screen.findByTestId("scan-qr-modal")).toBeInTheDocument();
    });

    it("fails closed and dismisses open modals immediately if isLocked becomes true", async () => {
      const { rerender } = render(<ProjectZero isLocked={false} />);

      // Open My Contact QR Modal
      fireEvent.click(screen.getByRole("button", { name: /🪪 My Contact QR/i }));
      expect(await screen.findByTestId("my-contact-qr-modal")).toBeInTheDocument();

      // Transition to locked posture
      rerender(<ProjectZero isLocked={true} />);

      // Modal must be automatically dismissed fail-closed
      await waitFor(() => {
        expect(screen.queryByTestId("my-contact-qr-modal")).not.toBeInTheDocument();
      });
    });
  });
});
