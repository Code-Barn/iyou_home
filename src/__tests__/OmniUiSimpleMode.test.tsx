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
import GlobalStatusBar from "../components/GlobalStatusBar";
import ProjectZero from "../components/enclave/ProjectZero";
import PersonaMatrix from "../components/enclave/PersonaMatrix";
import ContactList from "../components/enclave/ContactList";
import DevicePairing from "../components/DevicePairing";
import KeysManager from "../components/KeysManager";
import ServiceSwitchPanel from "../components/ServiceSwitchPanel";
import { SimpleModeContext } from "../context/SimpleModeContext";
import { Profile, PeerContact, DEFAULT_USER_PREFERENCES } from "../lib/types";

// Mock Tauri invoke
vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(async (cmd: string) => {
    if (cmd === "pair_list_devices") return [];
    if (cmd === "get_profiles" || cmd === "list_profiles") return [];
    if (cmd === "get_active_profile") return null;
    if (cmd === "get_active_did") return "did:key:z6MkuRoot";
    if (cmd === "get_user_preferences") return null;
    if (cmd === "save_user_preferences") return {};
    if (cmd === "list_all_sessions") return [];
    if (cmd === "list_dependents" || cmd === "dep_list_dependents") return [];
    if (cmd === "get_update_policy") return "manual";
    if (cmd === "get_update_preferences") return { policy: "manual", release_channel: "stable" };
    if (cmd === "get_auto_start_settings") return { Blossom: true, Nostr: true, Chat: true };
    if (cmd === "get_service_statuses") return { SigBridge: "running", Blossom: "stopped", Nostr: "stopped", Chat: "stopped" };
    if (cmd === "get_sync_status") return { last_synced_at: 0, local_notes_count: 0, local_blobs_count: 0 };
    if (cmd === "get_tls_status") return null;
    if (cmd === "admin_probe") return { authorized: false };
    if (cmd === "blossom_list_blobs") return [];
    if (cmd === "list_invitations") return [];
    return null;
  }),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

vi.mock("@tauri-apps/plugin-clipboard-manager", () => ({
  writeText: vi.fn(),
}));

const mockProfiles: Profile[] = [
  {
    profile_id: "p0",
    profile_name: "Root Anchor",
    did: "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
    derivation_index: 0,
    level: 0,
    is_system_reserved: true,
    nostr_pubkey_hex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  },
  {
    profile_id: "p1",
    profile_name: "Personal Main",
    did: "did:key:z6MkuVNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktHAAAA",
    derivation_index: 1,
    level: 1,
    is_system_reserved: false,
    nostr_pubkey_hex: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
  },
  {
    profile_id: "p2",
    profile_name: "Research Anon",
    did: "did:key:z6MkxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktHAAAA1234",
    derivation_index: 2,
    level: 2,
    is_system_reserved: false,
    nostr_pubkey_hex: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
  },
];

const mockContacts: PeerContact[] = [
  {
    peer_id: "did:key:z6MkjContact1234567890abcdef1234567890abcdef",
    display_name: "Alice Partner",
    trust_level: "level0_5",
    disclosed_aliases: ["alias1"],
    created_at: 1700000000,
    updated_at: 1700000000,
  },
];

describe("OMNI-ENCLAVE-UI-V1 and Simple Mode Audit Tests", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    document.documentElement.className = "";
    document.documentElement.removeAttribute("data-theme");
    document.body.className = "";
    document.body.removeAttribute("data-theme");
  });

  describe("GlobalStatusBar Enhancements", () => {
    it("renders dynamic app version and Triskelion logo", async () => {
      render(
        <GlobalStatusBar
          onNavigateEnclave={vi.fn()}
          activeProfile={mockProfiles[1]}
          theme="obsidian"
          onThemeToggle={vi.fn()}
        />
      );

      // Check version pill has clean v{version} without redundant status text
      await waitFor(() => {
        expect(screen.getByText("v0.2.4")).toBeInTheDocument();
      });

      // Verify adjacent .status-pill still displays Enclave Active posture
      expect(screen.getByText(/Enclave Active/)).toBeInTheDocument();

      // Check Triskelion logo
      const icon = screen.getByAltText("iyou Triskelion Logo");
      expect(icon).toBeInTheDocument();
      expect(icon).toHaveAttribute("src", "/src/assets/app-icon.png");

      // Check lowercase wordmark
      expect(screen.getByText("iyou_home")).toBeInTheDocument();
    });

    it("renders compact persona pill in Tech Mode with persona-did and without wrapping", () => {
      render(
        <GlobalStatusBar
          onNavigateEnclave={vi.fn()}
          activeProfile={mockProfiles[1]}
          simpleMode={false}
        />
      );

      const personaPill = screen.getByRole("button", { name: /Personal Main/i });
      expect(personaPill).toHaveClass("status-bar-persona");

      // Verify persona label is present with persona-label class
      const label = screen.getByText("Personal Main (L1)");
      expect(label).toHaveClass("persona-label");

      // Verify compact DID chip is rendered in Tech Mode
      const didChip = screen.getByText(/did:key:z6MkuVNs/);
      expect(didChip).toHaveClass("persona-did");

      // Verify wordmark badge has clean v{version} format
      const wordmarkBadge = document.querySelector(".wordmark-badge");
      expect(wordmarkBadge).toBeInTheDocument();
      expect(wordmarkBadge?.textContent?.trim()).toMatch(/^v\d+\.\d+\.\d+$/);
    });

    it("toggles theme when theme button is clicked", () => {
      const onToggleTheme = vi.fn();
      render(
        <GlobalStatusBar
          onNavigateEnclave={vi.fn()}
          activeProfile={mockProfiles[1]}
          theme="obsidian"
          onThemeToggle={onToggleTheme}
        />
      );

      const themeBtn = screen.getByTestId("theme-toggle-btn");
      expect(themeBtn).toBeInTheDocument();
      fireEvent.click(themeBtn);
      expect(onToggleTheme).toHaveBeenCalledTimes(1);
    });

    it("masks raw DID in header persona pill when Simple Mode is enabled", () => {
      render(
        <SimpleModeContext.Provider value={{ simpleMode: true, setSimpleMode: vi.fn() }}>
          <GlobalStatusBar
            onNavigateEnclave={vi.fn()}
            activeProfile={mockProfiles[1]}
            simpleMode={true}
          />
        </SimpleModeContext.Provider>
      );

      // In Simple Mode, it should render friendly label and hide raw DID
      expect(screen.getByText("Personal Main")).toBeInTheDocument();
      expect(screen.queryByText(/did:key:z6MkuVNs/)).not.toBeInTheDocument();
    });

    it("renders @handle alongside persona label in GlobalStatusBar for Level 1+ profiles and never for Level 0", () => {
      const profileWithHandle: Profile = {
        ...mockProfiles[1],
        handle: "dcbyers13",
        nip05: "dcbyers13@iyou.me",
      };

      const { rerender } = render(
        <GlobalStatusBar
          onNavigateEnclave={vi.fn()}
          activeProfile={profileWithHandle}
          simpleMode={false}
        />
      );
      expect(screen.getByText("Personal Main (L1) · @dcbyers13")).toBeInTheDocument();

      rerender(
        <SimpleModeContext.Provider value={{ simpleMode: true, setSimpleMode: vi.fn() }}>
          <GlobalStatusBar
            onNavigateEnclave={vi.fn()}
            activeProfile={profileWithHandle}
            simpleMode={true}
          />
        </SimpleModeContext.Provider>
      );
      expect(screen.getByText("Personal Main · @dcbyers13")).toBeInTheDocument();

      // Level 0 Anchor must never display a public handle
      const anchorWithSpoofedHandle: Profile = {
        ...mockProfiles[0],
        handle: "root_should_not_show",
      };
      rerender(
        <GlobalStatusBar
          onNavigateEnclave={vi.fn()}
          activeProfile={anchorWithSpoofedHandle}
          simpleMode={false}
        />
      );
      expect(screen.getByText("Anchor (L0)")).toBeInTheDocument();
      expect(screen.queryByText(/@root_should_not_show/)).not.toBeInTheDocument();
    });
  });

  describe("ProjectZero Simple Mode presentation", () => {
    it("renders friendly descriptions and single interactive tier strip in Simple Mode", () => {
      render(
        <SimpleModeContext.Provider value={{ simpleMode: true, setSimpleMode: vi.fn() }}>
          <ProjectZero
            activeProfile={mockProfiles[1]}
            setActiveProfile={vi.fn()}
          />
        </SimpleModeContext.Provider>
      );

      // Simple Mode translations
      expect(screen.getByText("🛡️ Secure Identity Vault Active")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: /Profiles \(/i })).toBeInTheDocument();
      expect(screen.getByRole("button", { name: /Contacts \(/i })).toBeInTheDocument();
      expect(screen.getByRole("button", { name: /Verified Cards/i })).toBeInTheDocument();
      // Duplicate static hero stat tiles must remain removed
      expect(screen.queryByText("Master Key (L0)")).not.toBeInTheDocument();
      expect(screen.queryByText("Main Profile (L1)")).not.toBeInTheDocument();
      expect(screen.queryByText("Disposable Profiles (L2+)")).not.toBeInTheDocument();
      expect(screen.queryByText("Saved Contacts")).not.toBeInTheDocument();
    });
  });

  describe("ServiceSwitchPanel Consolidated Sub-Tabs", () => {
    it("renders 3 Simple Mode tabs and hides advanced audit & unauthorized admin disclosures", async () => {
      render(
        <SimpleModeContext.Provider value={{ simpleMode: true, setSimpleMode: vi.fn() }}>
          <ServiceSwitchPanel />
        </SimpleModeContext.Provider>
      );

      expect(screen.getByRole("button", { name: /Services/i })).toBeInTheDocument();
      const mediaBtn = screen.getByRole("button", { name: /Saved Media/i });
      const invitesBtn = screen.getByRole("button", { name: /Invites/i });
      expect(mediaBtn).toBeInTheDocument();
      expect(invitesBtn).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /Governance & Audit/i })).not.toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /Satellite Admin/i })).not.toBeInTheDocument();

      fireEvent.click(mediaBtn);
      await waitFor(() => {
        expect(screen.queryByTestId("governance-auditor-disclosure")).not.toBeInTheDocument();
      });

      fireEvent.click(invitesBtn);
      await waitFor(() => {
        expect(screen.queryByTestId("satellite-admin-disclosure")).not.toBeInTheDocument();
      });
    });

    it("renders 3 Tech Mode tabs with collapsible governance audit and satellite admin disclosures", async () => {
      render(
        <SimpleModeContext.Provider value={{ simpleMode: false, setSimpleMode: vi.fn() }}>
          <ServiceSwitchPanel />
        </SimpleModeContext.Provider>
      );

      expect(screen.getByRole("button", { name: /Services & Sync/i })).toBeInTheDocument();
      const mediaBtn = screen.getByRole("button", { name: /Media & Audit/i });
      const invitesBtn = screen.getByRole("button", { name: /Invites & Admin/i });

      fireEvent.click(mediaBtn);
      await waitFor(() => {
        expect(screen.getByTestId("governance-auditor-disclosure")).toBeInTheDocument();
      });

      fireEvent.click(invitesBtn);
      await waitFor(() => {
        expect(screen.getByTestId("satellite-admin-disclosure")).toBeInTheDocument();
      });
    });
  });

  describe("PersonaMatrix Cryptographic Masking & Simple Mode", () => {
    it("conceals raw cryptographic strings behind friendly identity card in Simple Mode", () => {
      render(
        <SimpleModeContext.Provider value={{ simpleMode: true, setSimpleMode: vi.fn() }}>
          <PersonaMatrix
            profiles={mockProfiles}
            activeDid={mockProfiles[1].did}
            onRefresh={vi.fn()}
            roles={[]}
            businesses={[]}
          />
        </SimpleModeContext.Provider>
      );

      // Primary L1 persona card in Simple Mode
      expect(screen.getByText("Sovereign Identity Card")).toBeInTheDocument();
      // Raw DID shouldn't be visible directly in Simple Mode
      expect(screen.queryByText(mockProfiles[1].did)).not.toBeInTheDocument();

      // Click "Show Advanced Keys"
      const showKeysBtns = screen.getAllByText("Show Advanced Keys");
      fireEvent.click(showKeysBtns[0]);

      // Now the DID should be visible
      expect(screen.getByText(mockProfiles[1].did)).toBeInTheDocument();
    });
  });

  describe("ContactList Simple Mode Masking", () => {
    it("masks contact did:key behind 'Verified Sovereign Contact' in Simple Mode", () => {
      render(
        <SimpleModeContext.Provider value={{ simpleMode: true, setSimpleMode: vi.fn() }}>
          <ContactList
            contacts={mockContacts}
            onRefresh={vi.fn()}
            onOpenDisclosure={vi.fn()}
            onOpenChat={vi.fn()}
          />
        </SimpleModeContext.Provider>
      );

      expect(screen.getByText("Alice Partner")).toBeInTheDocument();
      expect(screen.getByText("Verified Sovereign Contact")).toBeInTheDocument();
      expect(screen.queryByText(mockContacts[0].peer_id)).not.toBeInTheDocument();
    });
  });

  describe("DevicePairing Simple Mode Friendly Strings", () => {
    it("renders 'Connect Mobile Phone' instead of technical jargon in Simple Mode", () => {
      render(
        <SimpleModeContext.Provider value={{ simpleMode: true, setSimpleMode: vi.fn() }}>
          <DevicePairing />
        </SimpleModeContext.Provider>
      );

      expect(screen.getAllByText(/Connect Mobile Phone/).length).toBeGreaterThanOrEqual(1);
      expect(
        screen.getByText(/Connect your mobile phone to this vault securely/)
      ).toBeInTheDocument();
    });
  });

  describe("SimpleMode and Preferences Bidirectional Synchronization", () => {
    it("triggers onSimpleModeToggle when top status bar pill is clicked", () => {
      const onSimpleModeToggle = vi.fn();
      render(
        <GlobalStatusBar
          onNavigateEnclave={vi.fn()}
          activeProfile={mockProfiles[1]}
          simpleMode={false}
          onSimpleModeToggle={onSimpleModeToggle}
        />
      );

      const toggleBtn = screen.getByTestId("simple-mode-toggle-btn");
      expect(toggleBtn).toBeInTheDocument();
      expect(screen.getByText("⚙️ Tech")).toBeInTheDocument();

      fireEvent.click(toggleBtn);
      expect(onSimpleModeToggle).toHaveBeenCalledTimes(1);
    });

    it("synchronizes KeysManager Accessible Simple Mode checkbox with SimpleModeContext", async () => {
      const setSimpleMode = vi.fn();
      render(
        <SimpleModeContext.Provider value={{ simpleMode: false, setSimpleMode }}>
          <KeysManager prefs={DEFAULT_USER_PREFERENCES} />
        </SimpleModeContext.Provider>
      );

      const pillar2 = await screen.findByTestId("pillar-enclave-security");
      fireEvent.click(pillar2);

      const checkbox = await screen.findByRole("checkbox", {
        name: /Accessible Simple Mode/i,
      });
      expect(checkbox).not.toBeChecked();

      fireEvent.click(checkbox);
      expect(setSimpleMode).toHaveBeenCalledWith(true);
    });

    it("renders canonical Workstation Appearance options with Daylight and Obsidian labels", async () => {
      render(
        <SimpleModeContext.Provider value={{ simpleMode: false, setSimpleMode: vi.fn() }}>
          <KeysManager prefs={DEFAULT_USER_PREFERENCES} />
        </SimpleModeContext.Provider>
      );

      const pillar2 = await screen.findByTestId("pillar-enclave-security");
      fireEvent.click(pillar2);

      expect(await screen.findByText("☀️ Daylight")).toBeInTheDocument();
      expect(screen.getByText("🌙 Obsidian Dark (Default)")).toBeInTheDocument();
    });
  });
});
