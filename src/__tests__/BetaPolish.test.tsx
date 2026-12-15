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
import WhatsNewBanner, { LAST_SEEN_VERSION_KEY } from "../components/updater/WhatsNewBanner";
import App from "../App";
import { DEFAULT_USER_PREFERENCES } from "../lib/types";

const mockInvoke = vi.hoisted(() => vi.fn());
const mockGetVersion = vi.hoisted(() => vi.fn());

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
  Channel: vi.fn().mockImplementation(() => ({ onmessage: null })),
}));

vi.mock("@tauri-apps/api/app", () => ({
  getVersion: () => mockGetVersion(),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => {}),
}));

vi.mock("@tauri-apps/plugin-clipboard-manager", () => ({
  writeText: vi.fn().mockResolvedValue(undefined),
}));

vi.mock("@tauri-apps/plugin-opener", () => ({
  openUrl: vi.fn().mockResolvedValue(undefined),
}));

vi.mock("@tauri-apps/plugin-dialog", () => ({
  open: vi.fn().mockResolvedValue(null),
  save: vi.fn().mockResolvedValue(null),
}));

function setupAppMocks() {
  mockInvoke.mockImplementation((cmd: string) => {
    switch (cmd) {
      case "get_vault_status":
        return Promise.resolve("Ready");
      case "get_user_preferences":
        return Promise.resolve({
          ...DEFAULT_USER_PREFERENCES,
          seed_backup_confirmed: true,
          app_lock_enabled: false,
        });
      case "get_enclave_status":
        return Promise.resolve({
          locked: false,
          has_vault: true,
          lock_mode: "biometric_only",
          grace_window_minutes: 0,
          grace_remaining_secs: 0,
        });
      case "get_active_profile":
        return Promise.resolve({
          profile_id: "primary",
          profile_name: "Primary Persona",
          derivation_index: 1,
          did: "did:key:z6MkShortcutTest1",
          nostr_pubkey_hex: "a".repeat(64),
          level: 1,
          active: true,
        });
      case "list_profiles":
        return Promise.resolve([
          {
            profile_id: "primary",
            profile_name: "Primary Persona",
            derivation_index: 1,
            did: "did:key:z6MkShortcutTest1",
            nostr_pubkey_hex: "a".repeat(64),
            level: 1,
            active: true,
          },
        ]);
      case "get_active_did":
        return Promise.resolve("did:key:z6MkShortcutTest1");
      case "list_contacts":
      case "list_roles":
      case "list_businesses":
      case "list_dependents":
      case "pair_list_devices":
      case "list_local_blobs":
        return Promise.resolve([]);
      case "get_auto_start_settings":
        return Promise.resolve({ Blossom: true, Nostr: true, Chat: true });
      case "get_service_statuses":
        return Promise.resolve({ SigBridge: "running", Blossom: "stopped", Nostr: "stopped", Chat: "stopped" });
      case "get_sync_status":
        return Promise.resolve({ last_synced_at: 0, local_notes_count: 0, local_blobs_count: 0 });
      case "get_update_preferences":
        return Promise.resolve({
          policy: "manual",
          release_channel: "stable",
          custom_manifest_url: null,
          last_checked_at: null,
          ignored_version: null,
        });
      case "check_for_update_vetting":
      case "get_tls_status":
        return Promise.resolve(null);
      case "admin_probe":
        return Promise.resolve({ authorized: false });
      default:
        return Promise.resolve(null);
    }
  });
}

describe("WhatsNewBanner", () => {
  beforeEach(() => {
    localStorage.clear();
    mockGetVersion.mockResolvedValue("0.2.19");
  });

  it("stays silent on a greenfield first install and records the running version", async () => {
    render(<WhatsNewBanner />);

    await waitFor(() => {
      expect(localStorage.getItem(LAST_SEEN_VERSION_KEY)).toBe("0.2.19");
    });
    expect(screen.queryByTestId("whats-new-banner")).not.toBeInTheDocument();
  });

  it("displays banner on version upgrade (0.2.18 -> 0.2.19) and dismisses cleanly on 'Got it'", async () => {
    localStorage.setItem(LAST_SEEN_VERSION_KEY, "0.2.18");

    render(<WhatsNewBanner />);

    const banner = await screen.findByTestId("whats-new-banner");
    expect(banner).toHaveTextContent("✨ Updated to v0.2.19");
    expect(banner).toHaveTextContent("from v0.2.18");

    fireEvent.click(screen.getByTestId("whats-new-dismiss-btn"));

    expect(screen.queryByTestId("whats-new-banner")).not.toBeInTheDocument();
    expect(localStorage.getItem(LAST_SEEN_VERSION_KEY)).toBe("0.2.19");
  });

  it("shows current v0.2.22 highlights after updating from v0.2.21", async () => {
    mockGetVersion.mockResolvedValue("0.2.22");
    localStorage.setItem(LAST_SEEN_VERSION_KEY, "0.2.21");

    render(<WhatsNewBanner />);

    const banner = await screen.findByTestId("whats-new-banner");
    expect(banner).toHaveTextContent("✨ Updated to v0.2.22");
    expect(banner).toHaveTextContent("from v0.2.21");
    expect(banner).toHaveTextContent("Bidirectional mobile companion sync");
    expect(banner).toHaveTextContent("SHA256SUMS.txt.minisig");
    expect(banner).not.toHaveTextContent("LAContext failover");
  });

  it("shows current v0.2.25 highlights after updating from v0.2.24", async () => {
    mockGetVersion.mockResolvedValue("0.2.25");
    localStorage.setItem(LAST_SEEN_VERSION_KEY, "0.2.24");

    render(<WhatsNewBanner />);

    const banner = await screen.findByTestId("whats-new-banner");
    expect(banner).toHaveTextContent("✨ Updated to v0.2.25");
    expect(banner).toHaveTextContent("from v0.2.24");
    expect(banner).toHaveTextContent("file.iyou.me");
    expect(banner).toHaveTextContent("offline Step 3 no longer auto-closes");
    expect(banner).toHaveTextContent("BRIDGE_HELLO attestation");
    // Stale v0.2.22 highlights must not leak into the v0.2.25 banner.
    expect(banner).not.toHaveTextContent("SHA256SUMS.txt.minisig");
    expect(banner).not.toHaveTextContent("Bidirectional mobile companion sync");
  });

  it("falls back to v0.2.25 highlights when the Tauri version lookup fails", async () => {
    mockGetVersion.mockRejectedValue(new Error("not a tauri runtime"));
    localStorage.setItem(LAST_SEEN_VERSION_KEY, "0.2.24");

    render(<WhatsNewBanner />);

    const banner = await screen.findByTestId("whats-new-banner");
    expect(banner).toHaveTextContent("✨ Updated to v0.2.25");
    expect(banner).toHaveTextContent("file.iyou.me");
  });

  it("stays hidden when localStorage already matches the running version", async () => {
    localStorage.setItem(LAST_SEEN_VERSION_KEY, "0.2.19");

    render(<WhatsNewBanner />);

    await waitFor(() => {
      expect(mockGetVersion).toHaveBeenCalled();
    });
    expect(screen.queryByTestId("whats-new-banner")).not.toBeInTheDocument();
  });
});

describe("Workstation Keyboard Shortcuts & ShortcutHelpModal", () => {
  beforeEach(() => {
    localStorage.clear();
    localStorage.setItem(LAST_SEEN_VERSION_KEY, "0.2.19");
    vi.clearAllMocks();
    mockGetVersion.mockResolvedValue("0.2.19");
    setupAppMocks();
  });

  it("opens ShortcutHelpModal on '?' and closes on Escape, while ignoring '?' inside <input>", async () => {
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("shortcuts-trigger-btn")).toBeInTheDocument();
    });

    // Attach a temporary input to verify editable targets ignore '?'
    const input = document.createElement("input");
    document.body.appendChild(input);
    input.focus();
    await act(async () => {
      fireEvent.keyDown(input, { key: "?", shiftKey: true });
    });
    expect(screen.queryByTestId("shortcut-help-modal")).not.toBeInTheDocument();
    document.body.removeChild(input);

    // Pressing '?' on the window opens the portaled cheat-sheet modal
    await act(async () => {
      fireEvent.keyDown(window, { key: "?", shiftKey: true });
    });
    const modal = await screen.findByTestId("shortcut-help-modal");
    expect(modal.parentElement).toBe(document.body);
    expect(modal).toHaveTextContent("Workstation Keyboard Shortcuts");
    expect(modal).toHaveTextContent("Lock enclave immediately");

    // Pressing Escape closes the modal
    await act(async () => {
      fireEvent.keyDown(window, { key: "Escape" });
    });
    await waitFor(() => {
      expect(screen.queryByTestId("shortcut-help-modal")).not.toBeInTheDocument();
    });
  });

  it("switches tabs with Cmd/Ctrl+2/3/1 and locks enclave with Cmd/Ctrl+L", async () => {
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("shortcuts-trigger-btn")).toBeInTheDocument();
    });

    // Cmd+2 -> Vault & Security
    await act(async () => {
      fireEvent.keyDown(window, { key: "2", metaKey: true });
    });
    await waitFor(() => {
      expect(screen.getByTestId("pillar-enclave-security")).toBeInTheDocument();
    });

    // Ctrl+3 -> Node Services
    await act(async () => {
      fireEvent.keyDown(window, { key: "3", ctrlKey: true });
    });
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Services & Sync/i })).toBeInTheDocument();
    });

    // Cmd+L -> Lock enclave immediately
    await act(async () => {
      fireEvent.keyDown(window, { key: "l", metaKey: true });
    });
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("enclave_lock");
      expect(screen.getByTestId("app-lock-overlay")).toBeInTheDocument();
    });
  });
});
