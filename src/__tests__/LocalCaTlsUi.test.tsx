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
import ServiceSwitchPanel from "../components/ServiceSwitchPanel";
import type { TlsStatus } from "../lib/types";

const mockInvoke = vi.fn();
const listenHandlers: Record<string, (event: { payload: unknown }) => void> = {};

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn((eventName: string, cb: (event: { payload: unknown }) => void) => {
    listenHandlers[eventName] = cb;
    return Promise.resolve(() => {
      delete listenHandlers[eventName];
    });
  }),
}));

function installDefaultMocks(tlsStatus: TlsStatus) {
  mockInvoke.mockImplementation((cmd: string) => {
    switch (cmd) {
      case "get_auto_start_settings":
        return Promise.resolve({ Blossom: true, Nostr: true, Chat: true });
      case "get_service_statuses":
        return Promise.resolve({
          SigBridge: "running",
          Blossom: "running",
          Nostr: "running",
          Chat: "stopped",
        });
      case "get_tls_status":
        return Promise.resolve(tlsStatus);
      case "get_sync_status":
        return Promise.resolve({
          last_synced_at: 0,
          local_notes_count: 0,
          local_blobs_count: 0,
        });
      case "get_ecosystem_footprint":
        return Promise.resolve({
          social_notes_count: 0,
          governance_ballots_count: 0,
          evidence_records_count: 0,
          kinship_entries_count: 0,
          media_blobs_count: 0,
          media_storage_bytes: 0,
          registered_ledgers_count: 0,
          safe_beacons_count: 0,
          talk_rooms_count: 0,
          clar_entries_count: 0,
          draw_manifests_count: 0,
          ride_ledger_count: 0,
          stay_manifests_count: 0,
          farm_ledger_count: 0,
          blog_posts_count: 0,
        });
      case "get_enclave_diagnostics":
        return Promise.resolve(null);
      case "admin_probe":
        return Promise.resolve({ authorized: false });
      case "provision_local_ca":
        return Promise.resolve({
          status: "trusted",
          ca_cert_path: "/mock/certs/local_ca.crt",
          spki_sha256: "a".repeat(64),
          trust_store_installed: true,
          message: "Local Enclave CA installed and trusted in macOS System Keychain.",
          manual_instructions: null,
          tls_status: {
            is_production_cert: false,
            domain: "home.iyou.me",
            cert_path: "/mock/certs/local_ca.crt",
            cert_mode: "local_ca_ephemeral",
            expires_at: "2026-12-14T12:00:00+00:00",
            expires_at_unix: 1797249600,
            is_expired: false,
            spki_sha256: "b".repeat(64),
            warning: null,
          },
        });
      case "revoke_local_ca":
        return Promise.resolve({
          status: "revoked",
          ca_cert_path: "/mock/certs/local_ca.crt",
          spki_sha256: "",
          trust_store_installed: false,
          message: "Local Enclave CA revoked from OS trust store and deleted from disk.",
          manual_instructions: null,
          tls_status: {
            is_production_cert: false,
            domain: "home.iyou.me",
            cert_path: "ephemeral (in-memory)",
            cert_mode: "ephemeral_untrusted",
            expires_at: null,
            expires_at_unix: null,
            is_expired: false,
            spki_sha256: "",
            warning: null,
          },
        });
      case "refresh_tls_cert_bundle":
        return Promise.resolve({
          is_production_cert: true,
          domain: "home.iyou.me",
          cert_path: "/mock/certs/production.crt",
          cert_mode: "production",
          expires_at: "2027-03-15T00:00:00+00:00",
          expires_at_unix: Math.floor(Date.now() / 1000) + 90 * 24 * 3600,
          is_expired: false,
          spki_sha256: "f".repeat(64),
          warning: null,
        });
      case "sync_own_author_events_now":
        return Promise.resolve({
          events_mirrored: 4,
          blobs_mirrored: 2,
          last_author_mirror_at: Math.floor(Date.now() / 1000),
        });
      case "get_user_preferences":
        return Promise.resolve({
          last_author_mirror_at: 0,
          tor_mode: "disabled",
          custom_socks_endpoint: "127.0.0.1:9050",
          route_all_outbound: false,
        });
      case "probe_socks5_proxy":
        return Promise.resolve({
          reachable: true,
          endpoint: "127.0.0.1:9050",
          latency_ms: 12,
        });
      default:
        return Promise.resolve(null);
    }
  });
}

describe("ServiceSwitchPanel — SEC-002 Local Enclave CA & X.509 Hygiene UI", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("shows Trust Local Enclave CA button on ephemeral_untrusted and transitions to local_ca_ephemeral", async () => {
    installDefaultMocks({
      is_production_cert: false,
      domain: "home.iyou.me",
      cert_path: "ephemeral (in-memory)",
      cert_mode: "ephemeral_untrusted",
      expires_at: "2026-12-14T10:00:00+00:00",
      is_expired: false,
      spki_sha256: "1234567890abcdef".repeat(4),
      warning: null,
    });

    render(<ServiceSwitchPanel />);

    const trustBtn = await screen.findByTestId("trust-local-ca-btn");
    expect(trustBtn).toHaveTextContent(/Trust Local Enclave CA/i);
    expect(screen.getByTestId("tls-mode-badge")).toHaveTextContent(/Ephemeral TLS Fallback/i);
    expect(screen.getByTestId("tls-spki-sha256")).toHaveTextContent("1234567890abcdef");
    expect(screen.getByTestId("sigbridge-tls-details")).toHaveTextContent(
      /https:\/\/\*\.iyou\.me/i,
    );

    await act(async () => {
      fireEvent.click(trustBtn);
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("provision_local_ca");
      expect(screen.getByTestId("tls-mode-badge")).toHaveTextContent(/Local Enclave CA/i);
      expect(screen.getByTestId("revoke-local-ca-btn")).toBeInTheDocument();
      expect(screen.getByTestId("local-ca-feedback")).toHaveTextContent(/installed and trusted/i);
    });
  });

  it("shows Revoke Local CA action when cert_mode is local_ca_ephemeral and invokes revoke_local_ca", async () => {
    installDefaultMocks({
      is_production_cert: false,
      domain: "home.iyou.me",
      cert_path: "/mock/certs/local_ca.crt",
      cert_mode: "local_ca_ephemeral",
      expires_at: "2026-12-14T12:00:00+00:00",
      is_expired: false,
      spki_sha256: "abcdef0123456789".repeat(4),
      warning: null,
    });

    render(<ServiceSwitchPanel />);

    const revokeBtn = await screen.findByTestId("revoke-local-ca-btn");
    expect(screen.getByTestId("tls-mode-badge")).toHaveTextContent(/Local Enclave CA/i);

    await act(async () => {
      fireEvent.click(revokeBtn);
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("revoke_local_ca");
      expect(screen.getByTestId("trust-local-ca-btn")).toBeInTheDocument();
      expect(screen.getByTestId("local-ca-feedback")).toHaveTextContent(/revoked/i);
    });
  });

  it("surfaces expiry and permission warnings when is_expired or warning is present", async () => {
    installDefaultMocks({
      is_production_cert: false,
      domain: "home.iyou.me",
      cert_path: "ephemeral (in-memory)",
      cert_mode: "ephemeral_untrusted",
      expires_at: null,
      is_expired: true,
      spki_sha256: "",
      warning: "production.crt expired at 2026-11-30T03:13:51+00:00; falling back to local enclave TLS",
    });

    render(<ServiceSwitchPanel />);

    const warningBanner = await screen.findByTestId("tls-warning-banner");
    expect(warningBanner).toHaveTextContent(/production\.crt expired/i);
  });

  it("updates TLS status immediately on live tls://status-changed events", async () => {
    installDefaultMocks({
      is_production_cert: true,
      domain: "home.iyou.me",
      cert_path: "/mock/certs/production.crt",
      cert_mode: "production",
      expires_at: "2026-12-20T00:00:00+00:00",
      expires_at_unix: Math.floor(Date.now() / 1000) + 5 * 24 * 3600,
      is_expired: false,
      spki_sha256: "1111222233334444".repeat(4),
      warning: null,
    });

    render(<ServiceSwitchPanel />);

    expect(await screen.findByTestId("tls-spki-sha256")).toHaveTextContent("1111222233334444");
    expect(listenHandlers["tls://status-changed"]).toBeDefined();

    await act(async () => {
      listenHandlers["tls://status-changed"]({
        payload: {
          is_production_cert: true,
          domain: "home.iyou.me",
          cert_path: "/mock/certs/production.crt",
          cert_mode: "production",
          expires_at: "2027-03-15T00:00:00+00:00",
          expires_at_unix: Math.floor(Date.now() / 1000) + 90 * 24 * 3600,
          is_expired: false,
          spki_sha256: "9999888877776666".repeat(4),
          warning: null,
        },
      });
    });

    await waitFor(() => {
      expect(screen.getByTestId("tls-spki-sha256")).toHaveTextContent("9999888877776666");
    });
  });

  it("renders Refresh TLS Bundle button for production TLS and invokes refresh_tls_cert_bundle({ force: true })", async () => {
    installDefaultMocks({
      is_production_cert: true,
      domain: "home.iyou.me",
      cert_path: "/mock/certs/production.crt",
      cert_mode: "production",
      expires_at: "2026-12-20T00:00:00+00:00",
      expires_at_unix: Math.floor(Date.now() / 1000) + 10 * 24 * 3600,
      is_expired: false,
      spki_sha256: "aaaa1111bbbb2222".repeat(4),
      warning: null,
    });

    render(<ServiceSwitchPanel />);

    const refreshBtn = await screen.findByTestId("refresh-tls-bundle-btn");
    expect(refreshBtn).toHaveTextContent(/Refresh TLS Bundle/i);

    await act(async () => {
      fireEvent.click(refreshBtn);
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("refresh_tls_cert_bundle", { force: true });
      expect(screen.getByTestId("tls-spki-sha256")).toHaveTextContent("ffffffffffffffff");
      expect(screen.getByTestId("local-ca-feedback")).toHaveTextContent(/hot-reloaded live/i);
    });
  });

  it("invokes sync_own_author_events_now on Mirror My Relay Posts and updates counters on mirror://author-synced", async () => {
    installDefaultMocks({
      is_production_cert: true,
      domain: "home.iyou.me",
      cert_path: "/mock/certs/production.crt",
      cert_mode: "production",
      expires_at: "2027-03-15T00:00:00+00:00",
      expires_at_unix: Math.floor(Date.now() / 1000) + 90 * 24 * 3600,
      is_expired: false,
      spki_sha256: "1234567890abcdef".repeat(4),
      warning: null,
    });

    render(<ServiceSwitchPanel />);

    const mirrorBtn = await screen.findByTestId("mirror-own-author-btn");
    expect(mirrorBtn).toHaveTextContent(/Mirror My Relay Posts/i);
    expect(listenHandlers["mirror://author-synced"]).toBeDefined();

    // 1. Live push event updates Own-Author Relay Mirror counters
    await act(async () => {
      listenHandlers["mirror://author-synced"]({
        payload: {
          events_mirrored: 3,
          blobs_mirrored: 1,
          last_author_mirror_at: Math.floor(Date.now() / 1000),
        },
      });
    });

    await waitFor(() => {
      expect(screen.getByTestId("author-mirror-counters")).toHaveTextContent(
        "Mirrored: 3 notes | 1 blobs",
      );
      expect(screen.getByTestId("author-mirror-last-synced")).toHaveTextContent(/Just now/i);
    });

    // 2. Clicking manual button invokes sync_own_author_events_now and updates counters + feedback
    await act(async () => {
      fireEvent.click(mirrorBtn);
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("sync_own_author_events_now");
      expect(screen.getByTestId("author-mirror-counters")).toHaveTextContent(
        "Mirrored: 4 notes | 2 blobs",
      );
      expect(screen.getByTestId("author-mirror-feedback")).toHaveTextContent(
        /Mirrored 4 notes and 2 blobs/i,
      );
    });
  });

  it("renders Network & Tor SOCKS5 Proxy mode selector with custom endpoint and loopback note", async () => {
    installDefaultMocks({
      is_production_cert: false,
      domain: "home.iyou.me",
      cert_path: "ephemeral (in-memory)",
      cert_mode: "ephemeral_untrusted",
      expires_at: "2026-12-14T10:00:00+00:00",
      is_expired: false,
      spki_sha256: "1234567890abcdef".repeat(4),
      warning: null,
    });

    render(<ServiceSwitchPanel />);

    expect(await screen.findByTestId("tor-socks-card")).toBeInTheDocument();
    expect(screen.getByText(/Network & Tor SOCKS5 Proxy/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Direct/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Auto-Detect Tor/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Custom SOCKS5/ })).toBeInTheDocument();
    expect(screen.getByText(/Route all outbound relay & Blossom federation traffic through SOCKS5/)).toBeInTheDocument();
    expect(screen.getByText(/127\.0\.0\.1.*home\.iyou\.me.*always bypass/i)).toBeInTheDocument();

    // Custom mode reveals the endpoint input with Tor port helper text.
    fireEvent.click(screen.getByRole("button", { name: /Custom SOCKS5/ }));
    const endpointInput = screen.getByTestId("custom-socks-endpoint-input");
    expect(endpointInput).toHaveValue("127.0.0.1:9050");
    expect(screen.getByText(/9050 = system Tor · 9150 = Tor Browser/)).toBeInTheDocument();
  });

  it("probes SOCKS5 proxy and displays reachable status with latency", async () => {
    installDefaultMocks({
      is_production_cert: false,
      domain: "home.iyou.me",
      cert_path: "ephemeral (in-memory)",
      cert_mode: "ephemeral_untrusted",
      expires_at: "2026-12-14T10:00:00+00:00",
      is_expired: false,
      spki_sha256: "1234567890abcdef".repeat(4),
      warning: null,
    });

    render(<ServiceSwitchPanel />);

    const probeBtn = await screen.findByTestId("probe-socks5-btn");
    fireEvent.click(probeBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("probe_socks5_proxy", { endpoint: null });
      expect(screen.getByTestId("socks-probe-result")).toHaveTextContent(/Reachable: 127\.0\.0\.1:9050 \(12 ms\)/);
    });
  });

  it("saves tor settings via save_user_preferences with tor fields", async () => {
    installDefaultMocks({
      is_production_cert: false,
      domain: "home.iyou.me",
      cert_path: "ephemeral (in-memory)",
      cert_mode: "ephemeral_untrusted",
      expires_at: "2026-12-14T10:00:00+00:00",
      is_expired: false,
      spki_sha256: "1234567890abcdef".repeat(4),
      warning: null,
    });

    render(<ServiceSwitchPanel />);

    const saveBtn = await screen.findByTestId("save-tor-settings-btn");
    fireEvent.click(screen.getByRole("button", { name: /Auto-Detect Tor/ }));
    fireEvent.click(screen.getByTestId("route-all-outbound-checkbox"));
    fireEvent.click(saveBtn);

    await waitFor(() => {
      const saveCall = mockInvoke.mock.calls.find((c) => c[0] === "save_user_preferences");
      expect(saveCall).toBeDefined();
      const prefs = (saveCall?.[1] as { preferences?: Record<string, unknown> })?.preferences;
      expect(prefs?.tor_mode).toBe("auto");
      expect(prefs?.route_all_outbound).toBe(true);
      expect(screen.getByTestId("tor-settings-feedback")).toHaveTextContent(/saved/i);
    });
  });
});
