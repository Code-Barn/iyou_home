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
import WsSignPopup, {
  isTrustedFirstPartyOrigin,
  getExplicitConfirmationNotice,
} from "../components/WsSignPopup";
import type { Profile } from "../lib/types";

let channelCallback: ((data: string) => void) | null = null;

const mockProfiles: Profile[] = [
  {
    profile_id: "anchor",
    profile_name: "Anchor Identity",
    derivation_index: 0,
    did: "did:key:z6MkAnchor00000000000000000000000000",
    level: 0,
    is_system_reserved: true,
  },
  {
    profile_id: "primary",
    profile_name: "Public Persona",
    derivation_index: 1,
    did: "did:key:z6MkPrimary11111111111111111111111111",
    level: 1,
    is_system_reserved: false,
  },
  {
    profile_id: "burner_alpha",
    profile_name: "Burner Alpha",
    derivation_index: 2,
    did: "did:key:z6MkBurner22222222222222222222222222",
    level: 2,
    is_system_reserved: false,
  },
];

const mockInvoke = vi.hoisted(() =>
  vi.fn((cmd: string, args?: Record<string, unknown>) => {
    switch (cmd) {
      case "register_challenge_pipe": {
        const ch = (args as any)?.channel;
        if (ch) {
          channelCallback = ch.onmessage;
        }
        return Promise.resolve();
      }
      case "list_profiles":
        return Promise.resolve(mockProfiles);
      case "get_active_did":
        return Promise.resolve("did:key:z6MkBurner22222222222222222222222222");
      case "create_ephemeral_burner_cmd":
        return Promise.resolve({
          profile_id: "burner_ephemeral_test_99",
          profile_name: "Ephemeral Burner",
          derivation_index: 5,
          did: "did:key:z6MkEphemeralBurner5555555555555555",
          level: 2,
          is_system_reserved: false,
        } as Profile);
      case "submit_ws_response":
      case "submit_ws_event_response":
      case "submit_ws_credential_response":
      case "submit_ws_credential_presentation":
      case "submit_ws_offline_challenge_response":
      case "submit_ws_omni_sign_response":
      case "submit_ws_handle_claim_response":
        return Promise.resolve();
      default:
        return Promise.resolve();
    }
  }),
);

vi.mock("@tauri-apps/api/core", () => ({
  invoke: mockInvoke,
  Channel: vi.fn().mockImplementation(() => ({
    onmessage: null,
  })),
}));

describe("WsSignPopup - Persona Selection, Origin Badge & Explicit Confirmation", () => {
  beforeEach(() => {
    mockInvoke.mockClear();
    channelCallback = null;
  });

  it("excludes Level 0 Anchor and defaults to currently active profile", async () => {
    await act(async () => {
      render(<WsSignPopup />);
    });

    await act(async () => {
      channelCallback?.(
        JSON.stringify({
          __type__: "sign",
          challenge: "mock-auth-challenge-xyz",
          origin: "https://wun.iyou.me",
        }),
      );
    });

    expect(screen.getByText("Signature Request")).toBeInTheDocument();
    expect(screen.getByText("mock-auth-challenge-xyz")).toBeInTheDocument();

    // Verified first-party origin badge is displayed
    const originBadge = screen.getByTestId("requesting-origin-badge");
    expect(originBadge).toHaveTextContent("https://wun.iyou.me");
    expect(originBadge).toHaveTextContent("Verified iyou.me");

    const select = screen.getByLabelText(/Signing Persona/i) as HTMLSelectElement;
    expect(select).toBeInTheDocument();
    expect(screen.queryByText(/Anchor Identity/i)).not.toBeInTheDocument();
    expect(screen.getByRole("option", { name: /Public Persona/i })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: /Burner Alpha/i })).toBeInTheDocument();
    expect(select.value).toBe("burner_alpha");
    expect(screen.getByText("Burner Alpha")).toBeInTheDocument();
    expect(screen.getByText(/did:key:z6MkBurner/i)).toBeInTheDocument();
  });

  it("allows switching to Level 1 (Public Persona) and forwards connId/reqId on submit_ws_response", async () => {
    await act(async () => {
      render(<WsSignPopup />);
    });

    await act(async () => {
      channelCallback?.(
        JSON.stringify({
          __type__: "sign",
          challenge: "challenge-to-switch-identity",
          conn_id: 7,
          req_id: "req-sign-01",
          origin: "https://iyou.me",
        }),
      );
    });

    const select = screen.getByLabelText(/Signing Persona/i) as HTMLSelectElement;
    expect(select.value).toBe("burner_alpha");

    await act(async () => {
      fireEvent.change(select, { target: { value: "primary" } });
    });

    expect(select.value).toBe("primary");
    expect(screen.getByText("Public Persona")).toBeInTheDocument();

    const approveBtn = screen.getByRole("button", { name: /Approve & Sign/i });
    await act(async () => {
      fireEvent.click(approveBtn);
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("submit_ws_response", {
        id: "",
        challenge: "challenge-to-switch-identity",
        approved: true,
        profileId: "primary",
        connId: 7,
        reqId: "req-sign-01",
      });
    });
  });

  it("signs a Nostr event with the selected profile", async () => {
    await act(async () => {
      render(<WsSignPopup />);
    });

    const mockEvent = {
      kind: 1,
      content: "Broadcasting event from enclave",
      tags: [],
    };

    await act(async () => {
      channelCallback?.(
        JSON.stringify({
          __type__: "sign_event",
          event: mockEvent,
          origin: "https://wun.iyou.me",
        }),
      );
    });

    expect(screen.getByText("Nostr Event Signing Request")).toBeInTheDocument();

    const select = screen.getByLabelText(/Signing Persona/i) as HTMLSelectElement;
    await act(async () => {
      fireEvent.change(select, { target: { value: "primary" } });
    });

    const approveBtn = screen.getByRole("button", { name: /Approve & Sign/i });
    await act(async () => {
      fireEvent.click(approveBtn);
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("submit_ws_event_response", {
        eventJson: JSON.stringify(mockEvent),
        approved: true,
        profileId: "primary",
        connId: null,
        reqId: null,
      });
    });
  });

  it("forwards conn_id and req_id when present in Nostr signing request", async () => {
    await act(async () => {
      render(<WsSignPopup />);
    });

    const mockEvent = {
      kind: 1,
      content: "Multi-client routing note",
      tags: [],
    };

    await act(async () => {
      channelCallback?.(
        JSON.stringify({
          __type__: "sign_event",
          event: mockEvent,
          conn_id: 42,
          req_id: "req-xyz-789",
        }),
      );
    });

    const approveBtn = screen.getByRole("button", { name: /Approve & Sign/i });
    await act(async () => {
      fireEvent.click(approveBtn);
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("submit_ws_event_response", {
        eventJson: JSON.stringify(mockEvent),
        approved: true,
        profileId: "burner_alpha",
        connId: 42,
        reqId: "req-xyz-789",
      });
    });
  });

  it("handles Deny action properly and forwards connId/reqId", async () => {
    await act(async () => {
      render(<WsSignPopup />);
    });

    await act(async () => {
      channelCallback?.(
        JSON.stringify({
          __type__: "sign",
          challenge: "challenge-to-deny",
          conn_id: 11,
          req_id: "deny-req-1",
        }),
      );
    });

    const denyBtn = screen.getByRole("button", { name: /Deny/i });
    await act(async () => {
      fireEvent.click(denyBtn);
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("submit_ws_response", {
        id: "",
        challenge: "challenge-to-deny",
        approved: false,
        profileId: "burner_alpha",
        connId: 11,
        reqId: "deny-req-1",
      });
    });
  });

  it("derives an ephemeral burner via create_ephemeral_burner_cmd when toggle is checked", async () => {
    await act(async () => {
      render(<WsSignPopup />);
    });

    await act(async () => {
      channelCallback?.(
        JSON.stringify({
          __type__: "sign",
          challenge: "ephemeral-challenge-xyz",
        }),
      );
    });

    const toggle = screen.getByLabelText(/Derive one-time ephemeral burner/i) as HTMLInputElement;
    expect(toggle.checked).toBe(false);

    await act(async () => {
      fireEvent.click(toggle);
    });
    expect(toggle.checked).toBe(true);

    const approveBtn = screen.getByRole("button", { name: /Approve & Sign/i });
    await act(async () => {
      fireEvent.click(approveBtn);
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("create_ephemeral_burner_cmd", {
        challenge: "ephemeral-challenge-xyz",
      });
      expect(mockInvoke).toHaveBeenCalledWith("submit_ws_response", {
        id: "",
        challenge: "ephemeral-challenge-xyz",
        approved: true,
        profileId: "burner_ephemeral_test_99",
        connId: null,
        reqId: null,
      });
    });
  });

  it("displays Explicit Confirmation Required banner for governance ballots (OMNI_SIGN_REQUEST) and submits via submit_ws_omni_sign_response", async () => {
    await act(async () => {
      render(<WsSignPopup />);
    });

    const ballotPayload = { poll_id: "prop-42", option_id: "yes", timestamp: 1750000000 };
    await act(async () => {
      channelCallback?.(
        JSON.stringify({
          __type__: "OMNI_SIGN_REQUEST",
          protocol: "POLY_V2",
          payload: ballotPayload,
          origin: "https://poly.iyou.me",
          conn_id: 99,
          req_id: "ballot-1",
          confirmation_reason: "governance_vote",
        }),
      );
    });

    expect(screen.getByText("Governance Ballot Signing Request")).toBeInTheDocument();
    expect(screen.getByTestId("explicit-confirmation-banner")).toHaveTextContent(
      /Explicit Confirmation Required — Governance Vote/i,
    );

    const confirmBtn = screen.getByRole("button", { name: /Confirm & Sign Vote/i });
    await act(async () => {
      fireEvent.click(confirmBtn);
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("submit_ws_omni_sign_response", {
        protocol: "POLY_V2",
        payloadJson: JSON.stringify(ballotPayload),
        approved: true,
        profileId: "burner_alpha",
        connId: 99,
        reqId: "ballot-1",
      });
    });
  });

  it("displays Explicit Confirmation Required banner for non-iyou.me origins and never auto-signs in React", async () => {
    await act(async () => {
      render(<WsSignPopup isAppLocked={false} />);
    });

    await act(async () => {
      channelCallback?.(
        JSON.stringify({
          __type__: "sign_event",
          event: { kind: 1, content: "From localhost dev app", tags: [] },
          origin: "http://localhost:5173",
          confirmation_reason: "untrusted_origin",
          conn_id: 5,
          req_id: "local-1",
        }),
      );
    });

    // Must render modal (no client-side auto-sign)
    expect(screen.getByText("Nostr Event Signing Request")).toBeInTheDocument();
    expect(screen.getByTestId("requesting-origin-badge")).toHaveTextContent("http://localhost:5173");
    expect(screen.getByTestId("requesting-origin-badge")).toHaveTextContent("Non-iyou.me Origin");
    expect(screen.getByTestId("explicit-confirmation-banner")).toHaveTextContent(
      /Explicit Confirmation Required — Non-iyou\.me Origin/i,
    );
    expect(mockInvoke).not.toHaveBeenCalledWith("submit_ws_event_response", expect.anything());
  });

  it("routes OFFLINE_CHALLENGE_VERIFY manual confirmation through submit_ws_offline_challenge_response", async () => {
    await act(async () => {
      render(<WsSignPopup />);
    });

    await act(async () => {
      channelCallback?.(
        JSON.stringify({
          __type__: "OFFLINE_CHALLENGE_VERIFY",
          challenge: "offline_nonce_1234567890abcdef",
          audience: "iyou-wun-satellite-client",
          origin: "https://wun.iyou.me",
          conn_id: 12,
          req_id: "off-1",
          confirmation_reason: "grace_disabled",
        }),
      );
    });

    expect(screen.getByText("Offline Enclave Assertion Request")).toBeInTheDocument();
    const approveBtn = screen.getByRole("button", { name: /Approve & Sign/i });
    await act(async () => {
      fireEvent.click(approveBtn);
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("submit_ws_offline_challenge_response", {
        challenge: "offline_nonce_1234567890abcdef",
        audience: "iyou-wun-satellite-client",
        approved: true,
        profileId: "burner_alpha",
        connId: 12,
        reqId: "off-1",
      });
    });
  });

  it("forwards connId and reqId for sign_credential and POLY_CREDENTIAL_REQUEST", async () => {
    await act(async () => {
      render(<WsSignPopup />);
    });

    await act(async () => {
      channelCallback?.(
        JSON.stringify({
          __type__: "POLY_CREDENTIAL_REQUEST",
          required_credential_type: "VerifiedMember",
          challenge: "vc-chal-123",
          origin: "https://poly.iyou.me",
          conn_id: 33,
          req_id: "vc-req-33",
          confirmation_reason: "credential_presentation",
        }),
      );
    });

    expect(screen.getByTestId("explicit-confirmation-banner")).toHaveTextContent(
      /Explicit Confirmation Required — Credential Action/i,
    );

    const shareBtn = screen.getByRole("button", { name: /Share Asset/i });
    await act(async () => {
      fireEvent.click(shareBtn);
    });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("submit_ws_credential_presentation", {
        credentialType: "VerifiedMember",
        challenge: "vc-chal-123",
        approved: true,
        profileId: "burner_alpha",
        connId: 33,
        reqId: "vc-req-33",
      });
    });
  });

  describe("Lock Suppression & Origin/Notice Predicates", () => {
    it("does not render modal when isAppLocked is true and reveals queued request for manual review on unlock", async () => {
      const { rerender } = render(<WsSignPopup isAppLocked={true} />);

      await act(async () => {
        channelCallback?.(
          JSON.stringify({
            __type__: "sign",
            challenge: "auth-challenge-while-locked",
            origin: "https://wun.iyou.me",
          }),
        );
      });

      expect(screen.queryByText("Signature Request")).not.toBeInTheDocument();

      await act(async () => {
        rerender(<WsSignPopup isAppLocked={false} />);
      });

      await waitFor(() => {
        expect(screen.getByText("Signature Request")).toBeInTheDocument();
        expect(screen.getByText("auth-challenge-while-locked")).toBeInTheDocument();
      });
      expect(mockInvoke).not.toHaveBeenCalledWith("submit_ws_response", expect.anything());
    });

    it("validates trusted first-party https://*.iyou.me origins strictly", () => {
      expect(isTrustedFirstPartyOrigin("https://iyou.me")).toBe(true);
      expect(isTrustedFirstPartyOrigin("https://wun.iyou.me")).toBe(true);
      expect(isTrustedFirstPartyOrigin("https://sub.poly.iyou.me")).toBe(true);
      expect(isTrustedFirstPartyOrigin("http://wun.iyou.me")).toBe(false);
      expect(isTrustedFirstPartyOrigin("http://localhost:5173")).toBe(false);
      expect(isTrustedFirstPartyOrigin("https://127.0.0.1:9001")).toBe(false);
      expect(isTrustedFirstPartyOrigin("https://custom.partner.org")).toBe(false);
      expect(isTrustedFirstPartyOrigin("https://evil-iyou.me")).toBe(false);
      expect(isTrustedFirstPartyOrigin(null)).toBe(false);
    });

    it("produces explicit confirmation notices for high-risk kinds, credentials, governance votes, and external origins", () => {
      expect(
        getExplicitConfirmationNotice({
          type: "OMNI_SIGN_REQUEST",
          protocol: "POLY_V2",
          payload: {},
          origin: "https://poly.iyou.me",
        })?.title,
      ).toMatch(/Governance Vote/i);
      expect(
        getExplicitConfirmationNotice({
          type: "sign_event",
          event: { kind: 1112, content: "ballot" },
          origin: "https://poly.iyou.me",
        })?.title,
      ).toMatch(/Governance Vote/i);
      expect(
        getExplicitConfirmationNotice({
          type: "sign_event",
          event: { kind: 0, content: "{}" },
          origin: "https://wun.iyou.me",
        })?.title,
      ).toMatch(/High-Risk Nostr Event/i);
      expect(
        getExplicitConfirmationNotice({
          type: "sign_credential",
          credential: {},
          holder_did: "did:key:123",
          origin: "https://iyou.me",
        })?.title,
      ).toMatch(/Credential Action/i);
      expect(
        getExplicitConfirmationNotice({
          type: "sign",
          challenge: "normal-nonce",
          origin: "http://localhost:3000",
        })?.title,
      ).toMatch(/Non-iyou\.me Origin/i);
      expect(
        getExplicitConfirmationNotice({
          type: "sign",
          challenge: "normal-nonce",
          origin: "https://wun.iyou.me",
          confirmation_reason: "arrived_while_locked",
        })?.title,
      ).toMatch(/Held While Locked/i);
      expect(
        getExplicitConfirmationNotice({
          type: "sign",
          challenge: "normal-nonce",
          origin: "https://wun.iyou.me",
        }),
      ).toBeNull();
    });
  });
});
