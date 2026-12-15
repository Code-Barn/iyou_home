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
import PairQrModal from "../components/pairing/PairQrModal";

const mockInvoke = vi.fn();
const mockListen = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: (...args: unknown[]) => mockListen(...args),
}));

describe("PairQrModal (Dual-Mode Mobile Device Pairing)", () => {
  const sampleFrame = {
    frame_id: "test-frame-uuid-999",
    verification_code: "4K7X2M",
    qr_png_b64: "data:image/png;base64,mockpngframe1",
    expires_at: Math.floor(Date.now() / 1000) + 300,
  };

  const sampleOfflineResponse = {
    envelope: {
      frame_id: "test-frame-uuid-999",
      device_did: "did:key:z6MkuSmashiPhone",
      iv_b64: "dGVzdC1pdi05OTk=",
      ciphertext_b64: "c2VhbGVkLWNpcGhlcnRleHQ=",
    },
    sealed_qr_png_b64: "data:image/png;base64,mocksealedstep3",
    sealed_uri: "iyouhome://pair-sealed?frame_id=test-frame-uuid-999&did=did%3Akey%3Az6MkuSmashiPhone&iv=dGVzdC1pdi05OTk%3D&ct=c2VhbGVkLWNpcGhlcnRleHQ%3D&ver=1",
  };

  beforeEach(() => {
    vi.clearAllMocks();
    mockListen.mockResolvedValue(vi.fn());
    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === "pair_begin") {
        return Promise.resolve(sampleFrame);
      }
      if (cmd === "pair_cancel") {
        return Promise.resolve();
      }
      if (cmd === "pair_process_offline_response") {
        return Promise.resolve(sampleOfflineResponse);
      }
      return Promise.resolve(null);
    });
  });

  it("renders Frame 1 QR code, verification code, and relay status indicator", async () => {
    render(<PairQrModal open={true} onClose={() => {}} onPaired={() => {}} />);

    expect(screen.getByText(/Pair Mobile Device/i)).toBeInTheDocument();

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("pair_begin");
    });

    expect(await screen.findByText("4K7X2M")).toBeInTheDocument();
    expect(screen.getByText("test-frame-uuid-999")).toBeInTheDocument();
    expect(screen.getByAltText("Pairing QR code")).toHaveAttribute("src", "data:image/png;base64,mockpngframe1");
    expect(screen.getByText(/Complete Offline \/ Air-Gapped Pairing/i)).toBeInTheDocument();
  });

  it("invokes pair_cancel with frameId when the user closes the modal", async () => {
    const onClose = vi.fn();
    render(<PairQrModal open={true} onClose={onClose} onPaired={() => {}} />);

    expect(await screen.findByText("4K7X2M")).toBeInTheDocument();

    const closeBtn = screen.getByRole("button", { name: /^Close$/i });
    fireEvent.click(closeBtn);

    expect(mockInvoke).toHaveBeenCalledWith("pair_cancel", { frameId: "test-frame-uuid-999" });
    expect(onClose).toHaveBeenCalled();
  });

  it("processes offline response input, invokes pair_process_offline_response, and renders Step 3 sealed QR", async () => {
    const onPaired = vi.fn();
    render(<PairQrModal open={true} onClose={() => {}} onPaired={onPaired} />);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("pair_begin");
    });

    // Expand details
    const summary = screen.getByText(/Complete Offline \/ Air-Gapped Pairing/i);
    fireEvent.click(summary);

    const textarea = screen.getByPlaceholderText(/iyouhome:\/\/pair-ack/i);
    fireEvent.change(textarea, {
      target: {
        value: "iyouhome://pair-ack?frame_id=test-frame-uuid-999&x25519=deadbeef&did=did:key:z6MkuSmashiPhone&name=iPhone&code=4K7X2M",
      },
    });

    const processBtn = screen.getByRole("button", { name: /Process Response & Seal Seed/i });
    fireEvent.click(processBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("pair_process_offline_response", {
        responseUriOrJson: "iyouhome://pair-ack?frame_id=test-frame-uuid-999&x25519=deadbeef&did=did:key:z6MkuSmashiPhone&name=iPhone&code=4K7X2M",
      });
    });

    expect(await screen.findByText(/Seed Envelope Sealed Successfully/i)).toBeInTheDocument();
    expect(screen.getByText(/Step 3:/i)).toBeInTheDocument();
    expect(screen.getByAltText("Sealed seed QR code")).toHaveAttribute("src", "data:image/png;base64,mocksealedstep3");
    expect(onPaired).toHaveBeenCalled();
  });

  it("handles revoked reauth required prompt, displays sole custody checkbox, and invokes pair_reauthorize_device", async () => {
    const onPaired = vi.fn();
    const reauthPayload = {
      frame_id: "test-frame-uuid-999",
      device_did: "did:key:z6MkuSmashiPhone",
      device_name: "Smash iPhone",
      revoked_at: 1763712000,
      verification_code: "4K7X2M",
      mobile_x25519_pub_hex: "deadbeef01020304",
    };

    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === "pair_begin") return Promise.resolve(sampleFrame);
      if (cmd === "pair_cancel") return Promise.resolve();
      if (cmd === "pair_process_offline_response") {
        return Promise.reject(`ERR_REVOKED_REAUTH_REQUIRED:${JSON.stringify(reauthPayload)}`);
      }
      if (cmd === "pair_reauthorize_device") {
        return Promise.resolve(sampleOfflineResponse);
      }
      return Promise.resolve(null);
    });

    render(<PairQrModal open={true} onClose={() => {}} onPaired={onPaired} />);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("pair_begin");
    });

    // Expand details and submit offline response of previously revoked device
    const summary = screen.getByText(/Complete Offline \/ Air-Gapped Pairing/i);
    fireEvent.click(summary);

    const textarea = screen.getByPlaceholderText(/iyouhome:\/\/pair-ack/i);
    fireEvent.change(textarea, {
      target: {
        value: "iyouhome://pair-ack?frame_id=test-frame-uuid-999&x25519=deadbeef01020304&did=did:key:z6MkuSmashiPhone&name=Smash%20iPhone&code=4K7X2M",
      },
    });

    const processBtn = screen.getByRole("button", { name: /Process Response & Seal Seed/i });
    fireEvent.click(processBtn);

    // Banner should appear
    expect(await screen.findByTestId("reauth-required-banner")).toBeInTheDocument();
    expect(screen.getByText(/Physical Re-Authorization Required/i)).toBeInTheDocument();
    expect(screen.getByText(/Smash iPhone/i)).toBeInTheDocument();

    const reauthBtn = screen.getByTestId("confirm-reauthorize-btn");
    expect(reauthBtn).toBeDisabled();

    // Check sole custody checkbox
    const checkbox = screen.getByTestId("sole-custody-checkbox");
    fireEvent.click(checkbox);
    expect(reauthBtn).toBeEnabled();

    // Click Re-Authorize
    fireEvent.click(reauthBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("pair_reauthorize_device", {
        frameId: "test-frame-uuid-999",
        mobileX25519PubHex: "deadbeef01020304",
        deviceDid: "did:key:z6MkuSmashiPhone",
        deviceName: "Smash iPhone",
        verificationCode: "4K7X2M",
      });
      expect(onPaired).toHaveBeenCalled();
    });
  });

  it("keeps Step 3 offlineSealed visible when pair://status fires during offline pairing until Finish Pairing", async () => {
    const onClose = vi.fn();
    const captured: Record<string, (event: { payload: unknown }) => void> = {};
    mockListen.mockImplementation((eventName: string, cb: (event: { payload: unknown }) => void) => {
      captured[eventName] = cb;
      return Promise.resolve(vi.fn());
    });

    render(<PairQrModal open={true} onClose={onClose} onPaired={() => {}} />);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("pair_begin");
    });
    await waitFor(() => expect(captured["pair://status"]).toBeDefined());

    const summary = screen.getByText(/Complete Offline \/ Air-Gapped Pairing/i);
    fireEvent.click(summary);
    const textarea = screen.getByPlaceholderText(/iyouhome:\/\/pair-ack/i);
    fireEvent.change(textarea, {
      target: {
        value: "iyouhome://pair-ack?frame_id=test-frame-uuid-999&x25519=deadbeef&did=did:key:z6MkuSmashiPhone&name=iPhone&code=4K7X2M",
      },
    });
    fireEvent.click(screen.getByRole("button", { name: /Process Response & Seal Seed/i }));

    expect(await screen.findByText(/Seed Envelope Sealed Successfully/i)).toBeInTheDocument();
    expect(screen.getByText(/Step 3:/i)).toBeInTheDocument();

    // Backend emits pair://status from confirm_pairing inside the offline
    // seal — this must NOT auto-close / enterVerified in Step 3.
    act(() => {
      captured["pair://status"]({
        payload: {
          device_id: "dev-1",
          device_did: "did:key:z6MkuSmashiPhone",
          device_name: "Paired Companion",
          paired_at: 1763720000,
          last_seen_at: 1763720000,
          revoked_at: null,
        },
      });
    });

    expect(screen.getByText(/Seed Envelope Sealed Successfully/i)).toBeInTheDocument();
    expect(screen.getByText(/Step 3:/i)).toBeInTheDocument();
    expect(screen.queryByText(/Paired Paired Companion/i)).not.toBeInTheDocument();
    expect(onClose).not.toHaveBeenCalled();

    // Explicit Finish Pairing is the only path out of Step 3.
    fireEvent.click(screen.getByRole("button", { name: /Finish Pairing/i }));
    expect(await screen.findByText(/Paired Paired Companion/i)).toBeInTheDocument();
  });

  it("supports the Enlarge QR toggle on the Step 3 sealed QR", async () => {
    render(<PairQrModal open={true} onClose={() => {}} onPaired={() => {}} />);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("pair_begin");
    });

    const summary = screen.getByText(/Complete Offline \/ Air-Gapped Pairing/i);
    fireEvent.click(summary);
    const textarea = screen.getByPlaceholderText(/iyouhome:\/\/pair-ack/i);
    fireEvent.change(textarea, {
      target: {
        value: "iyouhome://pair-ack?frame_id=test-frame-uuid-999&x25519=deadbeef&did=did:key:z6MkuSmashiPhone&name=iPhone&code=4K7X2M",
      },
    });
    fireEvent.click(screen.getByRole("button", { name: /Process Response & Seal Seed/i }));

    const qrImg = await screen.findByTestId("offline-sealed-qr-img");
    expect(screen.getByTestId("offline-sealed-qr-img")).toBeInTheDocument();
    // Default dense-QR size.
    expect(qrImg.style.width).toContain("340px");

    fireEvent.click(screen.getByTestId("enlarge-qr-btn"));
    expect(screen.getByRole("button", { name: /Shrink QR/i })).toBeInTheDocument();
    expect(screen.getByTestId("offline-sealed-qr-img").style.width).toContain("500px");
    expect(screen.getByTestId("offline-sealed-qr-img").style.width).toContain("84vmin");

    fireEvent.click(screen.getByTestId("enlarge-qr-btn"));
    expect(screen.getByRole("button", { name: /Enlarge QR/i })).toBeInTheDocument();
    expect(screen.getByTestId("offline-sealed-qr-img").style.width).toContain("340px");
  });
});
