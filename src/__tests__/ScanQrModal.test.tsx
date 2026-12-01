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
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import ScanQrModal from "../components/enclave/ScanQrModal";
import { SimpleModeContext } from "../context/SimpleModeContext";

const mockInvoke = vi.fn();
const mockJsQR = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

vi.mock("jsqr", () => ({
  default: (...args: unknown[]) => mockJsQR(...args),
}));

describe("ScanQrModal Component", () => {
  const onRefresh = vi.fn();
  const onClose = vi.fn();
  const onPairRequest = vi.fn();

  beforeEach(() => {
    vi.clearAllMocks();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "upsert_contact") return {};
      if (cmd === "import_disclosure_card") {
        return { display_name: "Bob Credential Holder", peer_id: "did:key:z6MkuBob" };
      }
      return null;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    delete (window as any).BarcodeDetector;
  });

  it("does not render when isOpen is false", () => {
    render(
      <ScanQrModal
        isOpen={false}
        onClose={onClose}
        onRefresh={onRefresh}
        onPairRequest={onPairRequest}
      />
    );
    expect(screen.queryByTestId("scan-qr-modal")).not.toBeInTheDocument();
  });

  it("hides Camera Scanner tab when BarcodeDetector is absent (macOS WKWebView) and renders Paste + Load QR Image", () => {
    delete (window as any).BarcodeDetector;

    render(
      <ScanQrModal
        isOpen={true}
        onClose={onClose}
        onRefresh={onRefresh}
        onPairRequest={onPairRequest}
      />
    );

    expect(screen.getByTestId("scan-qr-modal")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Paste URI/i })).toBeInTheDocument();
    expect(screen.getByTestId("load-qr-image-btn")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Camera Scanner/i })).not.toBeInTheDocument();

    const pasteTextarea = screen.getByPlaceholderText(/Paste iyoucontact:\/\/add\?did=\.\.\./i);
    expect(pasteTextarea).toBeInTheDocument();
  });

  it("shows Camera Scanner tab when both mediaDevices.getUserMedia and BarcodeDetector are supported", () => {
    Object.defineProperty(navigator, "mediaDevices", {
      value: { getUserMedia: vi.fn().mockRejectedValue(new Error("test")) },
      configurable: true,
    });
    (window as any).BarcodeDetector = vi.fn();

    render(
      <ScanQrModal
        isOpen={true}
        onClose={onClose}
        onRefresh={onRefresh}
        onPairRequest={onPairRequest}
      />
    );

    expect(screen.getByRole("button", { name: /Camera Scanner/i })).toBeInTheDocument();
  });

  it("decodes a QR image via jsqr and routes iyoucontact://add?... to upsert_contact", async () => {
    const decodedUri =
      "iyoucontact://add?did=did%3Akey%3Az6MkuImagePeer&name=Image+Peer&pubkey=imgpubkey999";

    mockJsQR.mockReturnValueOnce({ data: decodedUri });

    const originalCreateImageBitmap = (globalThis as any).createImageBitmap;
    (globalThis as any).createImageBitmap = vi.fn().mockResolvedValue({
      width: 200,
      height: 200,
      close: vi.fn(),
    });

    const getContextSpy = vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue({
      drawImage: vi.fn(),
      getImageData: vi.fn().mockReturnValue({
        data: new Uint8ClampedArray(200 * 200 * 4),
        width: 200,
        height: 200,
      }),
    } as unknown as CanvasRenderingContext2D);

    try {
      render(
        <ScanQrModal
          isOpen={true}
          onClose={onClose}
          onRefresh={onRefresh}
          onPairRequest={onPairRequest}
        />
      );

      const fileInput = screen.getByTestId("qr-image-file-input") as HTMLInputElement;
      const fakePng = new File(["mock-png"], "contact-qr.png", { type: "image/png" });
      fireEvent.change(fileInput, { target: { files: [fakePng] } });

      await waitFor(() => {
        expect(mockJsQR).toHaveBeenCalledTimes(1);
        expect(mockInvoke).toHaveBeenCalledWith("upsert_contact", {
          contact: expect.objectContaining({
            peer_id: "did:key:z6MkuImagePeer",
            display_name: "Image Peer",
            disclosed_aliases: ["imgpubkey999"],
          }),
        });
      });

      expect(onRefresh).toHaveBeenCalled();
      expect(
        await screen.findByText(/✓ Peer contact 'Image Peer' added successfully!/)
      ).toBeInTheDocument();
    } finally {
      getContextSpy.mockRestore();
      if (originalCreateImageBitmap === undefined) {
        delete (globalThis as any).createImageBitmap;
      } else {
        (globalThis as any).createImageBitmap = originalCreateImageBitmap;
      }
    }
  });

  it("shows a clear validation error when Load QR Image cannot detect a QR code", async () => {
    mockJsQR.mockReturnValueOnce(null);

    const originalCreateImageBitmap = (globalThis as any).createImageBitmap;
    (globalThis as any).createImageBitmap = vi.fn().mockResolvedValue({
      width: 120,
      height: 120,
      close: vi.fn(),
    });

    const getContextSpy = vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue({
      drawImage: vi.fn(),
      getImageData: vi.fn().mockReturnValue({
        data: new Uint8ClampedArray(120 * 120 * 4),
        width: 120,
        height: 120,
      }),
    } as unknown as CanvasRenderingContext2D);

    try {
      render(
        <ScanQrModal
          isOpen={true}
          onClose={onClose}
          onRefresh={onRefresh}
          onPairRequest={onPairRequest}
        />
      );

      const fileInput = screen.getByTestId("qr-image-file-input") as HTMLInputElement;
      const blankPng = new File(["blank"], "screenshot.png", { type: "image/png" });
      fireEvent.change(fileInput, { target: { files: [blankPng] } });

      const errBanner = await screen.findByText(/No QR code found in the selected image/i);
      expect(errBanner).toBeInTheDocument();
      expect(errBanner).toHaveStyle({ color: "var(--status-danger)" });
      expect(mockInvoke).not.toHaveBeenCalled();
    } finally {
      getContextSpy.mockRestore();
      if (originalCreateImageBitmap === undefined) {
        delete (globalThis as any).createImageBitmap;
      } else {
        (globalThis as any).createImageBitmap = originalCreateImageBitmap;
      }
    }
  });

  it("processes iyoucontact:// deep link and calls upsert_contact", async () => {
    render(
      <ScanQrModal
        isOpen={true}
        onClose={onClose}
        onRefresh={onRefresh}
        onPairRequest={onPairRequest}
      />
    );

    const textarea = screen.getByPlaceholderText(/Paste iyoucontact:\/\/add\?did=\.\.\./i);
    const testUri = "iyoucontact://add?did=did%3Akey%3Az6MkuAliceContact&name=Alice+Wonder&pubkey=alicepubkey123";

    fireEvent.change(textarea, { target: { value: testUri } });
    const processBtn = screen.getByRole("button", { name: /Validate & Import/i });
    fireEvent.click(processBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("upsert_contact", {
        contact: expect.objectContaining({
          peer_id: "did:key:z6MkuAliceContact",
          display_name: "Alice Wonder",
          disclosed_aliases: ["alicepubkey123"],
        }),
      });
    });

    expect(onRefresh).toHaveBeenCalled();
    expect(await screen.findByText(/✓ Peer contact 'Alice Wonder' added successfully!/)).toBeInTheDocument();
  });

  it("delegates companion pairing URI to onPairRequest callback and closes modal", async () => {
    render(
      <ScanQrModal
        isOpen={true}
        onClose={onClose}
        onRefresh={onRefresh}
        onPairRequest={onPairRequest}
      />
    );

    const textarea = screen.getByPlaceholderText(/Paste iyoucontact:\/\/add\?did=\.\.\./i);
    const pairUri = "iyouhome://pair?frame_id=test-uuid-456&code=XYZ987";

    fireEvent.change(textarea, { target: { value: pairUri } });
    const processBtn = screen.getByRole("button", { name: /Validate & Import/i });
    fireEvent.click(processBtn);

    await waitFor(() => {
      expect(onPairRequest).toHaveBeenCalledWith(pairUri);
      expect(onClose).toHaveBeenCalled();
    });
  });

  it("processes Verifiable Credential JSON and calls import_disclosure_card", async () => {
    render(
      <ScanQrModal
        isOpen={true}
        onClose={onClose}
        onRefresh={onRefresh}
        onPairRequest={onPairRequest}
      />
    );

    const textarea = screen.getByPlaceholderText(/Paste iyoucontact:\/\/add\?did=\.\.\./i);
    const vcJson = JSON.stringify({
      "@context": ["https://www.w3.org/ns/credentials/v2"],
      type: ["VerifiableCredential", "IdentityCredential"],
      issuer: "did:key:z6MkuBob",
    });

    fireEvent.change(textarea, { target: { value: vcJson } });
    const processBtn = screen.getByRole("button", { name: /Validate & Import/i });
    fireEvent.click(processBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "import_disclosure_card",
        expect.objectContaining({
          cardJson: vcJson,
        })
      );
    });

    expect(onRefresh).toHaveBeenCalled();
    expect(await screen.findByText(/✓ Verified Disclosure Card for 'Bob Credential Holder' imported successfully!/)).toBeInTheDocument();
  });

  it("shows an error when processing unrecognized payload", async () => {
    render(
      <ScanQrModal
        isOpen={true}
        onClose={onClose}
        onRefresh={onRefresh}
        onPairRequest={onPairRequest}
      />
    );

    const textarea = screen.getByPlaceholderText(/Paste iyoucontact:\/\/add\?did=\.\.\./i);
    fireEvent.change(textarea, { target: { value: "invalid-payload-data" } });
    const processBtn = screen.getByRole("button", { name: /Validate & Import/i });
    fireEvent.click(processBtn);

    expect(await screen.findByText(/Unrecognized payload format/i)).toBeInTheDocument();
  });

  it("renders Simple Mode friendly strings when simpleMode is active", () => {
    render(
      <SimpleModeContext.Provider value={{ simpleMode: true, setSimpleMode: vi.fn() }}>
        <ScanQrModal
          isOpen={true}
          onClose={onClose}
          onRefresh={onRefresh}
          onPairRequest={onPairRequest}
        />
      </SimpleModeContext.Provider>
    );

    expect(screen.getByText("Add Verified Contact")).toBeInTheDocument();
  });
});
