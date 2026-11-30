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
import ScanQrModal from "../components/enclave/ScanQrModal";
import { SimpleModeContext } from "../context/SimpleModeContext";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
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

  it("renders when isOpen is true and switches between camera and paste tabs", () => {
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
    expect(screen.getByRole("button", { name: /Camera/i })).toBeInTheDocument();

    const pasteTextarea = screen.getByPlaceholderText(/Paste iyoucontact:\/\/add\?did=\.\.\./i);
    expect(pasteTextarea).toBeInTheDocument();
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
