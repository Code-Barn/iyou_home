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
import MyContactQrModal from "../components/enclave/MyContactQrModal";
import { SimpleModeContext } from "../context/SimpleModeContext";
import { Profile } from "../lib/types";

const mockInvoke = vi.fn();
const mockWriteText = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

vi.mock("@tauri-apps/plugin-clipboard-manager", () => ({
  writeText: (...args: unknown[]) => mockWriteText(...args),
}));

describe("MyContactQrModal Component", () => {
  const mockProfiles: Profile[] = [
    {
      profile_id: "root-p0",
      profile_name: "Master Root Anchor",
      did: "did:key:z6MkuRoot0000000000000000000000000000000000000",
      derivation_index: 0,
      level: 0,
      is_system_reserved: true,
      nostr_pubkey_hex: "root_nostr_pubkey_0000",
    },
    {
      profile_id: "pers-p1",
      profile_name: "Personal Sovereign",
      did: "did:key:z6MkuPersonal1111111111111111111111111111111111",
      derivation_index: 1,
      level: 1,
      is_system_reserved: false,
      nostr_pubkey_hex: "personal_nostr_pubkey_1111",
    },
    {
      profile_id: "work-p2",
      profile_name: "Work Identity",
      did: "did:key:z6MkuWork2222222222222222222222222222222222222",
      derivation_index: 2,
      level: 2,
      is_system_reserved: false,
      nostr_pubkey_hex: "work_nostr_pubkey_2222",
    },
  ];

  beforeEach(() => {
    vi.clearAllMocks();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "render_qr_code") {
        return "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
      }
      return null;
    });
    mockWriteText.mockResolvedValue(undefined);
  });

  it("does not render when isOpen is false", () => {
    render(
      <MyContactQrModal
        isOpen={false}
        onClose={vi.fn()}
        profiles={mockProfiles}
      />
    );
    expect(screen.queryByTestId("my-contact-qr-modal")).not.toBeInTheDocument();
  });

  it("strictly excludes Level 0 Root Anchor from profile selection", async () => {
    render(
      <MyContactQrModal
        isOpen={true}
        onClose={vi.fn()}
        profiles={mockProfiles}
      />
    );

    // Level 0 must NOT be present in options
    expect(screen.queryByText(/Master Root Anchor/)).not.toBeInTheDocument();
    expect(screen.queryByText(/z6MkuRoot0000/)).not.toBeInTheDocument();

    // Level 1 and Level 2 must be present
    expect(screen.getAllByText(/Personal Sovereign/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Work Identity/).length).toBeGreaterThan(0);
  });

  it("defaults to Level 1 profile and requests QR code with canonical iyoucontact scheme", async () => {
    render(
      <MyContactQrModal
        isOpen={true}
        onClose={vi.fn()}
        profiles={mockProfiles}
      />
    );

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "render_qr_code",
        expect.objectContaining({
          data: expect.stringContaining("iyoucontact://add?"),
        })
      );
    });

    const callArgs = mockInvoke.mock.calls.find((c) => c[0] === "render_qr_code")?.[1];
    expect(callArgs.data).toContain("did=did%3Akey%3Az6MkuPersonal1111111111111111111111111111111111");
    expect(callArgs.data).toContain("name=Personal+Sovereign");
    expect(callArgs.data).toContain("pubkey=personal_nostr_pubkey_1111");

    // QR image should be displayed
    const img = await screen.findByAltText(/Contact QR code for Personal Sovereign/i);
    expect(img).toBeInTheDocument();
    expect(img).toHaveAttribute("src", expect.stringContaining("data:image/png;base64,"));

    // Quiet-zone wrapper must center the QR code symmetrically via inline-flex
    const quietZone = screen.getByTestId("contact-qr-quiet-zone");
    expect(quietZone).toHaveStyle({
      display: "inline-flex",
      alignItems: "center",
      justifyContent: "center",
      boxSizing: "border-box",
    });
  });

  it("allows switching profiles and re-generates contact QR code", async () => {
    render(
      <MyContactQrModal
        isOpen={true}
        onClose={vi.fn()}
        profiles={mockProfiles}
      />
    );

    const select = screen.getByRole("combobox");
    fireEvent.change(select, { target: { value: "work-p2" } });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenLastCalledWith(
        "render_qr_code",
        expect.objectContaining({
          data: expect.stringContaining("name=Work+Identity"),
        })
      );
    });
  });

  it("copies contact link to clipboard when clicking Copy Contact Link button", async () => {
    render(
      <MyContactQrModal
        isOpen={true}
        onClose={vi.fn()}
        profiles={mockProfiles}
      />
    );

    const copyBtn = screen.getByRole("button", { name: /Copy Contact Link/i });
    fireEvent.click(copyBtn);

    await waitFor(() => {
      expect(mockWriteText).toHaveBeenCalledWith(
        expect.stringContaining("iyoucontact://add?did=did%3Akey%3Az6MkuPersonal")
      );
    });

    expect(await screen.findByText(/✓ Copied Link/)).toBeInTheDocument();
  });

  it("renders Simple Mode friendly descriptions when simpleMode is active", () => {
    render(
      <SimpleModeContext.Provider value={{ simpleMode: true, setSimpleMode: vi.fn() }}>
        <MyContactQrModal
          isOpen={true}
          onClose={vi.fn()}
          profiles={mockProfiles}
        />
      </SimpleModeContext.Provider>
    );

    expect(
      screen.getByText(/Scan with another iyou device to establish a verified peer contact/i)
    ).toBeInTheDocument();
    expect(screen.queryByText(/Cryptographic peer contact/i)).not.toBeInTheDocument();
  });
});
