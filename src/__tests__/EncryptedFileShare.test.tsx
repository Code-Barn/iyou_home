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
import EncryptedFileSharePanel from "../components/EncryptedFileSharePanel";
import QuickDispatchModal from "../components/QuickDispatchModal";
import { Profile } from "../lib/types";

const mockInvoke = vi.hoisted(() => vi.fn());
const mockOpen = vi.hoisted(() => vi.fn());
const mockWriteText = vi.hoisted(() => vi.fn());
const mockListen = vi.hoisted(() => vi.fn());
const shareEventHandlers = vi.hoisted(
  () => ({} as Record<string, ((event: { payload: unknown }) => void)[]>),
);

vi.mock("@tauri-apps/api/core", () => ({
  invoke: mockInvoke,
}));

vi.mock("@tauri-apps/plugin-dialog", () => ({
  open: mockOpen,
}));

vi.mock("@tauri-apps/plugin-clipboard-manager", () => ({
  writeText: mockWriteText,
}));

vi.mock("@tauri-apps/api/webview", () => ({
  getCurrentWebview: () => ({
    onDragDropEvent: vi.fn().mockResolvedValue(() => {}),
  }),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: (...args: unknown[]) => mockListen(...args),
}));

const L1_PROFILE: Profile = {
  profile_id: "primary",
  profile_name: "Primary Persona",
  derivation_index: 1,
  did: "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
  level: 1,
  is_system_reserved: false,
  active: true,
  nostr_pubkey_hex: "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d",
};

const L0_ANCHOR: Profile = {
  profile_id: "anchor",
  profile_name: "Anchor Sanctum",
  derivation_index: 0,
  did: "did:key:z6Mkaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  level: 0,
  is_system_reserved: true,
  active: true,
};

describe("EncryptedFileSharePanel (file.iyou.me)", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
    mockOpen.mockReset();
    mockWriteText.mockReset();
    mockListen.mockReset();
    for (const key of Object.keys(shareEventHandlers)) delete shareEventHandlers[key];
    mockListen.mockImplementation(
      (event: string, cb: (e: { payload: unknown }) => void) => {
        (shareEventHandlers[event] ??= []).push(cb);
        return Promise.resolve(() => {});
      },
    );
  });

  it("blocks Level 0 Anchor identity from creating encrypted shares", () => {
    render(<EncryptedFileSharePanel activeProfile={L0_ANCHOR} />);
    expect(screen.getByTestId("file-share-level0-warning")).toBeInTheDocument();

    fireEvent.change(screen.getByTestId("file-share-path-input"), {
      target: { value: "/tmp/example.pdf" },
    });
    expect(screen.getByTestId("file-share-submit-btn")).toBeDisabled();
  });

  it("invokes create_encrypted_file_share with passphrase, expiry, burn-after-1, and copies link", async () => {
    const shareUrl =
      "https://file.iyou.me/d/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#pw.salt123456789012345678.wrappeddek01234567890123456789012345678901234567890123";
    mockOpen.mockResolvedValue("/Users/demo/project-folder");
    mockWriteText.mockResolvedValue(undefined);
    mockInvoke.mockResolvedValue({
      share_url: shareUrl,
      blossom_sha256: "a".repeat(64),
      payload_type: "DIRECTORY",
      encrypted_size_bytes: 128000,
      chunk_count: 1,
      local_pinned: true,
      remote_uploaded: true,
      registered: true,
      sender_did: L1_PROFILE.did,
      passphrase_protected: true,
      share_id: "share-uuid-1",
    });

    render(<EncryptedFileSharePanel activeProfile={L1_PROFILE} />);

    // Pick folder via native Tauri dialog
    fireEvent.click(screen.getByTestId("file-share-pick-folder-btn"));
    await waitFor(() => {
      expect(mockOpen).toHaveBeenCalledWith(
        expect.objectContaining({ directory: true, multiple: false }),
      );
      expect(screen.getByTestId("file-share-path-input")).toHaveValue(
        "/Users/demo/project-folder",
      );
    });

    // Configure optional passphrase, 24h expiry, and burn-after-1 download
    fireEvent.change(screen.getByTestId("file-share-passphrase-input"), {
      target: { value: "my-secret-passphrase" },
    });
    fireEvent.click(screen.getByTestId("file-share-expiry-24h"));
    fireEvent.click(screen.getByTestId("file-share-burn-toggle"));

    fireEvent.click(screen.getByTestId("file-share-submit-btn"));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("create_encrypted_file_share", {
        sourcePath: "/Users/demo/project-folder",
        passphrase: "my-secret-passphrase",
        expiresInHours: 24,
        maxDownloads: 1,
        uploadRemote: true,
        profileId: "primary",
      });
    });

    // Status badges and ready-to-copy URL render
    expect(screen.getByTestId("badge-local-pinned")).toBeInTheDocument();
    expect(screen.getByTestId("badge-remote-uploaded")).toBeInTheDocument();
    expect(screen.getByTestId("badge-registered")).toBeInTheDocument();
    expect(screen.getByTestId("file-share-url-output")).toHaveValue(shareUrl);
    // Passphrase input cleared from React state after sealing
    expect(screen.getByTestId("file-share-passphrase-input")).toHaveValue("");

    // One-click clipboard copy
    fireEvent.click(screen.getByTestId("file-share-copy-btn"));
    await waitFor(() => {
      expect(mockWriteText).toHaveBeenCalledWith(shareUrl);
    });
  });

  it("mounts as the Encrypted Share tab inside QuickDispatchModal", () => {
    render(
      <QuickDispatchModal isOpen={true} onClose={() => {}} activeProfile={L1_PROFILE} />,
    );
    fireEvent.click(screen.getByTestId("dispatch-tab-file-share"));
    expect(screen.getByTestId("encrypted-file-share-panel")).toBeInTheDocument();
  });

  it("opens directly onto the Encrypted Share tab via initialTab='share'", async () => {
    render(
      <QuickDispatchModal
        isOpen={true}
        initialTab="share"
        onClose={() => {}}
        activeProfile={L1_PROFILE}
      />,
    );
    expect(await screen.findByTestId("encrypted-file-share-panel")).toBeInTheDocument();
  });

  it("renders enclave://share-progress telemetry as Chunk X / Y", async () => {
    render(<EncryptedFileSharePanel activeProfile={L1_PROFILE} />);

    await waitFor(() => {
      expect(shareEventHandlers["enclave://share-progress"]?.length).toBeGreaterThan(0);
    });
    act(() => {
      shareEventHandlers["enclave://share-progress"].forEach((h) =>
        h({
          payload: {
            chunk: 2,
            total_chunks: 3,
            bytes_processed: 8_388_608,
            total_bytes: 9_437_184,
          },
        }),
      );
    });

    const progress = await screen.findByTestId("share-progress");
    expect(progress).toHaveTextContent(/Chunk 2 \/ 3/);
    expect(progress).toHaveTextContent(/8\.00 MB \/ 9\.00 MB/);
  });
});
