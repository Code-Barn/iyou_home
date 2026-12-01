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

import { useState, useEffect, useCallback } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { Profile, PeerContact, ChatPeerTarget } from "../../lib/types";
import PersonaMatrix from "./PersonaMatrix";
import ContactList from "./ContactList";
import DisclosureModal from "./DisclosureModal";
import MyContactQrModal from "./MyContactQrModal";
import ScanQrModal from "./ScanQrModal";
import GraduationWizard from "./GraduationWizard";
import TrustAssets from "../TrustAssets";
import PairQrModal from "../pairing/PairQrModal";
import RootCustodyWarningGate from "../pairing/RootCustodyWarningGate";
import EnclaveSegmentedPill from "../ui/EnclaveSegmentedPill";
import InfoTooltip from "../ui/InfoTooltip";
import { useSimpleMode } from "../../context/SimpleModeContext";

interface ProjectZeroProps {
  onRequestChat?: (target: ChatPeerTarget) => void;
  activeProfile?: Profile | null;
  setActiveProfile?: (profile: Profile | null) => void;
  isLocked?: boolean;
}

export default function ProjectZero({
  onRequestChat,
  setActiveProfile,
  isLocked = false,
}: ProjectZeroProps) {
  const { simpleMode } = useSimpleMode();
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [contacts, setContacts] = useState<PeerContact[]>([]);
  const [activeDid, setActiveDid] = useState<string | null>(null);
  const [subTab, setSubTab] = useState<"matrix" | "contacts" | "credentials">("matrix");
  const [showDisclosureModal, setShowDisclosureModal] = useState(false);
  const [showContactQrModal, setShowContactQrModal] = useState(false);
  const [showScanQrModal, setShowScanQrModal] = useState(false);
  const [showGraduationWizard, setShowGraduationWizard] = useState(false);
  const [showPairModal, setShowPairModal] = useState(false);
  const [showCustodyGate, setShowCustodyGate] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Fail-closed guard: dismiss all open modals when locked
  useEffect(() => {
    if (isLocked) {
      setShowDisclosureModal(false);
      setShowContactQrModal(false);
      setShowScanQrModal(false);
      setShowGraduationWizard(false);
      setShowPairModal(false);
      setShowCustodyGate(false);
    }
  }, [isLocked]);

  const fetchData = useCallback(async () => {
    setError(null);
    try {
      const [profilesList, contactsList, did] = await Promise.all([
        invoke<Profile[]>("list_profiles"),
        invoke<PeerContact[]>("list_contacts"),
        invoke<string | null>("get_active_did"),
      ]);
      setProfiles(profilesList || []);
      setContacts(contactsList || []);
      setActiveDid(did);
    } catch (err: any) {
      console.error("Failed to load Project Zero Enclave data:", err);
      setError(err.toString());
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchData();
  }, [fetchData]);

  // Live refresh whenever background iyou_link reconciliation or enclave unlock
  // updates profile metadata, without requiring a tab switch.
  useEffect(() => {
    let unlistenProfileChanged: (() => void) | undefined;
    let unlistenEnclaveUnlocked: (() => void) | undefined;

    try {
      Promise.resolve(
        listen("profile://changed", () => {
          void fetchData();
        }),
      )
        .then((fn) => {
          unlistenProfileChanged = fn;
        })
        .catch(() => {});
    } catch {
      // Non-Tauri / unit test runtime without event bridge
    }

    try {
      Promise.resolve(
        listen("enclave-unlocked", () => {
          void fetchData();
        }),
      )
        .then((fn) => {
          unlistenEnclaveUnlocked = fn;
        })
        .catch(() => {});
    } catch {
      // Non-Tauri / unit test runtime without event bridge
    }

    return () => {
      unlistenProfileChanged?.();
      unlistenEnclaveUnlocked?.();
    };
  }, [fetchData]);

  const anchorCount = profiles.filter(
    (p) => p.level === 0 || p.derivation_index === 0 || p.is_system_reserved,
  ).length;
  const personaCount = profiles.filter(
    (p) => (p.level === 1 || p.derivation_index === 1) && !p.is_system_reserved,
  ).length;
  const burnerCount = profiles.filter(
    (p) =>
      p.level >= 2 ||
      (p.derivation_index >= 2 && !p.is_system_reserved && p.level !== 0),
  ).length;

  return (
    <div className="component-container">
      {/* Top Banner with Project Zero Branding */}
      <div
        style={{
          background: "linear-gradient(135deg, #1e1b4b 0%, #312e81 50%, #4338ca 100%)",
          color: "white",
          padding: "1.5rem",
          borderRadius: "16px",
          marginBottom: "1.5rem",
          boxShadow: "0 4px 16px rgba(49, 46, 129, 0.25)",
          display: "flex",
          flexDirection: "column",
          gap: "1.15rem",
          width: "100%",
          boxSizing: "border-box",
        }}
      >
        {/* Row 1: Header + Posture Badge */}
        <div style={{ display: "flex", flexDirection: "column", gap: "0.35rem" }}>
          <div
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "0.4rem",
              background: "rgba(255, 255, 255, 0.15)",
              backdropFilter: "blur(4px)",
              padding: "0.25rem 0.75rem",
              borderRadius: "20px",
              fontSize: "0.8rem",
              fontWeight: 600,
              width: "fit-content",
              border: "1px solid rgba(255, 255, 255, 0.2)",
            }}
          >
            {simpleMode ? "🛡️ Secure Identity Vault Active" : "🛡️ Air-Gapped Zero Enclave Active"}
          </div>
          <h2
            style={{
              margin: "0.25rem 0 0",
              color: "white",
              borderBottom: "none",
              padding: 0,
              fontSize: "1.6rem",
            }}
          >
            Project Zero
          </h2>
          <p
            style={{
              margin: 0,
              color: "rgba(255, 255, 255, 0.8)",
              fontSize: "0.9rem",
            }}
          >
            {simpleMode
              ? "Manage Sovereign Profiles & Verified Peer Contacts"
              : "Multi-Tier Persona Matrix & Cryptographic Peer Trust Enclave"}
          </p>
        </div>

        {/* Row 2: Quick Actions Grid */}
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(145px, 1fr))",
            gap: "0.75rem",
            width: "100%",
          }}
        >
          <button
            type="button"
            data-testid="scan-qr-btn"
            onClick={() => !isLocked && setShowScanQrModal(true)}
            style={{
              padding: "0.6rem 0.9rem",
              background: "rgba(255, 255, 255, 0.15)",
              color: "white",
              border: "1px solid rgba(255, 255, 255, 0.25)",
              borderRadius: "8px",
              fontWeight: 600,
              fontSize: "0.85rem",
              cursor: isLocked ? "not-allowed" : "pointer",
              display: "inline-flex",
              alignItems: "center",
              justifyContent: "center",
              gap: "0.4rem",
              minHeight: "40px",
              transition: "all 0.15s ease",
            }}
          >
            <span>📷</span>
            <span>Scan QR</span>
          </button>
          <button
            type="button"
            data-testid="my-contact-qr-btn"
            onClick={() => !isLocked && setShowContactQrModal(true)}
            style={{
              padding: "0.6rem 0.9rem",
              background: "rgba(255, 255, 255, 0.15)",
              color: "white",
              border: "1px solid rgba(255, 255, 255, 0.25)",
              borderRadius: "8px",
              fontWeight: 600,
              fontSize: "0.85rem",
              cursor: isLocked ? "not-allowed" : "pointer",
              display: "inline-flex",
              alignItems: "center",
              justifyContent: "center",
              gap: "0.4rem",
              minHeight: "40px",
              transition: "all 0.15s ease",
            }}
          >
            <span>🪪</span>
            <span>My Contact QR</span>
          </button>
          <button
            type="button"
            data-testid="pair-phone-btn"
            onClick={() => setShowCustodyGate(true)}
            style={{
              padding: "0.6rem 0.9rem",
              background: "rgba(255, 255, 255, 0.15)",
              color: "white",
              border: "1px solid rgba(255, 255, 255, 0.25)",
              borderRadius: "8px",
              fontWeight: 600,
              fontSize: "0.85rem",
              cursor: "pointer",
              display: "inline-flex",
              alignItems: "center",
              justifyContent: "center",
              gap: "0.4rem",
              minHeight: "40px",
              transition: "all 0.15s ease",
            }}
          >
            <span>📱</span>
            <span>Pair Phone</span>
          </button>
          <button
            type="button"
            onClick={() => setShowGraduationWizard(true)}
            style={{
              padding: "0.6rem 0.9rem",
              background: "linear-gradient(135deg, #065f46 0%, #059669 100%)",
              color: "white",
              border: "1px solid rgba(255, 255, 255, 0.3)",
              borderRadius: "8px",
              fontWeight: 600,
              fontSize: "0.85rem",
              cursor: "pointer",
              display: "inline-flex",
              alignItems: "center",
              justifyContent: "center",
              gap: "0.4rem",
              boxShadow: "0 2px 6px rgba(0, 0, 0, 0.3)",
              minHeight: "40px",
              transition: "all 0.15s ease",
            }}
          >
            <span>👑</span>
            <span>Claim Custody</span>
          </button>
        </div>

        {/* Row 3: Full-width 4-stat Metrics Bar */}
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(4, 1fr)",
            background: "rgba(0, 0, 0, 0.25)",
            padding: "0.75rem 1rem",
            borderRadius: "10px",
            border: "1px solid rgba(255, 255, 255, 0.15)",
            width: "100%",
            boxSizing: "border-box",
            textAlign: "center",
          }}
        >
          <div>
            <div style={{ fontSize: "1.2rem", fontWeight: 700 }}>{anchorCount}</div>
            <div style={{ fontSize: "0.75rem", color: "#c7d2fe", marginTop: "0.1rem" }}>
              {simpleMode ? "Master Key (L0)" : "Anchor (L0)"}
            </div>
          </div>
          <div style={{ borderLeft: "1px solid rgba(255,255,255,0.15)" }}>
            <div style={{ fontSize: "1.2rem", fontWeight: 700 }}>{personaCount}</div>
            <div style={{ fontSize: "0.75rem", color: "#c7d2fe", marginTop: "0.1rem" }}>
              {simpleMode ? "Main Profile (L1)" : "Primary (L1)"}
            </div>
          </div>
          <div style={{ borderLeft: "1px solid rgba(255,255,255,0.15)" }}>
            <div style={{ fontSize: "1.2rem", fontWeight: 700 }}>{burnerCount}</div>
            <div style={{ fontSize: "0.75rem", color: "#c7d2fe", marginTop: "0.1rem", display: "inline-flex", alignItems: "center", justifyContent: "center" }}>
              <span>{simpleMode ? "Disposable Profiles (L2+)" : "Burners (L2+)"}</span>
              <InfoTooltip
                label="Disposable Profiles (L2+)"
                placement="bottom"
                content="Level 2+ personas are cryptographically isolated from your Level 0 Anchor and Level 1 Primary Persona. Create or discard them anytime without linking identities."
              />
            </div>
          </div>
          <div style={{ borderLeft: "1px solid rgba(255,255,255,0.15)" }}>
            <div style={{ fontSize: "1.2rem", fontWeight: 700 }}>{contacts.length}</div>
            <div style={{ fontSize: "0.75rem", color: "#c7d2fe", marginTop: "0.1rem" }}>
              {simpleMode ? "Saved Contacts" : "Contacts"}
            </div>
          </div>
        </div>
      </div>

      {error && <div className="error-message">{error}</div>}

      {/* Sub-Navigation Tabs */}
      <div
        style={{
          display: "flex",
          marginBottom: "1.5rem",
          borderBottom: "1px solid var(--border-card)",
          paddingBottom: "0.75rem",
        }}
      >
        <EnclaveSegmentedPill<"matrix" | "contacts" | "credentials">
          ariaLabel="Project Zero Views"
          value={subTab}
          onChange={(val) => setSubTab(val)}
          options={[
            {
              value: "matrix",
              label: `${simpleMode ? "Profiles" : "Persona Matrix"} (${profiles.length})`,
              icon: "🎭",
            },
            {
              value: "contacts",
              label: `${simpleMode ? "Contacts" : "Contact Enclave"} (${contacts.length})`,
              icon: "👥",
            },
            {
              value: "credentials",
              label: simpleMode ? "Verified Cards" : "Credentials",
              icon: "📜",
            },
          ]}
        />
      </div>

      {/* Content Rendering */}
      {loading ? (
        <div className="section" style={{ textAlign: "center", padding: "2rem" }}>
          <p className="muted">Loading Project Zero Enclave data...</p>
        </div>
      ) : (
        <>
          {subTab === "matrix" && (
            <PersonaMatrix
              profiles={profiles}
              activeDid={activeDid}
              onRefresh={fetchData}
              onSetActiveProfile={setActiveProfile}
            />
          )}

          {subTab === "contacts" && (
            <ContactList
              contacts={contacts}
              onRefresh={fetchData}
              onOpenDisclosure={() => setShowDisclosureModal(true)}
              onOpenChat={(target) => onRequestChat?.(target)}
            />
          )}

          {subTab === "credentials" && <TrustAssets />}
        </>
      )}

      {/* Dedicated Sovereign Contact QR Modal (Level 0 excluded) */}
      <MyContactQrModal
        isOpen={showContactQrModal}
        onClose={() => setShowContactQrModal(false)}
        profiles={profiles}
      />

      {/* Dedicated QR Scanner & Contact Ingest Modal */}
      <ScanQrModal
        isOpen={showScanQrModal}
        onClose={() => setShowScanQrModal(false)}
        onRefresh={fetchData}
        onPairRequest={() => {
          setShowCustodyGate(true);
        }}
      />

      {/* Selective Disclosure Modal */}
      <DisclosureModal
        isOpen={showDisclosureModal}
        onClose={() => setShowDisclosureModal(false)}
        profiles={profiles}
        contacts={contacts}
        onRefresh={fetchData}
      />

      {/* Sovereign Graduation Wizard */}
      <GraduationWizard
        isOpen={showGraduationWizard}
        onClose={() => setShowGraduationWizard(false)}
        onRefresh={fetchData}
      />

      {/* Full Companion Pairing (PairingManifestV2) Root Custody Gate */}
      <RootCustodyWarningGate
        open={showCustodyGate}
        onCancel={() => setShowCustodyGate(false)}
        onProceed={() => {
          setShowCustodyGate(false);
          setShowPairModal(true);
        }}
      />

      {/* Companion Device Pairing Modal */}
      <PairQrModal
        open={showPairModal}
        onClose={() => setShowPairModal(false)}
        onPaired={fetchData}
      />
    </div>
  );
}
