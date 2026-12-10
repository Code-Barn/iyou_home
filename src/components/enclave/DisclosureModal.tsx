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

import { useState, useEffect, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { Profile, PeerContact } from "../../lib/types";
import { useSimpleMode } from "../../context/SimpleModeContext";

interface DisclosureModalProps {
  isOpen: boolean;
  onClose: () => void;
  profiles: Profile[];
  contacts: PeerContact[];
  onRefresh: () => void | Promise<void>;
}

/**
 * Email categories disclosed by default for each trust tier.
 *
 * `Level1` peers are omitted by default: a disclosure card is a durable signed
 * artifact that a peer can retain and correlate, so email is never volunteered
 * to an unvetted peer without the user explicitly opting in per-credential.
 */
const TIER_DEFAULT_EMAIL_CATEGORIES: Record<string, string[]> = {
  level0: ["personal"],
  // Normalized `Level0_5` / `level0_5` collapses to `level05` (the underscore is
  // stripped), which is why this key is not spelled `level0_5`.
  level05: ["work"],
  level1: [],
};

/**
 * Normalize a trust tier to a stable comparison key.
 *
 * Wire values are dual-cased across the codebase: the Rust `TrustLevel` enum
 * serializes `Level0` / `Level0_5` / `Level1`, while stored contacts and older
 * fixtures use `level0` / `level0_5` / `level1`. Lowercasing and stripping
 * non-alphanumerics collapses `Level0_5` and `level0_5` to the same key.
 */
function normalizeTrustLevel(trustLevel: string | undefined | null): string {
  return String(trustLevel || "")
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");
}

/** Categories defaulted for a contact's trust tier; unknown tiers disclose nothing. */
export function defaultEmailCategoriesForTrustLevel(
  trustLevel: string | undefined | null,
): string[] {
  return TIER_DEFAULT_EMAIL_CATEGORIES[normalizeTrustLevel(trustLevel)] ?? [];
}

interface EmailOwnershipCredentialOption {
  vc_id: string;
  email: string | null;
  email_type: string;
  verified_at: string | null;
}

/**
 * Project EmailOwnershipCredential rows into selectable options.
 *
 * Only credentials whose `type` array includes `EmailOwnershipCredential` are
 * returned; `email_type` and `verified_at` are read from `raw_payload` because
 * the vault's credential row carries no dedicated column for them. Rows with an
 * unparseable payload are skipped rather than surfaced as blank rows.
 */
export function toEmailOwnershipOptions(
  creds: Array<Record<string, unknown>>,
): EmailOwnershipCredentialOption[] {
  const out: EmailOwnershipCredentialOption[] = [];
  for (const cred of creds || []) {
    const rawPayload = typeof cred?.raw_payload === "string" ? cred.raw_payload : "";
    let parsed: Record<string, any> | null = null;
    try {
      parsed = rawPayload ? JSON.parse(rawPayload) : null;
    } catch {
      parsed = null;
    }
    if (!parsed) continue;

    const rawTypes: unknown[] = Array.isArray(parsed.type)
      ? parsed.type
      : typeof parsed.type === "string"
        ? [parsed.type]
        : [];

    const isEmailOwnership =
      cred?.credential_type === "EmailOwnershipCredential" ||
      rawTypes.includes("EmailOwnershipCredential");
    if (!isEmailOwnership) continue;

    const subject =
      parsed.credentialSubject && typeof parsed.credentialSubject === "object"
        ? parsed.credentialSubject
        : {};

    out.push({
      vc_id: String(cred.vc_id ?? ""),
      email: typeof subject.email === "string" && subject.email ? subject.email : null,
      email_type:
        typeof subject.email_type === "string" && subject.email_type
          ? subject.email_type.toLowerCase()
          : "unknown",
      verified_at:
        typeof subject.verified_at === "string" && subject.verified_at
          ? subject.verified_at
          : null,
    });
  }
  return out;
}

export default function DisclosureModal({
  isOpen,
  onClose,
  profiles,
  contacts,
  onRefresh,
}: DisclosureModalProps) {
  const { simpleMode } = useSimpleMode();
  const [activeTab, setActiveTab] = useState<"generate" | "import">("generate");

  // Guard: Level 0 Master Root Anchor must NEVER be exposed or used for signing
  const signableProfiles = profiles.filter(
    (p) => p.level >= 1 && p.derivation_index >= 1,
  );

  // Tab 1 (Generate) State
  const defaultProfile =
    signableProfiles.find((p) => p.level === 1 || p.derivation_index === 1) ||
    signableProfiles[0] ||
    null;
  const [signingProfileId, setSigningProfileId] = useState<string>(
    defaultProfile?.profile_id || "",
  );
  const [displayName, setDisplayName] = useState("");
  const [targetPeerDid, setTargetPeerDid] = useState("");
  const [selectedTier, setSelectedTier] = useState<string>("Tier 0 Inner Circle");
  const [selectedPersonaAliases, setSelectedPersonaAliases] = useState<string[]>([]);
  const [additionalAliases, setAdditionalAliases] = useState("");
  const [generatedCardJson, setGeneratedCardJson] = useState<string | null>(null);
  const [isGenerating, setIsGenerating] = useState(false);
  const [generateError, setGenerateError] = useState<string | null>(null);
  const [copySuccess, setCopySuccess] = useState(false);

  // EmailOwnershipCredential disclosure state
  const [emailOptions, setEmailOptions] = useState<EmailOwnershipCredentialOption[]>([]);
  const [selectedEmailVcIds, setSelectedEmailVcIds] = useState<string[]>([]);

  // Resolve the target contact from the free-text DID field so email defaults
  // follow the *contact's* trust tier rather than the cosmetic tier dropdown.
  const targetContact = contacts.find(
    (c) => c.peer_id === targetPeerDid.trim(),
  );
  const targetTrustLevel = targetContact?.trust_level ?? null;

  // Load EmailOwnershipCredentials for the signing persona whenever it changes,
  // scoped to credentials linked to the active profile (or unassigned credentials).
  useEffect(() => {
    let cancelled = false;
    if (!signingProfileId) {
      setEmailOptions([]);
      return;
    }
    const load = async () => {
      try {
        const creds = await invoke<Array<Record<string, unknown>>>("get_credentials", {
          profileId: signingProfileId,
        });
        if (!cancelled) {
          const allOptions = toEmailOwnershipOptions(creds || []);
          const currentProfile = profiles.find((p) => p.profile_id === signingProfileId);
          const activeLinkedIds = currentProfile?.linked_credential_ids ?? [];
          const assignedToOtherIds = new Set(
            profiles
              .filter((p) => p.profile_id !== signingProfileId)
              .flatMap((p) => p.linked_credential_ids ?? []),
          );

          const scopedOptions =
            activeLinkedIds.length > 0
              ? allOptions.filter((opt) => activeLinkedIds.includes(opt.vc_id))
              : allOptions.filter((opt) => !assignedToOtherIds.has(opt.vc_id));

          setEmailOptions(scopedOptions);
        }
      } catch {
        // A missing/failed credential read must not block card generation;
        // the card simply discloses no email claims.
        if (!cancelled) setEmailOptions([]);
      }
    };
    load();
    return () => {
      cancelled = true;
    };
  }, [signingProfileId, profiles]);

  /**
   * Apply trust-tier defaults for the current disclosure context.
   *
   * The context is the pair (target contact, available credential set). Keying on
   * both — rather than on the contact alone — matters because the credential
   * fetch is async: if the user picks a contact *before* `get_credentials`
   * resolves, keying on the contact alone would latch the empty selection and
   * permanently skip the tier default once the credentials arrived.
   *
   * Re-applying is skipped while the context is unchanged, so manual checkbox
   * toggles within one contact survive re-renders and credential refetches.
   */
  const emailContextKey = `${signingProfileId}::${targetContact?.peer_id ?? "none"}::${emailOptions
    .map((o) => o.vc_id)
    .join(",")}`;
  const lastEmailContextRef = useRef<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    if (lastEmailContextRef.current === emailContextKey) return;
    lastEmailContextRef.current = emailContextKey;

    // A new context supersedes any manual overrides from the previous one.
    const defaults = defaultEmailCategoriesForTrustLevel(targetTrustLevel);
    setSelectedEmailVcIds(
      emailOptions.filter((o) => defaults.includes(o.email_type)).map((o) => o.vc_id),
    );
  }, [isOpen, emailContextKey, emailOptions, targetTrustLevel]);

  // Tab 2 (Import) State
  const [importJsonText, setImportJsonText] = useState("");
  const [isImporting, setIsImporting] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [importSuccess, setImportSuccess] = useState<PeerContact | null>(null);

  useEffect(() => {
    if (!signingProfileId && signableProfiles.length > 0) {
      const preferred =
        signableProfiles.find((p) => p.level === 1 || p.derivation_index === 1) ||
        signableProfiles[0];
      if (preferred) {
        setSigningProfileId(preferred.profile_id);
      }
    }
  }, [signableProfiles, signingProfileId]);

  if (!isOpen) return null;

  const copyToClipboard = async (text: string) => {
    try {
      await writeText(text);
      setCopySuccess(true);
      setTimeout(() => setCopySuccess(false), 2500);
    } catch {
      try {
        await navigator.clipboard.writeText(text);
        setCopySuccess(true);
        setTimeout(() => setCopySuccess(false), 2500);
      } catch (e) {
        console.error("Clipboard copy failed:", e);
      }
    }
  };

  const handleTogglePersonaAlias = (aliasToken: string) => {
    setSelectedPersonaAliases((prev) =>
      prev.includes(aliasToken)
        ? prev.filter((a) => a !== aliasToken)
        : [...prev, aliasToken],
    );
  };

  const handleToggleEmailCredential = (vcId: string) => {
    setSelectedEmailVcIds((prev) =>
      prev.includes(vcId) ? prev.filter((id) => id !== vcId) : [...prev, vcId],
    );
  };

  const handleGenerateCard = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsGenerating(true);
    setGenerateError(null);
    setGeneratedCardJson(null);

    // Collect all aliases to disclose
    const extra = additionalAliases
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    const allAliases = Array.from(
      new Set([...selectedPersonaAliases, ...extra]),
    );

    // Only explicitly-selected email claims are attached. Manual deselection
    // of a trust-tier default is honored here, since this reads the live
    // checkbox state rather than recomputing the tier default.
    const selectedEmailCredentials = emailOptions
      .filter((o) => selectedEmailVcIds.includes(o.vc_id))
      .map((o) => ({
        vc_id: o.vc_id,
        email: o.email,
        email_type: o.email_type,
        verified_at: o.verified_at,
      }));

    const selectedProfile =
      signableProfiles.find((p) => p.profile_id === signingProfileId) ||
      signableProfiles.find((p) => p.level === 1 || p.derivation_index === 1) ||
      signableProfiles[0] ||
      null;

    if (!selectedProfile) {
      setGenerateError(
        "Cannot issue card: a Level 1+ persona is required. Master Root Anchor (Level 0) cannot sign peer disclosures."
      );
      setIsGenerating(false);
      return;
    }
    const name =
      displayName.trim() || selectedProfile?.profile_name || "Sovereign Peer";

    try {
      const cardJson = await invoke<string>("generate_disclosure_card", {
        profileId: selectedProfile?.profile_id || null,
        targetPeerDid: targetPeerDid.trim() || null,
        displayName: name,
        disclosedAliases: allAliases,
        tier: selectedTier,
        disclosedEmailCredentials: selectedEmailCredentials,
      });

      const parsed = JSON.parse(cardJson);
      setGeneratedCardJson(JSON.stringify(parsed, null, 2));
    } catch (err: any) {
      setGenerateError(err.toString());
    } finally {
      setIsGenerating(false);
    }
  };

  const handleImportCard = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!importJsonText.trim()) {
      setImportError("Please paste a disclosure card JSON payload.");
      return;
    }
    setIsImporting(true);
    setImportError(null);
    setImportSuccess(null);

    try {
      const storedContact = await invoke<PeerContact>("import_disclosure_card", {
        cardJson: importJsonText.trim(),
        disclosureJson: importJsonText.trim(),
        disclosure_json: importJsonText.trim(),
      });

      setImportSuccess(storedContact);
      setImportJsonText("");
      await onRefresh();
    } catch (err: any) {
      setImportError(err.toString());
    } finally {
      setIsImporting(false);
    }
  };

  const handleDownloadJson = () => {
    if (!generatedCardJson) return;
    const blob = new Blob([generatedCardJson], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `disclosure_card_${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div
        className="modal-content"
        onClick={(e) => e.stopPropagation()}
        style={{
          maxWidth: "720px",
          width: "95%",
          background: "var(--surface-card)",
          border: "1px solid var(--border-card)",
          borderRadius: "12px",
          color: "var(--text-primary)",
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: "1rem",
            borderBottom: "1px solid var(--border-card)",
            paddingBottom: "0.75rem",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <span style={{ fontSize: "1.4rem" }}>🪪</span>
            <h3 style={{ margin: 0, color: "var(--text-primary)" }}>Selective Disclosure Cards</h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            style={{
              background: "none",
              border: "none",
              boxShadow: "none",
              fontSize: "1.2rem",
              cursor: "pointer",
              color: "var(--text-muted)",
              padding: "0.2rem 0.5rem",
            }}
          >
            ✕
          </button>
        </div>

        {/* Modal Tab Switcher */}
        <div
          style={{
            display: "flex",
            gap: "0.5rem",
            marginBottom: "1.25rem",
            borderBottom: "1px solid var(--border-card)",
            paddingBottom: "0.5rem",
          }}
        >
          <button
            type="button"
            onClick={() => {
              setActiveTab("generate");
              setGenerateError(null);
            }}
            style={{
              padding: "0.5rem 1rem",
              background: activeTab === "generate" ? "var(--pill-active-bg)" : "var(--surface-subtle)",
              color: activeTab === "generate" ? "var(--pill-active-fg)" : "var(--text-secondary)",
              border: "1px solid " + (activeTab === "generate" ? "var(--accent-violet)" : "var(--border-card)"),
              borderRadius: "6px",
              fontWeight: 600,
              fontSize: "0.85rem",
              cursor: "pointer",
            }}
          >
            Generate Disclosure Card
          </button>
          <button
            type="button"
            onClick={() => {
              setActiveTab("import");
              setImportError(null);
            }}
            style={{
              padding: "0.5rem 1rem",
              background: activeTab === "import" ? "var(--pill-active-bg)" : "var(--surface-subtle)",
              color: activeTab === "import" ? "var(--pill-active-fg)" : "var(--text-secondary)",
              border: "1px solid " + (activeTab === "import" ? "var(--accent-violet)" : "var(--border-card)"),
              borderRadius: "6px",
              fontWeight: 600,
              fontSize: "0.85rem",
              cursor: "pointer",
            }}
          >
            Import Peer Card
          </button>
        </div>

        {/* TAB 1: GENERATE */}
        {activeTab === "generate" && (
          <div>
            <p style={{ fontSize: "0.85rem", color: "var(--text-muted)", marginTop: 0 }}>
              Issue a cryptographically signed Verifiable Attestation Card to
              introduce yourself to a peer and selectively disclose aliases and
              burner keys.
            </p>

            {generateError && <div className="error-message">{generateError}</div>}

            {signableProfiles.length === 0 ? (
              <div
                style={{
                  padding: "1.25rem",
                  background: "var(--surface-subtle)",
                  borderRadius: "8px",
                  border: "1px dashed var(--border-card)",
                  color: "var(--text-muted)",
                  textAlign: "center",
                }}
              >
                <div style={{ fontSize: "1.5rem", marginBottom: "0.4rem" }}>🛡️</div>
                <div style={{ color: "var(--text-primary)", fontWeight: 600 }}>
                  No Signable Personas Available
                </div>
                <p style={{ fontSize: "0.82rem", margin: "0.4rem 0 0 0" }}>
                  The Master Root Anchor (Level 0) cannot be used to sign peer disclosures.
                  Create a Primary Persona (Level 1) or Disposable Profile to issue attestation cards.
                </p>
              </div>
            ) : (
              <form onSubmit={handleGenerateCard}>
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "1fr 1fr",
                    gap: "1rem",
                    marginBottom: "1rem",
                  }}
                >
                  <div className="form-group" style={{ margin: 0 }}>
                    <label style={{ color: "var(--text-secondary)" }}>Signing Profile</label>
                    <select
                      value={signingProfileId}
                      onChange={(e) => {
                        setSigningProfileId(e.target.value);
                        const p = signableProfiles.find(
                          (prof) => prof.profile_id === e.target.value,
                        );
                        if (p && !displayName) {
                          setDisplayName(p.profile_name);
                        }
                      }}
                      style={{
                        padding: "0.6rem",
                        borderRadius: "6px",
                        background: "var(--surface-sunken)",
                        border: "1px solid var(--border-card)",
                        color: "var(--text-primary)",
                        fontSize: "0.88rem",
                      }}
                    >
                      {signableProfiles.map((p) => (
                        <option key={p.profile_id} value={p.profile_id}>
                          {p.profile_name}{" "}
                          {simpleMode
                            ? p.level === 1
                              ? "(Main Profile)"
                              : "(Extra Profile)"
                            : p.level === 1
                              ? "(L1 Primary)"
                              : `(L${p.level} Alias, #${p.derivation_index})`}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="form-group" style={{ margin: 0 }}>
                    <label style={{ color: "var(--text-secondary)" }}>Trust Circle</label>
                    <select
                      value={selectedTier}
                      onChange={(e) => setSelectedTier(e.target.value)}
                      style={{
                        padding: "0.6rem",
                        borderRadius: "6px",
                        background: "var(--surface-sunken)",
                        border: "1px solid var(--border-card)",
                        color: "var(--text-primary)",
                        fontSize: "0.88rem",
                      }}
                    >
                      <option value="Tier 0 Inner Circle">
                        {simpleMode
                          ? "Inner Circle"
                          : "Inner Circle · 0 (Trust Root)"}
                      </option>
                      <option value="Tier 0.5 Trusted Alliance">
                        {simpleMode
                          ? "Trusted Contact"
                          : "Trusted Alliance · 0.5 (Selective Alias Unmasking)"}
                      </option>
                    </select>
                  </div>
                </div>

                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "1fr 1fr",
                    gap: "1rem",
                    marginBottom: "1rem",
                  }}
                >
                  <div className="form-group" style={{ margin: 0 }}>
                    <label style={{ color: "var(--text-secondary)" }}>Display Name to Disclose</label>
                    <input
                      type="text"
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      placeholder="e.g. Alice (Lead Anon)"
                      style={{
                        background: "var(--surface-sunken)",
                        border: "1px solid var(--border-card)",
                        color: "var(--text-primary)",
                      }}
                    />
                  </div>

                  <div className="form-group" style={{ margin: 0 }}>
                    <label style={{ color: "var(--text-secondary)" }}>Target Peer DID (Optional)</label>
                    <input
                      type="text"
                      value={targetPeerDid}
                      onChange={(e) => setTargetPeerDid(e.target.value)}
                      placeholder="did:key:z6MkTargetPeer... or blank"
                      list="contacts-list"
                      style={{
                        background: "var(--surface-sunken)",
                        border: "1px solid var(--border-card)",
                        color: "var(--text-primary)",
                      }}
                    />
                    <datalist id="contacts-list">
                      {contacts.map((c) => (
                        <option key={c.peer_id} value={c.peer_id}>
                          {c.display_name}
                        </option>
                      ))}
                    </datalist>
                  </div>
                </div>

                {/* Personas & Aliases Checkboxes (Level 0 Strictly Excluded) */}
                <div className="form-group" style={{ marginBottom: "1rem" }}>
                  <label style={{ color: "var(--text-secondary)" }}>
                    Select Identities & Aliases to Include in this Disclosure:
                  </label>
                  <div
                    style={{
                      background: "var(--surface-sunken)",
                      padding: "0.75rem",
                      borderRadius: "6px",
                      border: "1px solid var(--border-card)",
                      maxHeight: "180px",
                      overflowY: "auto",
                      display: "flex",
                      flexDirection: "column",
                      gap: "0.5rem",
                    }}
                  >
                    {signableProfiles.map((p) => {
                      const isChecked = selectedPersonaAliases.includes(p.did);
                      return (
                        <label
                          key={p.profile_id}
                          style={{
                            display: "flex",
                            alignItems: "flex-start",
                            gap: "0.5rem",
                            fontSize: "0.85rem",
                            cursor: "pointer",
                            padding: "0.35rem 0.5rem",
                            borderRadius: "4px",
                            background: isChecked ? "rgba(124, 58, 237, 0.18)" : "transparent",
                            color: "var(--text-primary)",
                          }}
                        >
                          <input
                            type="checkbox"
                            checked={isChecked}
                            onChange={() => handleTogglePersonaAlias(p.did)}
                            style={{ marginTop: "0.2rem" }}
                          />
                          <div>
                            <strong>{p.profile_name}</strong>{" "}
                            <span style={{ color: "var(--text-muted)", fontSize: "0.75rem" }}>
                              {simpleMode
                                ? p.level === 1
                                  ? "(Main Profile)"
                                  : "(Disposable Profile)"
                                : `(Level ${p.level}, #${p.derivation_index})`}
                            </span>
                            {!simpleMode && (
                              <div
                                style={{
                                  fontFamily: "monospace",
                                  fontSize: "0.75rem",
                                  color: "var(--text-mono)",
                                  wordBreak: "break-all",
                                }}
                              >
                                DID: {p.did}
                              </div>
                            )}
                            {!simpleMode && p.nostr_pubkey_hex && (
                              <div
                                style={{
                                  fontFamily: "monospace",
                                  fontSize: "0.7rem",
                                  color: "var(--text-muted)",
                                }}
                              >
                                Nostr Hex: {p.nostr_pubkey_hex.slice(0, 24)}...
                              </div>
                            )}
                          </div>
                        </label>
                      );
                    })}
                  </div>
                </div>

                <div className="form-group" style={{ marginBottom: "1.25rem" }}>
                  <label style={{ color: "var(--text-secondary)" }}>
                    Email Ownership Claims to Disclose (optional)
                  </label>
                  <div
                    className="email-ownership-selector"
                    style={{
                      background: "var(--surface-sunken)",
                      padding: "0.75rem",
                      borderRadius: "6px",
                      border: "1px solid var(--border-card)",
                      maxHeight: "180px",
                      overflowY: "auto",
                      display: "flex",
                      flexDirection: "column",
                      gap: "0.5rem",
                    }}
                  >
                    {emailOptions.length === 0 ? (
                      <span style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}>
                        No EmailOwnershipCredentials stored for this persona.
                      </span>
                    ) : (
                      emailOptions.map((opt) => {
                        const isChecked = selectedEmailVcIds.includes(opt.vc_id);
                        return (
                          <label
                            key={opt.vc_id}
                            data-testid="email-credential-option"
                            style={{
                              display: "flex",
                              alignItems: "flex-start",
                              gap: "0.5rem",
                              fontSize: "0.85rem",
                              cursor: "pointer",
                              padding: "0.35rem 0.5rem",
                              borderRadius: "4px",
                              background: isChecked ? "rgba(124, 58, 237, 0.18)" : "transparent",
                              color: "var(--text-primary)",
                            }}
                          >
                            <input
                              type="checkbox"
                              checked={isChecked}
                              onChange={() => handleToggleEmailCredential(opt.vc_id)}
                              style={{ marginTop: "0.2rem" }}
                            />
                            <div>
                              <strong data-testid={`disclosure-email-option-${opt.vc_id}`}>
                                {opt.email ?? "— email not disclosed —"}
                              </strong>{" "}
                              <span style={{ color: "var(--text-muted)", fontSize: "0.75rem" }}>
                                ({opt.email_type})
                              </span>
                              {opt.verified_at && (
                                <div
                                  style={{
                                    fontSize: "0.7rem",
                                    color: "var(--text-muted)",
                                  }}
                                >
                                  Verified: {opt.verified_at}
                                </div>
                              )}
                            </div>
                          </label>
                        );
                      })
                    )}
                  </div>
                  {targetTrustLevel ? (
                    <p
                      className="muted"
                      style={{ fontSize: "0.75rem", marginTop: "0.35rem", color: "var(--text-muted)" }}
                    >
                      Defaults applied for {String(targetTrustLevel)}. You can toggle
                      any claim before signing.
                    </p>
                  ) : (
                    <p
                      className="muted"
                      style={{ fontSize: "0.75rem", marginTop: "0.35rem", color: "var(--text-muted)" }}
                    >
                      Select a known contact to apply trust-tier defaults, or
                      toggle claims manually.
                    </p>
                  )}
                </div>

                <div className="form-group" style={{ marginBottom: "1.25rem" }}>
                  <label style={{ color: "var(--text-secondary)" }}>Additional Custom Aliases / Nostr Pubkeys (optional)</label>
                  <textarea
                    value={additionalAliases}
                    onChange={(e) => setAdditionalAliases(e.target.value)}
                    placeholder="one_alias_per_line or comma separated"
                    rows={2}
                    style={{
                      background: "var(--surface-sunken)",
                      border: "1px solid var(--border-card)",
                      color: "var(--text-mono)",
                    }}
                  />
                </div>

                <div
                  style={{
                    display: "flex",
                    justifyContent: "flex-end",
                    gap: "0.75rem",
                  }}
                >
                  <button
                    type="submit"
                    disabled={isGenerating}
                    style={{
                      padding: "0.6rem 1.25rem",
                      background: "var(--accent-violet)",
                      color: "white",
                      border: "none",
                      borderRadius: "6px",
                      fontWeight: 600,
                      cursor: isGenerating ? "not-allowed" : "pointer",
                      opacity: isGenerating ? 0.6 : 1,
                    }}
                  >
                    {isGenerating ? "Signing Attestation..." : "Generate Signed Card"}
                  </button>
                </div>
              </form>
            )}

            {/* Generated Output */}
            {generatedCardJson && (
              <div
                style={{
                  marginTop: "1.5rem",
                  padding: "1rem",
                  background: "var(--surface-sunken)",
                  borderRadius: "8px",
                  border: "1px solid var(--border-card)",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    marginBottom: "0.5rem",
                    flexWrap: "wrap",
                    gap: "0.5rem",
                  }}
                >
                  <strong style={{ color: "var(--status-unlocked)" }}>
                    ✓ Signed Attestation Card Payload Ready
                  </strong>
                  <div style={{ display: "flex", gap: "0.5rem" }}>
                    <button
                      type="button"
                      onClick={handleDownloadJson}
                      style={{
                        padding: "0.3rem 0.75rem",
                        fontSize: "0.8rem",
                        background: "var(--surface-subtle)",
                        border: "1px solid var(--border-card)",
                        color: "var(--text-primary)",
                        borderRadius: "4px",
                        cursor: "pointer",
                      }}
                    >
                      💾 Download JSON
                    </button>
                    <button
                      type="button"
                      onClick={() => copyToClipboard(generatedCardJson)}
                      style={{
                        padding: "0.3rem 0.75rem",
                        fontSize: "0.8rem",
                        background: "var(--status-unlocked)",
                        color: "white",
                        border: "none",
                        borderRadius: "4px",
                        cursor: "pointer",
                        fontWeight: 600,
                      }}
                    >
                      {copySuccess ? "✓ Copied!" : "📋 Copy Payload"}
                    </button>
                  </div>
                </div>

                <pre
                  className="json-display"
                  style={{
                    maxHeight: "250px",
                    fontSize: "0.8rem",
                    background: "var(--surface-sunken)",
                    border: "1px solid var(--border-card)",
                    color: "var(--text-mono)",
                  }}
                >
                  {generatedCardJson}
                </pre>
              </div>
            )}
          </div>
        )}

        {/* TAB 2: IMPORT */}
        {activeTab === "import" && (
          <div>
            <p style={{ fontSize: "0.85rem", color: "var(--text-muted)", marginTop: 0 }}>
              Import and cryptographically verify a Selective Disclosure Card
              payload received from a trusted peer to bind their identities and
              aliases in your Contact Enclave.
            </p>

            {importError && <div className="error-message">{importError}</div>}

            {importSuccess && (
              <div
                style={{
                  background: "rgba(16, 185, 129, 0.12)",
                  color: "var(--status-unlocked)",
                  padding: "0.85rem 1rem",
                  borderRadius: "6px",
                  marginBottom: "1rem",
                  border: "1px solid rgba(16, 185, 129, 0.35)",
                  fontSize: "0.9rem",
                }}
              >
                <strong>✓ Cryptographic Verification Succeeded!</strong>
                <div style={{ marginTop: "0.3rem" }}>
                  Added peer <strong>{importSuccess.display_name}</strong> (
                  <code>{importSuccess.peer_id.slice(0, 16)}...</code>) with{" "}
                  <strong>{importSuccess.disclosed_aliases.length}</strong>{" "}
                  disclosed aliases.
                </div>
              </div>
            )}

            <form onSubmit={handleImportCard}>
              <div className="form-group">
                <label style={{ color: "var(--text-secondary)" }}>Peer's JSON Disclosure Card Payload</label>
                <textarea
                  value={importJsonText}
                  onChange={(e) => setImportJsonText(e.target.value)}
                  placeholder='Paste {"@context": [...], "type": ["VerifiableCredential", ...], "proof": {...}} here...'
                  rows={8}
                  required
                  style={{
                    fontFamily: "monospace",
                    fontSize: "0.85rem",
                    background: "var(--surface-sunken)",
                    border: "1px solid var(--border-card)",
                    color: "var(--text-mono)",
                  }}
                />
              </div>

              <div
                style={{
                  display: "flex",
                  justifyContent: "flex-end",
                  gap: "0.75rem",
                  marginTop: "1rem",
                }}
              >
                <button
                  type="button"
                  onClick={() => setImportJsonText("")}
                  style={{
                    padding: "0.5rem 1rem",
                    background: "var(--surface-subtle)",
                    color: "var(--text-secondary)",
                    border: "1px solid var(--border-card)",
                    borderRadius: "6px",
                    cursor: "pointer",
                  }}
                >
                  Clear
                </button>
                <button
                  type="submit"
                  disabled={isImporting}
                  style={{
                    padding: "0.5rem 1.25rem",
                    background: "var(--accent-violet)",
                    color: "white",
                    border: "none",
                    borderRadius: "6px",
                    fontWeight: 600,
                    cursor: isImporting ? "not-allowed" : "pointer",
                    opacity: isImporting ? 0.6 : 1,
                  }}
                >
                  {isImporting ? "Verifying Signature..." : "Validate & Import Card"}
                </button>
              </div>
            </form>
          </div>
        )}
      </div>
    </div>
  );
}
