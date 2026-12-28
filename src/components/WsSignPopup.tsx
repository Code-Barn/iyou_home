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
import { invoke, Channel } from "@tauri-apps/api/core";
import { Profile } from "../lib/types";
import { isAnchor } from "../lib/enclaveFilters";
import { useSimpleMode } from "../context/SimpleModeContext";

interface BaseSignRequest {
  profile_id?: string;
  conn_id?: number | null;
  req_id?: string | null;
  origin?: string | null;
  confirmation_reason?: string | null;
}

export type SignRequest =
  | (BaseSignRequest & { type: "sign"; challenge: string })
  | (BaseSignRequest & { type: "sign_event"; event: any })
  | (BaseSignRequest & {
      type: "sign_credential";
      credential: any;
      holder_did: string;
    })
  | (BaseSignRequest & {
      type: "POLY_CREDENTIAL_REQUEST";
      required_credential_type: string;
      challenge: string;
    })
  | (BaseSignRequest & {
      type: "OFFLINE_CHALLENGE_VERIFY";
      challenge: string;
      audience: string;
    })
  | (BaseSignRequest & {
      type: "OMNI_SIGN_REQUEST";
      protocol: string;
      payload: any;
    })
  | (BaseSignRequest & {
      type: "SIGN_HANDLE_CLAIM";
      did: string;
      handle: string;
    });

const HIGH_RISK_NOSTR_KINDS = new Set([0, 1112, 1604, 1605, 9113, 9114, 24133, 30023]);

/**
 * Mirrors Rust `grace::is_trusted_first_party_origin` purely for visual origin
 * badging and explicit-confirmation banners. Policy enforcement is strictly
 * Rust-authoritative in `src-tauri/src/grace.rs`.
 */
export function isTrustedFirstPartyOrigin(origin?: string | null): boolean {
  if (!origin) return false;
  const trimmed = origin.trim().toLowerCase();
  if (!trimmed.startsWith("https://")) return false;
  const authority = trimmed.slice("https://".length);
  if (!authority || /[/?#@\s[\]]/.test(authority)) return false;
  let host = authority;
  if (authority.includes(":")) {
    const [h, port, extra] = authority.split(":");
    if (extra !== undefined || port !== "443") return false;
    host = h;
  }
  if (host === "iyou.me") return true;
  if (!host.endsWith(".iyou.me")) return false;
  const prefix = host.slice(0, -".iyou.me".length);
  if (!prefix) return false;
  return prefix
    .split(".")
    .every((label) => label.length > 0 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label));
}

export interface ExplicitConfirmationNotice {
  title: string;
  detail: string;
}

/**
 * Returns an explicit-confirmation notice banner when a signing request is
 * high-risk (governance votes, credentials, high-risk Nostr kinds/challenges,
 * or non-`https://*.iyou.me` origins).
 */
export function getExplicitConfirmationNotice(
  req: SignRequest | null,
): ExplicitConfirmationNotice | null {
  if (!req) return null;

  const reason = req.confirmation_reason || "";
  if (
    req.type === "OMNI_SIGN_REQUEST" ||
    reason === "governance_vote" ||
    (req.type === "sign_event" && (Number(req.event?.kind) === 1112 || Number(req.event?.kind) === 30023))
  ) {
    return {
      title: "Explicit Confirmation Required — Governance Vote",
      detail:
        "Governance ballots and polls are high-risk actions and never auto-sign during a grace window.",
    };
  }

  if (
    req.type === "sign_credential" ||
    req.type === "POLY_CREDENTIAL_REQUEST" ||
    reason === "credential_issuance" ||
    reason === "credential_presentation"
  ) {
    return {
      title: "Explicit Confirmation Required — Credential Action",
      detail:
        "Issuing or presenting Verifiable Credentials always requires manual review.",
    };
  }

  if (
    reason === "high_risk_nostr_kind" ||
    (req.type === "sign_event" && HIGH_RISK_NOSTR_KINDS.has(Number(req.event?.kind)))
  ) {
    return {
      title: "Explicit Confirmation Required — High-Risk Nostr Event",
      detail: `Nostr event kind ${req.type === "sign_event" ? req.event?.kind : ""} requires explicit operator approval.`,
    };
  }

  if (reason === "arrived_while_locked") {
    return {
      title: "Explicit Confirmation Required — Held While Locked",
      detail:
        "This request arrived while iyou_home was locked and always requires manual review after unlock.",
    };
  }

  if (reason === "high_risk_challenge") {
    return {
      title: "Explicit Confirmation Required — Sensitive Action",
      detail:
        "This challenge references a sensitive key, backup, domain, or governance action and cannot auto-sign.",
    };
  }

  if (
    reason === "untrusted_origin" ||
    (req.origin && !isTrustedFirstPartyOrigin(req.origin))
  ) {
    return {
      title: "Explicit Confirmation Required — Non-iyou.me Origin",
      detail:
        "Auto-sign grace windows apply strictly to trusted https://*.iyou.me origins. Verify this origin before approving.",
    };
  }

  return null;
}

function getCredentialTitle(credential: any): string {
  const rawTypes = credential?.type;
  let types: string[] = [];
  if (Array.isArray(rawTypes)) {
    types = rawTypes;
  } else if (typeof rawTypes === "string") {
    types = [rawTypes];
  } else {
    return "Credential";
  }
  const specific = types.filter((t) => t !== "VerifiableCredential");
  if (specific.length === 0) return "Credential";
  const name = specific[0]
    .replace(/[-_]/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
  return name;
}

function truncateDid(did: string, lead = 22, tail = 8): string {
  if (!did) return "";
  if (did.length <= lead + tail + 3) return did;
  return `${did.slice(0, lead)}...${did.slice(-tail)}`;
}

export interface WsSignPopupProps {
  isAppLocked?: boolean;
}

export default function WsSignPopup({
  isAppLocked = false,
}: WsSignPopupProps = {}) {
  const [request, setRequest] = useState<SignRequest | null>(null);
  const [_pendingRequest, setPendingRequest] = useState<SignRequest | null>(null);
  const pendingRequestRef = useRef<SignRequest | null>(null);

  const isAppLockedRef = useRef(isAppLocked);
  isAppLockedRef.current = isAppLocked;
  const prevIsAppLockedRef = useRef(isAppLocked);

  const { simpleMode } = useSimpleMode();
  const [showPayload, setShowPayload] = useState(false);
  const [isProcessing, setIsProcessing] = useState(false);
  const [useEphemeralBurner, setUseEphemeralBurner] = useState(false);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [activeProfileId, setActiveProfileId] = useState<string>("primary");
  const [selectedProfileId, setSelectedProfileId] = useState<string>("");
  const prevRequestRef = useRef<SignRequest | null>(null);

  const profilesRef = useRef<Profile[]>([]);
  profilesRef.current = profiles;
  const activeProfileIdRef = useRef<string>(activeProfileId);
  activeProfileIdRef.current = activeProfileId;
  const selectedProfileIdRef = useRef<string>(selectedProfileId);
  selectedProfileIdRef.current = selectedProfileId;

  const effectiveSelectedId =
    selectedProfileId || activeProfileId || (profiles[0]?.profile_id ?? "primary");
  const currentSigningProfile =
    profiles.find((p) => p.profile_id === effectiveSelectedId) ||
    profiles.find((p) => p.profile_id === activeProfileId) ||
    profiles[0];

  const handleResponse = async (
    approved: boolean,
    targetReqArg?: SignRequest | null,
    targetProfileIdArg?: string | null,
  ) => {
    const activeReq = targetReqArg || request;
    if (!activeReq) return;
    setIsProcessing(true);

    let effectiveProfileId =
      targetProfileIdArg !== undefined
        ? targetProfileIdArg
        : (currentSigningProfile?.profile_id || activeProfileId || null);

    try {
      if (approved && useEphemeralBurner && targetProfileIdArg === undefined) {
        const challengeContext =
          activeReq.type === "sign" ||
          activeReq.type === "POLY_CREDENTIAL_REQUEST" ||
          activeReq.type === "OFFLINE_CHALLENGE_VERIFY"
            ? activeReq.challenge
            : activeReq.type;
        const burner = await invoke<Profile>("create_ephemeral_burner_cmd", {
          challenge: challengeContext || null,
        });
        if (burner?.profile_id) {
          effectiveProfileId = burner.profile_id;
          const updated = [...profilesRef.current, burner];
          profilesRef.current = updated;
          setProfiles(updated);
        }
      }

      if (import.meta.env.DEV)
        console.log("[TAURI_SIGN] Triggering response submission with profile:", effectiveProfileId);

      const connId = activeReq.conn_id ?? null;
      const reqId = activeReq.req_id ?? null;

      if (activeReq.type === "sign_event") {
        await invoke("submit_ws_event_response", {
          eventJson: JSON.stringify(activeReq.event),
          approved,
          profileId: effectiveProfileId,
          connId,
          reqId,
        });
      } else if (activeReq.type === "sign_credential") {
        await invoke("submit_ws_credential_response", {
          credentialJson: JSON.stringify(activeReq.credential),
          holderDid: activeReq.holder_did,
          approved,
          profileId: effectiveProfileId,
          connId,
          reqId,
        });
      } else if (activeReq.type === "POLY_CREDENTIAL_REQUEST") {
        await invoke("submit_ws_credential_presentation", {
          credentialType: activeReq.required_credential_type,
          challenge: activeReq.challenge,
          approved,
          profileId: effectiveProfileId,
          connId,
          reqId,
        });
      } else if (activeReq.type === "OFFLINE_CHALLENGE_VERIFY") {
        await invoke("submit_ws_offline_challenge_response", {
          challenge: activeReq.challenge,
          audience: activeReq.audience,
          approved,
          profileId: effectiveProfileId,
          connId,
          reqId,
        });
      } else if (activeReq.type === "OMNI_SIGN_REQUEST") {
        await invoke("submit_ws_omni_sign_response", {
          protocol: activeReq.protocol,
          payloadJson: JSON.stringify(activeReq.payload),
          approved,
          profileId: effectiveProfileId,
          connId,
          reqId,
        });
      } else if (activeReq.type === "SIGN_HANDLE_CLAIM") {
        await invoke("submit_ws_handle_claim_response", {
          did: activeReq.did,
          handle: activeReq.handle,
          approved,
          profileId: effectiveProfileId,
          connId,
          reqId,
        });
      } else {
        await invoke("submit_ws_response", {
          id: "",
          challenge: activeReq.challenge,
          approved,
          profileId: effectiveProfileId,
          connId,
          reqId,
        });
      }

      // Enforce a secure 250ms async hold window to allow the Rust TCP stack to flush cleanly
      await new Promise((resolve) => setTimeout(resolve, 250));
    } catch (err) {
      console.error("[TAURI_ERROR] Core socket write failed:", err);
      setIsProcessing(false);
      setUseEphemeralBurner(false);
      setRequest(null);
      return;
    }

    setIsProcessing(false);
    setUseEphemeralBurner(false);
    setRequest(null);
  };

  const loadProfilesPromiseRef = useRef<Promise<Profile[]> | null>(null);

  const loadProfiles = (): Promise<Profile[]> => {
    const promise = (async () => {
      try {
        const [profilesList, activeDid] = await Promise.all([
          invoke<Profile[]>("list_profiles"),
          invoke<string | null>("get_active_did"),
        ]);

        const signable = (profilesList || []).filter(
          (p) => !isAnchor(p) && (p.level === undefined || p.level >= 1),
        );
        profilesRef.current = signable;
        setProfiles(signable);

        let currentActiveId = "primary";
        if (activeDid) {
          const activeProfile = signable.find((p) => p.did === activeDid);
          if (activeProfile) {
            currentActiveId = activeProfile.profile_id;
          } else if (signable.length > 0) {
            currentActiveId = signable[0].profile_id;
          }
        } else if (signable.length > 0) {
          currentActiveId = signable[0].profile_id;
        }
        activeProfileIdRef.current = currentActiveId;
        setActiveProfileId(currentActiveId);
        return signable;
      } catch (err) {
        console.error("Failed to load profiles:", err);
        return [];
      }
    })();
    loadProfilesPromiseRef.current = promise;
    return promise;
  };

  useEffect(() => {
    const channel = new Channel<string>();
    channel.onmessage = async (data) => {
      if (import.meta.env.DEV) console.log("REACT: Received message via direct channel pipe:", data);
      let incomingReq: SignRequest;
      try {
        const parsed = JSON.parse(data);
        const profile_id = parsed.profile_id || undefined;
        const conn_id = typeof parsed.conn_id === "number" ? parsed.conn_id : null;
        const req_id = typeof parsed.req_id === "string" ? parsed.req_id : null;
        const origin = typeof parsed.origin === "string" && parsed.origin.trim() ? parsed.origin.trim() : null;
        const confirmation_reason =
          typeof parsed.confirmation_reason === "string" ? parsed.confirmation_reason : null;
        const base = { profile_id, conn_id, req_id, origin, confirmation_reason };

        if (parsed.__type__ === "sign_event") {
          incomingReq = { ...base, type: "sign_event", event: parsed.event };
        } else if (parsed.__type__ === "sign_credential") {
          incomingReq = {
            ...base,
            type: "sign_credential",
            credential: parsed.credential,
            holder_did: parsed.holder_did,
          };
        } else if (parsed.__type__ === "POLY_CREDENTIAL_REQUEST") {
          incomingReq = {
            ...base,
            type: "POLY_CREDENTIAL_REQUEST",
            required_credential_type: parsed.required_credential_type,
            challenge: parsed.challenge,
          };
        } else if (parsed.__type__ === "OFFLINE_CHALLENGE_VERIFY") {
          incomingReq = {
            ...base,
            type: "OFFLINE_CHALLENGE_VERIFY",
            challenge: parsed.challenge,
            audience: parsed.audience,
          };
        } else if (parsed.__type__ === "OMNI_SIGN_REQUEST") {
          incomingReq = {
            ...base,
            type: "OMNI_SIGN_REQUEST",
            protocol: parsed.protocol,
            payload: parsed.payload,
          };
        } else if (parsed.__type__ === "SIGN_HANDLE_CLAIM") {
          incomingReq = {
            ...base,
            type: "SIGN_HANDLE_CLAIM",
            did: parsed.did,
            handle: parsed.handle,
          };
        } else if (parsed.__type__ === "sign") {
          incomingReq = { ...base, type: "sign", challenge: parsed.challenge };
        } else {
          incomingReq = { ...base, type: "sign", challenge: data };
        }
      } catch {
        incomingReq = { type: "sign", challenge: data };
      }

      if (isAppLockedRef.current) {
        pendingRequestRef.current = incomingReq;
        setPendingRequest(incomingReq);
        return;
      }

      if (profilesRef.current.length === 0) {
        if (!loadProfilesPromiseRef.current) {
          loadProfilesPromiseRef.current = loadProfiles();
        }
        await loadProfilesPromiseRef.current;
      }

      // Rust (`src-tauri/src/grace.rs`) is the single source of truth for
      // grace auto-sign approval. Every request reaching WsSignPopup requires
      // explicit user review and confirmation.
      setRequest(incomingReq);
    };
    invoke("register_challenge_pipe", { channel });
    if (import.meta.env.DEV) console.log("REACT: Challenge channel registered with backend");

    loadProfiles();
  }, []);

  useEffect(() => {
    if (request && request !== prevRequestRef.current) {
      prevRequestRef.current = request;
      const requestedId =
        request.profile_id && profiles.some((p) => p.profile_id === request.profile_id)
          ? request.profile_id
          : null;
      setSelectedProfileId(requestedId || activeProfileId || (profiles[0]?.profile_id ?? "primary"));
    }
  }, [request, activeProfileId, profiles]);

  // Handle lock state transitions: stash active request on lock; always force
  // manual review upon unlock (never auto-approve).
  useEffect(() => {
    if (!prevIsAppLockedRef.current && isAppLocked) {
      if (request) {
        pendingRequestRef.current = request;
        setPendingRequest(request);
        setRequest(null);
      }
    }

    if (prevIsAppLockedRef.current && !isAppLocked) {
      const pending = pendingRequestRef.current;
      if (pending) {
        pendingRequestRef.current = null;
        setPendingRequest(null);
        const revealPending = async () => {
          if (profilesRef.current.length === 0) {
            if (!loadProfilesPromiseRef.current) {
              loadProfilesPromiseRef.current = loadProfiles();
            }
            await loadProfilesPromiseRef.current;
          }
          setRequest(pending);
        };
        void revealPending();
      }
    }

    prevIsAppLockedRef.current = isAppLocked;
  }, [isAppLocked, request]);

  if (isAppLocked || !request) return null;

  const originTrusted = isTrustedFirstPartyOrigin(request.origin);
  const explicitNotice = getExplicitConfirmationNotice(request);

  const modalTitle = simpleMode
    ? request.type === "sign_event"
      ? "Approve Website Action"
      : request.type === "sign_credential"
        ? "Approve Identity Verification"
        : request.type === "POLY_CREDENTIAL_REQUEST"
          ? "Approve Credential Request"
          : request.type === "OMNI_SIGN_REQUEST"
            ? "Approve Governance Vote"
            : request.type === "OFFLINE_CHALLENGE_VERIFY"
              ? "Approve Offline Sign-In"
              : request.type === "SIGN_HANDLE_CLAIM"
                ? "Approve Handle Claim"
                : "Approve Signature"
    : request.type === "sign_event"
      ? "Nostr Event Signing Request"
      : request.type === "sign_credential"
        ? `${getCredentialTitle(request.credential)} Signing Request`
        : request.type === "POLY_CREDENTIAL_REQUEST"
          ? "Credential Sharing Request"
          : request.type === "OMNI_SIGN_REQUEST"
            ? "Governance Ballot Signing Request"
            : request.type === "OFFLINE_CHALLENGE_VERIFY"
              ? "Offline Enclave Assertion Request"
              : request.type === "SIGN_HANDLE_CLAIM"
                ? "Handle Claim Signing Request"
                : "Signature Request";

  return (
    <div
      className="popup-overlay"
      style={{
        position: "fixed",
        top: 0,
        left: 0,
        right: 0,
        bottom: 0,
        backgroundColor: "rgba(0,0,0,0.5)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        zIndex: 1000,
      }}
    >
      <div
        className="popup-content"
        style={{
          background: "var(--surface-card)",
          color: "var(--text-primary)",
          border: "1px solid var(--border-card)",
          padding: "2rem",
          borderRadius: "12px",
          maxWidth: "520px",
          width: "100%",
          boxShadow: "0 10px 25px rgba(0,0,0,0.4)",
        }}
      >
        <h2 style={{ marginTop: 0, marginBottom: "0.75rem", color: "var(--text-primary)" }}>
          {modalTitle}
        </h2>

        {/* Verified Requesting Origin Badge */}
        <div
          data-testid="requesting-origin-badge"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: "0.5rem",
            padding: "0.5rem 0.75rem",
            borderRadius: "8px",
            marginBottom: "0.85rem",
            fontSize: "0.82rem",
            background: originTrusted
              ? "rgba(16, 185, 129, 0.12)"
              : "rgba(245, 158, 11, 0.14)",
            border: originTrusted
              ? "1px solid rgba(16, 185, 129, 0.35)"
              : "1px solid rgba(245, 158, 11, 0.4)",
          }}
        >
          <div>
            <span style={{ color: "var(--text-muted)", marginRight: "0.4rem" }}>
              Requesting Origin:
            </span>
            <code style={{ fontWeight: 600, color: "var(--text-primary)" }}>
              {request.origin || "Unverified / Local"}
            </code>
          </div>
          <span
            style={{
              fontSize: "0.72rem",
              fontWeight: 700,
              padding: "0.15rem 0.5rem",
              borderRadius: "999px",
              background: originTrusted
                ? "rgba(16, 185, 129, 0.22)"
                : "rgba(245, 158, 11, 0.25)",
              color: originTrusted ? "#10b981" : "#f59e0b",
            }}
          >
            {originTrusted ? "✓ Verified iyou.me" : "⚠ Non-iyou.me Origin"}
          </span>
        </div>

        {/* Explicit Confirmation Banner for High-Risk / Governance / Credentials / Non-iyou.me */}
        {explicitNotice && (
          <div
            data-testid="explicit-confirmation-banner"
            role="alert"
            style={{
              background: "rgba(245, 158, 11, 0.16)",
              border: "1px solid rgba(245, 158, 11, 0.45)",
              borderRadius: "8px",
              padding: "0.65rem 0.85rem",
              marginBottom: "1rem",
              fontSize: "0.82rem",
              lineHeight: 1.45,
            }}
          >
            <div style={{ fontWeight: 700, color: "#f59e0b", marginBottom: "0.2rem" }}>
              🛡️ {explicitNotice.title}
            </div>
            <div style={{ color: "var(--text-secondary)" }}>{explicitNotice.detail}</div>
          </div>
        )}

        {/* Persona Selector inside WsSignPopup */}
        {profiles.length > 0 && (
          <div
            className="persona-selector-section"
            style={{
              background: "var(--surface-sunken)",
              border: "1px solid var(--border-card)",
              borderRadius: "8px",
              padding: "0.85rem 1rem",
              margin: "1rem 0",
              display: "flex",
              flexDirection: "column",
              gap: "0.6rem",
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                flexWrap: "wrap",
                gap: "0.5rem",
              }}
            >
              <label
                htmlFor="signing-persona-select"
                style={{
                  fontWeight: 600,
                  fontSize: "0.9rem",
                  color: "var(--text-primary)",
                  display: "flex",
                  alignItems: "center",
                  gap: "0.35rem",
                }}
              >
                <span>👤</span>
                <span>Signing Persona:</span>
              </label>
              <select
                id="signing-persona-select"
                aria-label="Signing Persona"
                value={effectiveSelectedId}
                disabled={useEphemeralBurner}
                onChange={(e) => setSelectedProfileId(e.target.value)}
                style={{
                  padding: "0.4rem 0.75rem",
                  borderRadius: "6px",
                  border: "1px solid var(--border-card)",
                  background: useEphemeralBurner ? "var(--surface-subtle)" : "var(--surface-sunken)",
                  fontSize: "0.85rem",
                  fontWeight: 500,
                  color: "var(--text-primary)",
                  cursor: useEphemeralBurner ? "not-allowed" : "pointer",
                  opacity: useEphemeralBurner ? 0.65 : 1,
                }}
              >
                {profiles.map((p) => (
                  <option key={p.profile_id} value={p.profile_id}>
                    {p.profile_name} (Level {p.level ?? (p.derivation_index === 1 ? 1 : 2)})
                    {p.profile_id === activeProfileId ? " — Active" : ""}
                  </option>
                ))}
              </select>
            </div>

            {currentSigningProfile && !useEphemeralBurner && (
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: "0.5rem",
                  fontSize: "0.82rem",
                  color: "var(--text-primary)",
                  background: "var(--surface-subtle)",
                  padding: "0.45rem 0.65rem",
                  borderRadius: "6px",
                  border: "1px solid var(--border-card)",
                }}
              >
                <div>
                  <span style={{ color: "var(--text-muted)", marginRight: "0.35rem" }}>Profile Name:</span>
                  <strong style={{ color: "var(--text-primary)" }}>{currentSigningProfile.profile_name}</strong>
                </div>
                <div>
                  <span style={{ color: "var(--text-muted)", marginRight: "0.35rem" }}>DID:</span>
                  <span
                    style={{
                      fontFamily: "monospace",
                      fontSize: "0.8rem",
                      color: "var(--text-mono)",
                    }}
                    title={currentSigningProfile.did}
                  >
                    {truncateDid(currentSigningProfile.did)}
                  </span>
                </div>
              </div>
            )}

            <label
              htmlFor="ephemeral-burner-toggle"
              style={{
                display: "flex",
                alignItems: "center",
                gap: "0.5rem",
                fontSize: "0.82rem",
                color: useEphemeralBurner ? "var(--status-unlocked)" : "var(--text-secondary)",
                background: useEphemeralBurner ? "rgba(16, 185, 129, 0.15)" : "var(--surface-subtle)",
                padding: "0.45rem 0.65rem",
                borderRadius: "6px",
                border: useEphemeralBurner ? "1px solid rgba(16, 185, 129, 0.3)" : "1px solid var(--border-card)",
                cursor: "pointer",
                fontWeight: 500,
              }}
            >
              <input
                id="ephemeral-burner-toggle"
                type="checkbox"
                checked={useEphemeralBurner}
                onChange={(e) => setUseEphemeralBurner(e.target.checked)}
              />
              <span>🎭 Derive one-time ephemeral burner (Level 2) for this request</span>
            </label>
          </div>
        )}

        {request.type === "sign" && (
          <>
            <p>
              A connected application is requesting a signature from your Vault identity.
            </p>
            <div style={{ margin: "1.5rem 0" }}>
              <strong>Challenge:</strong>
              <pre
                style={{
                  background: "var(--surface-sunken)",
                  border: "1px solid var(--border-card)",
                  padding: "1rem",
                  borderRadius: "6px",
                  overflowX: "auto",
                  fontSize: "0.85em",
                  color: "var(--text-mono)",
                }}
              >
                {request.challenge}
              </pre>
            </div>
          </>
        )}

        {request.type === "sign_event" && (
          <>
            <p style={{ color: "var(--text-secondary)" }}>
              {simpleMode
                ? "A connected web application is requesting your approval for an identity action."
                : "A connected application is requesting to sign a Nostr event with your Vault identity."}
            </p>
            <div style={{ margin: "1.5rem 0" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <strong>Event Details:</strong>
                {simpleMode && (
                  <button
                    type="button"
                    onClick={() => setShowPayload(!showPayload)}
                    style={{ fontSize: "0.75rem", background: "none", border: "none", color: "var(--accent-violet-light)", cursor: "pointer" }}
                  >
                    {showPayload ? "Hide Details" : "Show Technical Details"}
                  </button>
                )}
              </div>
              {(!simpleMode || showPayload) && (
                <pre
                  style={{
                    background: "var(--surface-sunken)",
                    border: "1px solid var(--border-card)",
                    padding: "1rem",
                    borderRadius: "6px",
                    overflowX: "auto",
                    fontSize: "0.85em",
                    color: "var(--text-mono)",
                    maxHeight: "250px",
                    overflowY: "auto",
                    marginTop: "0.5rem",
                  }}
                >
                  {JSON.stringify(request.event, null, 2)}
                </pre>
              )}
            </div>
          </>
        )}

        {request.type === "sign_credential" && (
          <>
            <p style={{ color: "var(--text-secondary)" }}>
              {simpleMode
                ? "A connected application is requesting to issue a verified credential."
                : "A connected application is requesting to issue a Verifiable Credential with your Vault identity as issuer."}
            </p>
            {!simpleMode && (
              <div style={{ margin: "1.5rem 0" }}>
                <strong>Issuer DID:</strong>
                <span
                  style={{
                    fontFamily: "monospace",
                    fontSize: "0.85em",
                    display: "block",
                    marginTop: "0.3rem",
                    color: "var(--text-mono)",
                  }}
                >
                  {request.holder_did}
                </span>
              </div>
            )}
            <div style={{ margin: "1rem 0" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <strong>Credential Body:</strong>
                {simpleMode && (
                  <button
                    type="button"
                    onClick={() => setShowPayload(!showPayload)}
                    style={{ fontSize: "0.75rem", background: "none", border: "none", color: "var(--accent-violet-light)", cursor: "pointer" }}
                  >
                    {showPayload ? "Hide Details" : "Show Technical Details"}
                  </button>
                )}
              </div>
              {(!simpleMode || showPayload) && (
                <pre
                  style={{
                    background: "var(--surface-sunken)",
                    border: "1px solid var(--border-card)",
                    padding: "1rem",
                    borderRadius: "6px",
                    overflowX: "auto",
                    fontSize: "0.85em",
                    color: "var(--text-mono)",
                    maxHeight: "250px",
                    overflowY: "auto",
                    marginTop: "0.5rem",
                  }}
                >
                  {JSON.stringify(request.credential, null, 2)}
                </pre>
              )}
            </div>
          </>
        )}

        {request.type === "POLY_CREDENTIAL_REQUEST" && (
          <>
            <p style={{ color: "var(--text-secondary)" }}>
              A connected application is requesting proof of{" "}
              <strong>{request.required_credential_type}</strong> from your vault.
            </p>
            <div
              style={{
                background: "rgba(245, 158, 11, 0.15)",
                border: "1px solid rgba(245, 158, 11, 0.3)",
                color: "var(--text-primary)",
                padding: "0.75rem 1rem",
                borderRadius: "6px",
                margin: "1rem 0",
              }}
            >
              <strong>Requested Credential Type:</strong>
              <span
                style={{
                  display: "block",
                  fontFamily: "monospace",
                  fontSize: "1.1em",
                  marginTop: "0.3rem",
                  color: "var(--text-mono)",
                }}
              >
                {request.required_credential_type}
              </span>
            </div>
            <div style={{ margin: "1rem 0" }}>
              <strong>Challenge (anti-replay):</strong>
              <pre
                style={{
                  background: "var(--surface-sunken)",
                  border: "1px solid var(--border-card)",
                  padding: "0.5rem",
                  borderRadius: "4px",
                  fontSize: "0.8em",
                  color: "var(--text-mono)",
                  overflowX: "auto",
                }}
              >
                {request.challenge}
              </pre>
            </div>
          </>
        )}

        {request.type === "OFFLINE_CHALLENGE_VERIFY" && (
          <>
            <p style={{ color: "var(--text-secondary)" }}>
              A satellite is requesting an ephemeral (5-minute TTL) offline authentication
              assertion for audience <strong>{request.audience}</strong>.
            </p>
            <div style={{ margin: "1rem 0" }}>
              <strong>Challenge Nonce:</strong>
              <pre
                style={{
                  background: "var(--surface-sunken)",
                  border: "1px solid var(--border-card)",
                  padding: "0.75rem",
                  borderRadius: "6px",
                  overflowX: "auto",
                  fontSize: "0.82em",
                  color: "var(--text-mono)",
                }}
              >
                {request.challenge}
              </pre>
            </div>
          </>
        )}

        {request.type === "OMNI_SIGN_REQUEST" && (
          <>
            <p style={{ color: "var(--text-secondary)" }}>
              Confirm casting your signed governance ballot (<code>{request.protocol}</code>, Kind 1112):
            </p>
            <div style={{ margin: "1rem 0" }}>
              <strong>Ballot Payload:</strong>
              <pre
                style={{
                  background: "var(--surface-sunken)",
                  border: "1px solid var(--border-card)",
                  padding: "0.85rem",
                  borderRadius: "6px",
                  overflowX: "auto",
                  fontSize: "0.82em",
                  color: "var(--text-mono)",
                  maxHeight: "220px",
                  overflowY: "auto",
                }}
              >
                {JSON.stringify(request.payload, null, 2)}
              </pre>
            </div>
          </>
        )}

        {request.type === "SIGN_HANDLE_CLAIM" && (
          <>
            <p style={{ color: "var(--text-secondary)" }}>
              Confirm signing a handle claim for <strong>@{request.handle.replace(/^@+/, "")}</strong>.
            </p>
            <div style={{ margin: "1rem 0", fontSize: "0.85rem" }}>
              <strong>Target DID:</strong>
              <div style={{ fontFamily: "monospace", color: "var(--text-mono)", marginTop: "0.25rem" }}>
                {request.did}
              </div>
            </div>
          </>
        )}

        <div
          style={{
            display: "flex",
            gap: "1rem",
            justifyContent: "flex-end",
            alignItems: "center",
          }}
        >
          <div style={{ display: "flex", gap: "1rem" }}>
            <button
              onClick={() => handleResponse(false)}
              disabled={isProcessing}
              style={{
                background: "var(--surface-subtle)",
                color: "var(--text-secondary)",
                border: "1px solid var(--border-card)",
              }}
            >
              Deny
            </button>
            <button
              onClick={() => handleResponse(true)}
              disabled={isProcessing}
              style={{ background: "#137333", color: "white" }}
            >
              {isProcessing
                ? "Signing..."
                : request.type === "POLY_CREDENTIAL_REQUEST"
                  ? "Share Asset"
                  : request.type === "OMNI_SIGN_REQUEST"
                    ? "Confirm & Sign Vote"
                    : "Approve & Sign"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
