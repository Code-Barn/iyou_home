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

/**
 * Invite Capability Tokens — RFC-002 management panel.
 *
 * Surfaces issuer standing (role, rolling monthly quota, vetting milestones),
 * a minting modal (tier / max_uses / valid_days / satellite / scope), a
 * copyable + QR-encodable token handoff, and a revocable admission ledger.
 *
 * The mutual-contact anti-Sybil gate *and* the rolling 30-day issuance quota
 * are waived for the vault's Genesis / Operator identity and for Admin issuers
 * (see `inviteVetting.ts`); ordinary members remain subject to the
 * operator-tunable contact threshold and the member quota. The quota ceiling is
 * read from the enclave (`issuance_quota_limit`) rather than assumed to be 3.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import type { CSSProperties } from "react";
import { invoke } from "@tauri-apps/api/core";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import type {
  InviteCapabilityToken,
  InviteQrPayload,
  InviteRecord,
  InviteTier,
  IssuerStatus,
} from "../../lib/types";
import {
  GENESIS_BADGE_TOOLTIP,
  MAX_CONTACTS_CEILING,
  MIN_CONTACTS_FLOOR,
  clampThreshold,
  deriveInviteStanding,
  maxUsesLimit,
  memberRequirements,
  quotaStanding,
  standingBadge,
} from "./inviteVetting";
export { INVITE_QR_MODAL_HELPER_COPY } from "./IssueInviteModal";
import { INVITE_QR_MODAL_HELPER_COPY } from "./IssueInviteModal";

const SCOPE_OPTIONS = ["relay:read", "relay:write"] as const;

/**
 * True in a `vite dev` build. Read at render time (not cached at module scope)
 * so tests can stub `import.meta.env.DEV`. The enclave remains the enforcing
 * authority regardless — this only waives the *displayed* gate.
 */
const isDevMode = (): boolean => Boolean(import.meta.env?.DEV);

/**
 * Palette accessor for the invite surface.
 *
 * The panel is styled inline (no CSS modules in this view), so every colour is
 * pulled from an `--iv-*` custom property that flips under
 * `prefers-color-scheme` in `App.css`. The literal second argument is the
 * light-theme value, used as a fallback when the stylesheet is absent — the
 * same defensive pattern already used elsewhere in `App.css`.
 */
function tone(name: string, light: string): string {
  return `var(--iv-${name}, ${light})`;
}

function badgeTone(kind: "ok" | "info" | "accent" | "warn" | "danger" | "genesis" | "neutral"): CSSProperties {
  const fallback: Record<typeof kind, [string, string, string]> = {
    ok: ["#ecfdf5", "#047857", "#a7f3d0"],
    info: ["#eff6ff", "#1d4ed8", "#bfdbfe"],
    accent: ["#eef2ff", "#3730a3", "#c7d2fe"],
    warn: ["#fffbeb", "#92400e", "#fde68a"],
    danger: ["#fef2f2", "#b91c1c", "#fecaca"],
    genesis: ["#4c1d95", "#ffffff", "#ddd6fe"],
    neutral: ["#f3f4f6", "#374151", "#d1d5db"],
  };
  const [bg, fg, border] = fallback[kind];
  return {
    background: `var(--iv-${kind}-bg, ${bg})`,
    color: `var(--iv-${kind}-fg, ${fg})`,
    border: `1px solid var(--iv-${kind}-border, ${border})`,
  };
}

/** Inline banner/pill chrome shared by every notice in this view. */
const NOTICE_STYLE: CSSProperties = {
  padding: "0.5rem 0.8rem",
  borderRadius: "6px",
  fontSize: "0.8rem",
  marginBottom: "0.85rem",
};

/**
 * Resolves the visual status label and tone for an invite token based on
 * its lifecycle state and redemption count:
 * - If token.status === 'revoked': render "Revoked" (red/rose badge).
 * - If token.uses_count >= token.max_uses: render "Exhausted" (slate/gray badge).
 * - If token.uses_count > 0 && token.uses_count < token.max_uses: render "Claimed" (amber/sky badge).
 * - Otherwise: render "Live" (emerald/green badge).
 * - Expired tokens without redemptions render "Expired" (amber badge).
 */
export function resolveInviteStatus(token: Pick<InviteRecord, "status" | "uses_count" | "max_uses">): {
  label: string;
  style: CSSProperties;
} {
  if (token.status === "revoked") {
    return { label: "Revoked", style: badgeTone("danger") };
  }
  if (token.status === "expired") {
    return { label: "Expired", style: badgeTone("warn") };
  }
  if (token.uses_count >= token.max_uses) {
    return { label: "Exhausted", style: badgeTone("neutral") };
  }
  if (token.uses_count > 0 && token.uses_count < token.max_uses) {
    return { label: "Claimed", style: badgeTone("info") };
  }
  return { label: "Live", style: badgeTone("ok") };
}

const ROLE_LABEL: Record<InviteTier, string> = {
  admin: "Admin",
  member: "Member",
  guest: "Guest",
};

const ROLE_STYLE: Record<InviteTier, CSSProperties> = {
  admin: badgeTone("genesis"),
  member: badgeTone("ok"),
  guest: badgeTone("neutral"),
};

/** Genesis / Operator badge — the root network identity. */
const GENESIS_STYLE: CSSProperties = badgeTone("genesis");

function formatDate(ts: number): string {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleDateString();
}

function shortNonce(nonce: string): string {
  return nonce.length > 12 ? `${nonce.slice(0, 6)}…${nonce.slice(-4)}` : nonce;
}

export const INVITE_AIRLOCK_BASE = "https://iyou.me/airlock/";

export function base64UrlEncode(str: string): string {
  if (typeof btoa === "undefined") {
    const buf = (globalThis as unknown as { Buffer?: { from: (s: string, enc: string) => { toString: (enc: string) => string } } }).Buffer;
    return buf ? buf.from(str, "utf-8").toString("base64url") : "";
  }
  const utf8Bytes = new TextEncoder().encode(str);
  let binary = "";
  for (let i = 0; i < utf8Bytes.length; i++) {
    binary += String.fromCharCode(utf8Bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function buildInviteLink(token: { token_base64?: string; token_json?: string }): string {
  const b64 =
    token.token_base64 ||
    (token.token_json ? base64UrlEncode(token.token_json) : base64UrlEncode(JSON.stringify(token)));
  return `${INVITE_AIRLOCK_BASE}?invite=${b64}`;
}

export function isInviteActionable(
  inv: Pick<InviteRecord, "status" | "uses_count" | "max_uses">,
): boolean {
  if (inv.status === "revoked" || inv.status === "expired") {
    return false;
  }
  const resolved = resolveInviteStatus(inv).label.toLowerCase();
  if (resolved === "exhausted") {
    return false;
  }
  return (
    inv.status === "live" ||
    (inv as any).status === "claimed" ||
    resolved === "live" ||
    resolved === "claimed"
  );
}

export default function InviteManager() {
  const [issuer, setIssuer] = useState<IssuerStatus | null>(null);
  const [invites, setInvites] = useState<InviteRecord[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  // Minting modal state.
  const [showModal, setShowModal] = useState(false);
  const [tier, setTier] = useState<InviteTier>("member");
  const [maxUses, setMaxUses] = useState<number>(1);
  const [validDays, setValidDays] = useState<number>(30);
  const [satelliteId, setSatelliteId] = useState<string>("");
  const [extraScopes, setExtraScopes] = useState<string[]>([]);
  const [minting, setMinting] = useState(false);
  const [mintError, setMintError] = useState<string | null>(null);
  const [mintedToken, setMintedToken] = useState<InviteCapabilityToken | null>(null);
  const [qrUrl, setQrUrl] = useState<string | null>(null);
  // Airlock deep link (`https://iyou.me/airlock/?invite=…`) — built by the
  // enclave alongside the QR so the two can never encode different tokens.
  const [inviteLink, setInviteLink] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);

  const [revokingNonce, setRevokingNonce] = useState<string | null>(null);
  const [copiedRowNonce, setCopiedRowNonce] = useState<string | null>(null);

  // Issuer standing inputs: contact book size and the operator-tunable
  // threshold. None of this is a developer affordance — the enclave enforces
  // the real policy; this only decides what the panel has to show.
  const [contacts, setContacts] = useState<{ peer_id: string }[]>([]);
  const [thresholdDraft, setThresholdDraft] = useState<number | null>(null);
  const [thresholdSaved, setThresholdSaved] = useState<number | null>(null);
  const [thresholdError, setThresholdError] = useState<string | null>(null);
  const [savingThreshold, setSavingThreshold] = useState(false);

  const contactCount = contacts.length;
  const threshold = clampThreshold(issuer?.vetting?.min_contacts_required ?? 5);

  const standing = useMemo(
    () => deriveInviteStanding({ issuer, devMode: isDevMode(), contactCount }),
    [issuer, contactCount],
  );

  // `max_uses` ceiling: 4 for ordinary peers, 100 for Genesis / Operator.
  const maxUsesLimitValue = useMemo(() => maxUsesLimit(standing, issuer), [standing, issuer]);

  // Rolling 30-day issuance quota. `limit === null` (Genesis / Operator, Admin)
  // means no cap is in force, so the pill reads "Unlimited" and minting is
  // never blocked by quota.
  const quota = useMemo(() => quotaStanding(standing, issuer), [standing, issuer]);

  // Capability badge for a waived issuer (Genesis / Admin / dev build), or null
  // for an ordinary member — whose standing is stated as plain requirements
  // instead. Never a banner: a granted capability is not an error state.
  const badge = useMemo(() => standingBadge(standing), [standing]);

  // The plain-language eligibility line for an ordinary member. Null for a
  // waived issuer, whose requirements are summarised by the badge tooltip.
  const requirements = standing.bypassed ? null : memberRequirements(issuer);

  // Clamp a draft `max_uses` into the current ceiling. Applied on read so a
  // standing change (e.g. rotating away from Genesis) can never leave a
  // stale over-limit value in the input.
  const effectiveMaxUses = Math.min(maxUsesLimitValue, Math.max(1, maxUses));

  // Why minting is disabled, if at all: a moderation flag / vetting gate
  // first, then quota. Genesis / Operator and Admin have no cap in force, so
  // `quota.exhausted` is false and neither reason can appear for them.
  const blockedReason: string | null = quota.exhausted
    ? `Rolling 30-day issuance quota exhausted (${quota.used} of ${quota.limit} used). Revoke an unused invite to refund a slot.`
    : standing.blocked_reason;

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const [status, records, contactList] = await Promise.all([
        invoke<IssuerStatus>("get_issuer_status"),
        invoke<InviteRecord[]>("list_invites"),
        // Best-effort: drives the "root identity with an empty contact book"
        // bootstrap case. The enclave also computes this server-side.
        invoke<{ peer_id: string }[]>("list_contacts").catch(() => []),
      ]);
      setIssuer(status);
      setInvites(records ?? []);
      setContacts(contactList ?? []);
      setError(null);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const openModal = () => {
    setMintError(null);
    setMintedToken(null);
    setQrUrl(null);
    setInviteLink(null);
    setCopied(false);
    setCopiedLink(false);
    setThresholdError(null);
    // Members may only issue member-tier invites.
    setTier(issuer?.role === "admin" ? "member" : "member");
    setMaxUses(1);
    setValidDays(30);
    setSatelliteId("");
    setExtraScopes([]);
    setThresholdDraft(null);
    setShowModal(true);
  };

  const closeModal = () => {
    setShowModal(false);
    setMintedToken(null);
    setQrUrl(null);
    setInviteLink(null);
    setCopiedLink(false);
  };

  /**
   * Persist the operator-tunable mutual-contact threshold. The enclave clamps
   * the value into [1, 50] and is the enforcing authority — this control tunes
   * the gate, it can never switch it off for ordinary members.
   */
  const handleSaveThreshold = async () => {
    if (thresholdDraft === null) return;
    setSavingThreshold(true);
    setThresholdError(null);
    try {
      const applied = await invoke<number>("set_vetting_threshold", {
        minContacts: thresholdDraft,
      });
      setThresholdSaved(applied);
      setThresholdDraft(null);
      await refresh();
    } catch (err) {
      setThresholdError(String(err));
    } finally {
      setSavingThreshold(false);
    }
  };

  const toggleScope = (scope: string) => {
    setExtraScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  };

  const handleMint = async () => {
    setMinting(true);
    setMintError(null);
    try {
      const token = await invoke<InviteCapabilityToken>("create_invite_token", {
        tier,
        maxUses: effectiveMaxUses,
        validDays,
        scope: ["join", ...extraScopes],
        satelliteId: satelliteId.trim() || null,
      });
      setMintedToken(token);
      // The enclave builds the airlock deep link and the QR from this same
      // token JSON, so the copyable link and the scanned code cannot drift.
      let qr: InviteQrPayload | null = null;
      try {
        qr = await invoke<InviteQrPayload>("render_invite_qr", {
          tokenJson: JSON.stringify(token),
        });
      } catch {
        // QR rendering is best-effort — the copyable JSON remains usable.
      }
      setInviteLink(qr?.link ?? null);
      setQrUrl(qr?.qr_data_url ?? null);
      await refresh();
    } catch (err) {
      setMintError(String(err));
    } finally {
      setMinting(false);
    }
  };

  const handleCopyLink = async () => {
    if (!inviteLink) return;
    try {
      await writeText(inviteLink);
      setCopiedLink(true);
      setTimeout(() => setCopiedLink(false), 1800);
    } catch {
      // Clipboard plugin unavailable — fallback to navigator.
      try {
        await navigator.clipboard.writeText(inviteLink);
        setCopiedLink(true);
        setTimeout(() => setCopiedLink(false), 1800);
      } catch {
        // no-op
      }
    }
  };

  const handleCopyRowLink = async (inv: InviteRecord) => {
    const link = buildInviteLink(inv);
    try {
      await writeText(link);
      setCopiedRowNonce(inv.nonce);
      setTimeout(() => {
        setCopiedRowNonce((cur) => (cur === inv.nonce ? null : cur));
      }, 1800);
    } catch {
      try {
        await navigator.clipboard.writeText(link);
        setCopiedRowNonce(inv.nonce);
        setTimeout(() => {
          setCopiedRowNonce((cur) => (cur === inv.nonce ? null : cur));
        }, 1800);
      } catch {
        // clipboard unavailable
      }
    }
  };

  const openQrModal = async (inv: InviteRecord) => {
    setMintError(null);
    let parsed: InviteCapabilityToken;
    try {
      parsed = JSON.parse(inv.token_json);
    } catch {
      parsed = {
        v: 1,
        issuer_did: inv.issuer_did,
        satellite_id: "",
        nonce: inv.nonce,
        max_uses: inv.max_uses,
        uses_count: inv.uses_count,
        tier: inv.tier,
        created_at: inv.created_at,
        expires_at: inv.expires_at,
        scope: ["join"],
        signature: "",
      };
    }

    setMintedToken(parsed);
    const fallbackLink = buildInviteLink(inv);
    setInviteLink(fallbackLink);
    setShowModal(true);

    try {
      const qr = await invoke<InviteQrPayload>("render_invite_qr", {
        tokenJson: inv.token_json,
      });
      if (qr) {
        setInviteLink(qr.link || fallbackLink);
        setQrUrl(qr.qr_data_url || null);
      }
    } catch {
      // Best-effort: copyable link and JSON remain usable
    }
  };

  const handleRevoke = async (nonce: string) => {
    setRevokingNonce(nonce);
    try {
      await invoke("revoke_invite", { nonce });
      await refresh();
    } catch (err) {
      setError(String(err));
    } finally {
      setRevokingNonce(null);
    }
  };

  const handleCopy = async () => {
    if (!mintedToken) return;
    try {
      await writeText(JSON.stringify(mintedToken));
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard plugin unavailable — fallback to navigator.
      try {
        await navigator.clipboard.writeText(JSON.stringify(mintedToken));
        setCopied(true);
        setTimeout(() => setCopied(false), 1800);
      } catch {
        // no-op
      }
    }
  };

  const quotaLabel = (): string => {
    if (!issuer) return "…";
    return quota.label;
  };

  const standingBadgeGroup = () => {
    if (!issuer) return null;
    const v = issuer.vetting;
    const required = v.min_contacts_required ?? 5;
    const isFullyVetted = standing.bypassed || (v.account_age_ok && v.contacts_ok && v.flags_ok);
    const isFlagged = !v.flags_ok;

    let icon = "✓";
    let statusText = "Fully Vetted";
    let toneKind: "ok" | "warn" | "danger" = "ok";

    if (isFlagged) {
      icon = "✗";
      statusText = "Moderation Flagged";
      toneKind = "danger";
    } else if (!isFullyVetted) {
      icon = "✗";
      statusText = "Under-Vetted";
      toneKind = "warn";
    }

    const contactsLabel = isFullyVetted
      ? `${v.contact_count} mutuals`
      : `${v.contact_count}/${required} mutuals`;

    return (
      <span
        data-testid="invite-standing"
        title={
          isFullyVetted
            ? "All vetting requirements satisfied"
            : isFlagged
              ? `${v.active_moderation_flags} active moderation flags`
              : "Account age or mutual contacts threshold pending"
        }
        style={{
          ...badgeTone(toneKind),
          fontSize: "0.72rem",
          padding: "0.15rem 0.55rem",
          borderRadius: "999px",
          fontWeight: 700,
        }}
      >
        {icon} {statusText} ({v.account_age_days}d · {contactsLabel} · {v.active_moderation_flags} flags)
      </span>
    );
  };

  return (
    <div data-testid="invite-manager">
      {/* Header + issuer standing */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: "0.75rem",
          marginBottom: "1rem",
        }}
      >
        <div>
          <h3 style={{ fontSize: "1.05rem", fontWeight: 700, color: tone("text", "#0f172a"), margin: 0 }}>
            {"\uD83D\uDCE8"} Invite Capability Tokens
          </h3>
          <div
            style={{
              fontSize: "0.8rem",
              color: tone("text-muted", "#6b7280"),
              marginTop: "0.25rem",
              display: "flex",
              alignItems: "center",
              gap: "0.5rem",
              flexWrap: "wrap",
            }}
          >
            {/* 1. Capability Badge (Consolidates Genesis Cohort Sponsor, removes redundant Genesis/Operator duplicate) */}
            {standing.is_genesis ? (
              <span
                data-testid="invite-genesis-badge"
                title={badge?.tooltip ?? GENESIS_BADGE_TOOLTIP}
                style={{
                  ...GENESIS_STYLE,
                  fontSize: "0.72rem",
                  padding: "0.15rem 0.55rem",
                  borderRadius: "999px",
                  fontWeight: 700,
                  cursor: "help",
                }}
              >
                Genesis Cohort Sponsor
              </span>
            ) : (
              <span
                data-testid="invite-role"
                style={{
                  ...ROLE_STYLE[issuer?.role ?? "member"],
                  fontSize: "0.72rem",
                  padding: "0.15rem 0.55rem",
                  borderRadius: "999px",
                  fontWeight: 700,
                }}
              >
                {ROLE_LABEL[issuer?.role ?? "member"]}
              </span>
            )}

            {badge && !standing.is_genesis && (
              <span
                data-testid={badge.testId}
                title={badge.tooltip}
                style={{
                  ...badgeTone("genesis"),
                  fontSize: "0.72rem",
                  padding: "0.15rem 0.55rem",
                  borderRadius: "999px",
                  fontWeight: 700,
                  cursor: "help",
                }}
              >
                {badge.label}
              </span>
            )}

            {/* 2. Issuance Quota Badge */}
            <span
              data-testid="invite-quota"
              title={
                quota.limit === null
                  ? "Rolling 30-day issuance window — no quota limit in force"
                  : `Rolling 30-day issuance window — ${quota.used} of ${quota.limit} used`
              }
            >
              {"\uD83D\uDCC5"} {quotaLabel()}
            </span>

            {/* 3. Standing Badge */}
            {standingBadgeGroup()}
          </div>
        </div>
        <button type="button" onClick={openModal} data-testid="invite-issue-button">
          {"\u2709\uFE0F"} Issue Invite
        </button>
      </div>

      {error && (
        <div
          data-testid="invite-error"
          style={{ ...NOTICE_STYLE, ...badgeTone("danger") }}
        >
          {error}
        </div>
      )}

      {/* Issued token ledger */}
      <div style={{ overflowX: "auto" }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.84rem" }}>
          <thead>
            <tr
              style={{
                textAlign: "left",
                color: tone("heading", "#6b7280"),
                borderBottom: `2px solid ${tone("border", "#e5e7eb")}`,
              }}
            >
              <th style={{ padding: "0.4rem 0.6rem" }}>Nonce</th>
              <th style={{ padding: "0.4rem 0.6rem" }}>Tier</th>
              <th style={{ padding: "0.4rem 0.6rem" }}>Status</th>
              <th style={{ padding: "0.4rem 0.6rem" }}>Recipient</th>
              <th style={{ padding: "0.4rem 0.6rem" }}>Uses</th>
              <th style={{ padding: "0.4rem 0.6rem" }}>Expires</th>
              <th style={{ padding: "0.4rem 0.6rem" }} />
            </tr>
          </thead>
          <tbody>
            {invites.length === 0 && (
              <tr>
                <td colSpan={7} style={{ padding: "1rem 0.6rem", color: tone("text-muted", "#9ca3af") }}>
                  {loading ? "Loading invites…" : "No invites issued yet."}
                </td>
              </tr>
            )}
            {invites.map((inv) => (
              <tr
                key={inv.nonce}
                data-testid={`invite-row-${inv.nonce}`}
                style={{ borderBottom: `1px solid ${tone("border-row", "#f3f4f6")}` }}
              >
                <td style={{ padding: "0.5rem 0.6rem", fontFamily: "monospace", fontSize: "0.78rem" }}>
                  {shortNonce(inv.nonce)}
                </td>
                <td style={{ padding: "0.5rem 0.6rem" }}>{ROLE_LABEL[inv.tier] ?? inv.tier}</td>
                <td style={{ padding: "0.5rem 0.6rem" }}>
                  {(() => {
                    const st = resolveInviteStatus(inv);
                    return (
                      <span
                        data-testid={`invite-status-${inv.nonce}`}
                        style={{
                          ...st.style,
                          fontSize: "0.72rem",
                          padding: "0.15rem 0.55rem",
                          borderRadius: "999px",
                          fontWeight: 600,
                        }}
                      >
                        {st.label}
                      </span>
                    );
                  })()}
                </td>
                <td style={{ padding: "0.5rem 0.6rem", fontFamily: "monospace", fontSize: "0.75rem" }}>
                  {inv.child_did ? shortNonce(inv.child_did) : "—"}
                </td>
                <td style={{ padding: "0.5rem 0.6rem" }}>
                  {inv.uses_count} / {inv.max_uses}
                </td>
                <td style={{ padding: "0.5rem 0.6rem" }}>{formatDate(inv.expires_at)}</td>
                <td style={{ padding: "0.5rem 0.6rem", textAlign: "right" }}>
                  <div style={{ display: "flex", gap: "0.4rem", justifyContent: "flex-end", alignItems: "center" }}>
                    {isInviteActionable(inv) && (
                      <>
                        <button
                          type="button"
                          data-testid={`invite-copy-link-${inv.nonce}`}
                          onClick={() => handleCopyRowLink(inv)}
                          title={copiedRowNonce === inv.nonce ? "Copied!" : "Copy airlock invite link"}
                          style={{
                            fontSize: "0.75rem",
                            color: tone("text", "#374151"),
                            background: tone("surface-sunken", "#f3f4f6"),
                            border: `1px solid ${tone("border", "#d1d5db")}`,
                            borderRadius: "6px",
                            padding: "0.25rem 0.55rem",
                            cursor: "pointer",
                          }}
                        >
                          {copiedRowNonce === inv.nonce ? "Copied!" : "Copy Link"}
                        </button>
                        <button
                          type="button"
                          data-testid={`invite-qr-${inv.nonce}`}
                          onClick={() => openQrModal(inv)}
                          title="View QR Code"
                          style={{
                            fontSize: "0.75rem",
                            color: tone("text", "#374151"),
                            background: tone("surface-sunken", "#f3f4f6"),
                            border: `1px solid ${tone("border", "#d1d5db")}`,
                            borderRadius: "6px",
                            padding: "0.25rem 0.55rem",
                            cursor: "pointer",
                          }}
                        >
                          QR
                        </button>
                      </>
                    )}
                    {inv.status !== "revoked" && (
                      <button
                        type="button"
                        data-testid={`invite-revoke-${inv.nonce}`}
                        onClick={() => handleRevoke(inv.nonce)}
                        disabled={revokingNonce === inv.nonce}
                        style={{
                          fontSize: "0.75rem",
                          color: tone("danger-fg", "#b91c1c"),
                          borderRadius: "6px",
                          padding: "0.25rem 0.6rem",
                        }}
                      >
                        {revokingNonce === inv.nonce ? "…" : "Revoke"}
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Minting modal */}
      {showModal && (
        <div
          data-testid="invite-modal"
          style={{
            position: "fixed",
            inset: 0,
            background: tone("overlay", "rgba(15,23,42,0.45)"),
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            zIndex: 1000,
          }}
          onClick={closeModal}
        >
          <div
            role="dialog"
            aria-label="Issue invite"
            onClick={(e) => e.stopPropagation()}
            style={{
              background: tone("surface", "#ffffff"),
              color: tone("text", "#0f172a"),
              borderRadius: "12px",
              padding: "1.5rem",
              maxWidth: 520,
              width: "92%",
              maxHeight: "88vh",
              overflowY: "auto",
              boxShadow: "0 20px 50px rgba(0,0,0,0.25)",
            }}
          >
            {mintedToken ? (
              <>
                <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.85rem" }}>
                  <span style={{ fontSize: "1.25rem" }}>{"\u2705"}</span>
                  <h3 style={{ margin: 0, fontSize: "1.05rem", color: tone("text", "#0f172a") }}>
                    Invite minted and signed
                  </h3>
                </div>
                <p style={{ fontSize: "0.82rem", color: tone("text-muted", "#6b7280"), marginTop: 0 }}>
                  Share the link below (or scan the QR) with the person you are
                  inviting. Scanning opens the airlock page, which decodes the
                  token and validates it against your DID.
                </p>
                <div
                  style={{
                    display: "flex",
                    gap: "1rem",
                    alignItems: "flex-start",
                    flexWrap: "wrap",
                  }}
                >
                  <div style={{ flex: 1, minWidth: 240 }}>
                    <textarea
                      data-testid="invite-token-json"
                      readOnly
                      value={JSON.stringify(mintedToken)}
                      rows={9}
                      style={{
                        width: "100%",
                        fontFamily: "monospace",
                        fontSize: "0.68rem",
                        padding: "0.5rem",
                        borderRadius: "6px",
                        border: `1px solid ${tone("border", "#d1d5db")}`,
                        background: tone("surface-sunken", "#f9fafb"),
                        color: tone("text", "#0f172a"),
                      }}
                    />
                    <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", marginTop: "0.5rem" }}>
                      <button
                        type="button"
                        data-testid="invite-copy-json"
                        onClick={handleCopy}
                        style={{ fontSize: "0.82rem" }}
                      >
                        {copied ? "✓ Copied" : "Copy Token JSON"}
                      </button>
                      {inviteLink && (
                        <button
                          type="button"
                          data-testid="invite-copy-link"
                          onClick={handleCopyLink}
                          style={{ fontSize: "0.82rem" }}
                        >
                          {copiedLink ? "✓ Link Copied" : "Copy Invite Link"}
                        </button>
                      )}
                    </div>
                  </div>
                  {qrUrl && (
                    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: "0.35rem" }}>
                      <img
                        data-testid="invite-qr-image"
                        src={qrUrl}
                        alt="Invite link QR code"
                        // The QR image keeps a light backdrop in BOTH themes on purpose: a QR code is
                        // only scannable as dark modules on a light field, so
                        // inverting it for dark mode would break redemption.
                        style={{
                          width: 180,
                          height: 180,
                          borderRadius: 8,
                          background: "#ffffff",
                          border: `1px solid ${tone("border", "#e5e7eb")}`,
                        }}
                      />
                      <span style={{ fontSize: "0.72rem", color: tone("text-muted", "#6b7280") }}>
                        Scan to open invite link
                      </span>
                      <p
                        data-testid="invite-qr-hint"
                        style={{
                          fontSize: "0.74rem",
                          color: tone("text-muted", "#6b7280"),
                          margin: "0.35rem 0 0",
                          textAlign: "center",
                          maxWidth: 220,
                        }}
                      >
                        {INVITE_QR_MODAL_HELPER_COPY}
                      </p>
                    </div>
                  )}
                </div>
                <div style={{ display: "flex", justifyContent: "flex-end", marginTop: "1rem" }}>
                  <button type="button" onClick={closeModal} data-testid="invite-close-modal">
                    Done
                  </button>
                </div>
              </>
            ) : (
              <>
                <h3 style={{ margin: "0 0 0.25rem", fontSize: "1.05rem", color: tone("text", "#0f172a") }}>
                  Issue Invite
                </h3>
                <p style={{ fontSize: "0.8rem", color: tone("text-muted", "#6b7280"), margin: "0 0 1rem" }}>
                  Mint a signed capability token bound to your Level 1 identity.
                  {quota.limit === null
                    ? " No 30-day issuance quota applies to you."
                    : ` Members: ≤ ${quota.limit} per rolling 30 days, member tier only.`}
                </p>

                {/* Standing summary. A waived issuer gets a capability badge; an
                    ordinary member gets a plain requirements line. Neither is a
                    banner: neither is an error state. */}
                {badge && (
                  <div style={{ marginBottom: "0.9rem" }}>
                    <span
                      data-testid="invite-modal-standing-badge"
                      title={badge.tooltip}
                      style={{
                        ...badgeTone("genesis"),
                        display: "inline-block",
                        fontSize: "0.78rem",
                        padding: "0.25rem 0.65rem",
                        borderRadius: "999px",
                        fontWeight: 700,
                        cursor: "help",
                      }}
                    >
                      {"\u2726"} {badge.label}
                    </span>
                  </div>
                )}
                {requirements && (
                  <div
                    data-testid="invite-member-requirements"
                    style={{
                      ...NOTICE_STYLE,
                      ...badgeTone("accent"),
                      marginBottom: "0.9rem",
                    }}
                  >
                    {"\u2139\uFE0F"} {requirements}
                  </div>
                )}

                <label style={{ display: "block", marginBottom: "0.9rem", fontSize: "0.85rem", fontWeight: 600 }}>
                  Tier
                  <select
                    data-testid="invite-tier-select"
                    value={tier}
                    onChange={(e) => setTier(e.target.value as InviteTier)}
                    disabled={issuer?.role !== "admin"}
                    style={{ display: "block", width: "100%", marginTop: "0.3rem", fontSize: "0.85rem" }}
                  >
                    {(issuer?.role === "admin" ? ["member", "admin", "guest"] : ["member"]).map((t) => (
                      <option key={t} value={t}>
                        {ROLE_LABEL[t as InviteTier]}
                      </option>
                    ))}
                  </select>
                </label>

                {/* RFC-002 §5.2 mutual-contact threshold.
                    Hidden entirely for a waived issuer: the gate does not apply
                    to them, so a numeric control over it would be noise. Shown
                    to ordinary members behind a disclosure, because the enclave
                    does let an operator tune the gate for them (never disable
                    it), and that needs a home. */}
                {!standing.bypassed && (
                  <details data-testid="invite-threshold-details" style={{ marginBottom: "0.9rem" }}>
                    <summary
                      data-testid="invite-threshold-summary"
                      style={{
                        cursor: "pointer",
                        fontSize: "0.8rem",
                        fontWeight: 600,
                        color: tone("text-muted", "#6b7280"),
                      }}
                    >
                      Network policy — mutual-contact threshold
                    </summary>
                    <div style={{ marginTop: "0.6rem" }}>
                      <label
                        data-testid="invite-threshold-label"
                        style={{ display: "block", fontSize: "0.85rem", fontWeight: 600 }}
                      >
                        Mutual contacts required {">="}{" "}
                        <input
                          data-testid="invite-threshold"
                          type="number"
                          min={MIN_CONTACTS_FLOOR}
                          max={MAX_CONTACTS_CEILING}
                          value={thresholdDraft ?? threshold}
                          onChange={(e) => setThresholdDraft(Number(e.target.value))}
                          style={{
                            display: "inline-block",
                            width: "5rem",
                            margin: "0 0.25rem",
                            fontSize: "0.85rem",
                            fontWeight: 600,
                          }}
                        />{" "}
                        <span style={{ fontWeight: 400, color: tone("text-muted", "#6b7280") }}>
                          (current: {contactCount})
                        </span>
                        <span
                          style={{
                            display: "block",
                            fontWeight: 400,
                            fontSize: "0.75rem",
                            color: tone("text-muted", "#6b7280"),
                            marginTop: "0.25rem",
                          }}
                        >
                          {`Applies to ordinary member issuers. Range ${MIN_CONTACTS_FLOOR}–${MAX_CONTACTS_CEILING}.`}
                        </span>
                      </label>
                      {thresholdDraft !== null && (
                        <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginTop: "0.5rem" }}>
                          <button
                            type="button"
                            onClick={handleSaveThreshold}
                            disabled={savingThreshold}
                            data-testid="invite-threshold-save"
                            style={{ fontSize: "0.78rem" }}
                          >
                            {savingThreshold ? "Saving…" : "Save threshold"}
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setThresholdDraft(null);
                              setThresholdError(null);
                            }}
                            data-testid="invite-threshold-cancel"
                            style={{ fontSize: "0.78rem" }}
                          >
                            Reset
                          </button>
                        </div>
                      )}
                      {thresholdDraft === null && thresholdSaved !== null && (
                        <div
                          data-testid="invite-threshold-saved"
                          style={{
                            ...NOTICE_STYLE,
                            ...badgeTone("ok"),
                            marginTop: "0.5rem",
                            marginBottom: 0,
                          }}
                        >
                          ✓ Threshold applied: need {"≥"} {thresholdSaved} mutual contacts
                        </div>
                      )}
                      {thresholdError && (
                        <div
                          data-testid="invite-threshold-error"
                          style={{ ...NOTICE_STYLE, ...badgeTone("danger"), marginTop: "0.5rem", marginBottom: 0 }}
                        >
                          {thresholdError}
                        </div>
                      )}
                    </div>
                  </details>
                )}

                <div style={{ display: "flex", gap: "1rem", flexWrap: "wrap", marginBottom: "0.9rem" }}>
                  <label style={{ fontSize: "0.85rem", fontWeight: 600, flex: 1 }}>
                    {`Max uses (1–${maxUsesLimitValue})`}
                    <input
                      data-testid="invite-max-uses"
                      type="number"
                      min={1}
                      max={maxUsesLimitValue}
                      value={maxUses}
                      onChange={(e) =>
                        setMaxUses(
                          Math.max(1, Math.min(maxUsesLimitValue, Number(e.target.value) || 1)),
                        )
                      }
                      style={{ display: "block", width: "100%", marginTop: "0.3rem", fontSize: "0.85rem" }}
                    />
                  </label>
                  {(standing.is_genesis || standing.is_admin) && maxUsesLimitValue > 4 && (
                    <span
                      data-testid="invite-max-uses-hint"
                      style={{
                        alignSelf: "flex-end",
                        fontSize: "0.74rem",
                        color: tone("text-muted", "#6b7280"),
                        marginBottom: "1.35rem",
                      }}
                    >
                      Community-scale codes enabled for Genesis / Operator
                    </span>
                  )}
                  <label style={{ fontSize: "0.85rem", fontWeight: 600, flex: 1 }}>
                    Valid days (1–90)
                    <input
                      data-testid="invite-valid-days"
                      type="number"
                      min={1}
                      max={90}
                      value={validDays}
                      onChange={(e) => setValidDays(Math.max(1, Math.min(90, Number(e.target.value) || 1)))}
                      style={{ display: "block", width: "100%", marginTop: "0.3rem", fontSize: "0.85rem" }}
                    />
                  </label>
                </div>

                <label style={{ display: "block", marginBottom: "0.9rem", fontSize: "0.85rem", fontWeight: 600 }}>
                  Satellite (optional, empty = portable)
                  <input
                    data-testid="invite-satellite"
                    type="text"
                    value={satelliteId}
                    onChange={(e) => setSatelliteId(e.target.value)}
                    placeholder="sat.iyou.me"
                    style={{ display: "block", width: "100%", marginTop: "0.3rem", fontSize: "0.85rem" }}
                  />
                </label>

                <div style={{ marginBottom: "0.9rem", fontSize: "0.85rem", fontWeight: 600 }}>
                  Scope
                  <div style={{ display: "flex", flexDirection: "column", gap: "0.3rem", marginTop: "0.35rem" }}>
                    <label style={{ fontWeight: 500, fontSize: "0.82rem" }}>
                      <input type="checkbox" checked disabled /> join (required)
                    </label>
                    {SCOPE_OPTIONS.map((s) => (
                      <label key={s} style={{ fontWeight: 500, fontSize: "0.82rem" }}>
                        <input
                          type="checkbox"
                          data-testid={`invite-scope-${s}`}
                          checked={extraScopes.includes(s)}
                          onChange={() => toggleScope(s)}
                        />{" "}
                        {s}
                      </label>
                    ))}
                  </div>
                </div>

                {mintError && (
                  <div
                    data-testid="invite-mint-error"
                    style={{ ...NOTICE_STYLE, ...badgeTone("danger"), whiteSpace: "pre-wrap" }}
                  >
                    {mintError}
                  </div>
                )}

                {standing.blocked_reason && (
                  <div
                    data-testid="invite-blocked-reason"
                    style={{ ...NOTICE_STYLE, ...badgeTone("warn") }}
                  >
                    {"\u26A0\uFE0F"} {standing.blocked_reason}
                  </div>
                )}

                {/* Standing note for an uncapped issuer. Positive, not a warning:
                    the operator should see that no cap applies rather than infer
                    it from an absent banner. */}
                {quota.limit === null && (
                  <div
                    data-testid="invite-quota-waived"
                    style={{ ...NOTICE_STYLE, ...badgeTone("ok") }}
                  >
                    {"\u2713"} {standing.is_genesis ? "Genesis / Operator" : "Admin"} — no 30-day
                    issuance quota limit. {quota.used} issued in the current window.
                  </div>
                )}

                {/* Quota exhaustion notice. Rendered only for a *capped* issuer:
                    with no limit in force (Genesis / Operator, Admin) the
                    predicate can never trip, so no banner appears. */}
                {quota.exhausted && (
                  <div
                    data-testid="invite-quota-exhausted"
                    style={{ ...NOTICE_STYLE, ...badgeTone("danger") }}
                  >
                    {"\u26A0\uFE0F"} {blockedReason}
                  </div>
                )}

                <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.6rem", marginTop: "0.25rem" }}>
                  <button type="button" onClick={closeModal} data-testid="invite-cancel-modal">
                    Cancel
                  </button>
                  <button
                    type="button"
                    onClick={handleMint}
                    disabled={minting || !standing.can_mint || quota.exhausted}
                    data-testid="invite-submit"
                    title={blockedReason ?? undefined}
                    style={{ opacity: minting || !standing.can_mint || quota.exhausted ? 0.6 : 1 }}
                  >
                    {minting ? "\u23F3 Minting…" : "\u2709\uFE0F Mint & Sign Invite"}
                  </button>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}