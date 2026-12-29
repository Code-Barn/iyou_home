"""
persona_switch.py — Canonical Cryptographically Verified Persona Session Re-Anchoring.

Canonical hub source: ``omni_social/templates/core/persona_switch.py``
Distributed via ``scripts/sync_ecosystem_specs.py`` into every satellite's
``docs/ecosystem_shared/persona_switch.py``.

Drop-in 3-line wiring in any satellite's ``config/urls.py``:
    from apps.core.persona_switch import persona_switch_urlpatterns
    urlpatterns += persona_switch_urlpatterns()

Optionally pass ``on_persona_switched(request, target_user, payload)`` for
satellite-specific provisioning (e.g., ``UserLinkDeck`` on ``iyou_wun``).

Protocol (2-Step Ed25519 Challenge-Response):
1. ``POST /api/auth/persona-switch/challenge/`` — Authenticated, strict Django CSRF.
   Rejects Managed Tier 1 (``did:web:``) and Level 0 Anchor (``level <= 0``) with
   HTTP 403. Mints a 32-byte single-use hex nonce (60s TTL) bound to ``target_did``,
   ``level``, and ``origin`` in ``request.session["persona_switch_challenge"]``.
2. ``POST /api/auth/persona-switch/`` — Authenticated, strict Django CSRF.
   Pops the single-use challenge from session, decodes the raw 32-byte Ed25519
   public key from ``target_did`` (``did:key:z6Mk...``, multicodec ``0xed01``),
   cryptographically verifies the W3C Verifiable Presentation (as emitted by
   ``iyou_home`` ``:9001`` / ``did_rust::issue_vc`` and ``iyou_mobile``
   ``__IYOU_NATIVE_BRIDGE__``) or direct Ed25519 challenge signature, flushes
   the old session (``request.session.flush()``), re-evaluates sovereign admin
   posture strictly for ``target_did``, logs in ``target_user``, populates fresh
   RFC-007 session keys, and triggers fail-open ``iyou_link`` profile hydration.

Strict Security Invariants:
- NEVER ``@csrf_exempt``.
- Zero account takeover: rejects unsigned requests, forged signatures, wrong DIDs,
  expired nonces, and replayed nonces fail-closed with HTTP 403.
- Zero identity bleed: ``request.session.flush()`` guarantees no stale handles,
  ``npub``, ``noti_bell_token``, ``dep.*``, or L1 admin flags survive into L2.
- Strictly lowercase ``iyou`` brand casing.

License: GPL-3.0-or-later — Copyright (C) 2026 David Byers dba Byers Brands
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import time
from typing import Any, Callable
from urllib.parse import quote

from django.conf import settings
from django.contrib.auth import get_user_model, login
from django.contrib.auth.decorators import login_required
from django.http import HttpRequest, JsonResponse
from django.urls import path
from django.views.decorators.http import require_POST

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError:  # pragma: no cover
    Ed25519PublicKey = None  # type: ignore[assignment,misc]

try:
    import requests as _requests
except ImportError:  # pragma: no cover
    _requests = None

logger = logging.getLogger(__name__)

CHALLENGE_SESSION_KEY = "persona_switch_challenge"
CHALLENGE_TTL_SECONDS = 60
DEFAULT_LINK_BASE_URL = "https://link.iyou.me"

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_INDEX = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-fA-F]{128}$")


def _no_store_json(payload: dict[str, Any], status: int = 200) -> JsonResponse:
    response = JsonResponse(payload, status=status)
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    return response


def _decode_base58btc(value: str) -> bytes:
    if not value:
        raise ValueError("empty base58 payload")
    num = 0
    for ch in value:
        idx = _BASE58_INDEX.get(ch)
        if idx is None:
            raise ValueError(f"invalid base58 character: {ch!r}")
        num = num * 58 + idx
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    leading_zeros = 0
    for ch in value:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    return (b"\x00" * leading_zeros) + raw


def decode_did_key_ed25519(did: str) -> bytes:
    """Decode a W3C ``did:key:z6Mk...`` identifier to its 32-byte Ed25519 public key.

    Strictly requires multibase ``z`` (Base58BTC) and multicodec prefix ``0xed01``
    (Ed25519 public key). Rejects ``did:web:``, malformed encodings, and other key types.
    """
    if not isinstance(did, str):
        raise ValueError("DID must be a string")
    cleaned = did.strip()
    if not cleaned.startswith("did:key:z"):
        raise ValueError("Target DID must be a sovereign Ed25519 did:key:z... identifier")
    raw_multicodec = _decode_base58btc(cleaned[len("did:key:z") :])
    if len(raw_multicodec) != 34 or raw_multicodec[0] != 0xED or raw_multicodec[1] != 0x01:
        raise ValueError("Target DID multicodec prefix is not Ed25519 (0xed01)")
    return raw_multicodec[2:]


def decode_ed25519_signature(sig_str: str) -> bytes:
    """Decode a 64-byte Ed25519 signature from 128-char hex or Base58BTC (optional ``z``)."""
    if not isinstance(sig_str, str) or not sig_str.strip():
        raise ValueError("Empty signature")
    trimmed = sig_str.strip()
    if _HEX128_RE.match(trimmed):
        return bytes.fromhex(trimmed)
    candidate = trimmed[1:] if trimmed.startswith("z") else trimmed
    raw = _decode_base58btc(candidate)
    if len(raw) == 64:
        return raw
    raise ValueError("Signature must decode to 64 bytes (hex or Base58BTC)")


def _parse_json_body(request: HttpRequest) -> dict[str, Any]:
    if not request.body:
        return {}
    try:
        parsed = json.loads(request.body.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _parse_positive_level(raw: Any) -> int | None:
    if isinstance(raw, bool):
        return None
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return None
    if val <= 0:
        return None
    return val


def _is_managed_session(request: HttpRequest) -> bool:
    username = str(getattr(getattr(request, "user", None), "username", "") or "").strip()
    if username.startswith("did:web:"):
        return True
    session = getattr(request, "session", {}) or {}
    session_did = str(session.get("user_did") or session.get("custodial_did") or "").strip()
    if session_did.startswith("did:web:"):
        return True
    tier = str(session.get("account_tier") or "").strip().lower()
    if tier and tier != "sovereign" and not username.startswith("did:key:"):
        return True
    return False


def _canonical_vp_candidates(vp: dict[str, Any], holder_did: str) -> list[bytes]:
    """Build RFC 8785 / JCS and legacy canonical JSON byte candidates matching
    ``did_rust::issue_vc`` and ``iyou_idp/auth_bridge/views.py``."""
    non_proof = {k: v for k, v in vp.items() if k != "proof"}
    with_issuer = dict(non_proof)
    if "issuer" not in with_issuer and holder_did:
        with_issuer["issuer"] = holder_did

    legacy = {
        "@context": vp.get("@context", []),
        "type": vp.get("type", []),
        "holder": vp.get("holder", ""),
        "challenge": vp.get("challenge", ""),
        "verifiableCredential": vp.get("verifiableCredential", []),
        "issuer": vp.get("issuer", holder_did),
    }

    candidates = [
        json.dumps(non_proof, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
        json.dumps(with_issuer, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
        json.dumps(legacy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
        json.dumps(legacy, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
        json.dumps(non_proof, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
        json.dumps(with_issuer, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
    ]
    return list(dict.fromkeys(candidates))


def verify_persona_switch_proof(
    *,
    target_did: str,
    nonce: str,
    vp: dict[str, Any] | None = None,
    signature: str = "",
) -> bool:
    """Cryptographically verify that the holder of ``target_did`` signed ``nonce``.

    Supports:
    - W3C Verifiable Presentation (``iyou_home`` ``:9001`` / ``did_rust::issue_vc``
      / ``iyou_mobile`` ``__IYOU_NATIVE_BRIDGE__``), verifying ``vp["holder"] == target_did``
      and ``vp["challenge"] == nonce`` before checking the Ed25519 signature over canonical VP JSON.
    - Direct Ed25519 signature over ``nonce.encode("utf-8")`` when no VP envelope is sent.
    """
    if Ed25519PublicKey is None:
        logger.error("cryptography package missing; cannot verify Ed25519 persona switch proof")
        return False

    try:
        raw_pubkey = decode_did_key_ed25519(target_did)
        pubkey = Ed25519PublicKey.from_public_bytes(raw_pubkey)
    except Exception:
        return False

    if isinstance(vp, dict):
        holder = str(vp.get("holder") or "").strip()
        vp_challenge = str(vp.get("challenge") or "").strip()
        if holder != target_did or vp_challenge != nonce:
            return False

        proof_block = vp.get("proof")
        sig_str = ""
        if isinstance(proof_block, dict):
            sig_str = str(
                proof_block.get("proofValue")
                or proof_block.get("signatureValue")
                or proof_block.get("jws")
                or ""
            ).strip()
        if not sig_str and signature:
            sig_str = str(signature).strip()

        try:
            sig_bytes = decode_ed25519_signature(sig_str)
        except Exception:
            return False

        for candidate in _canonical_vp_candidates(vp, target_did):
            try:
                pubkey.verify(sig_bytes, candidate)
                return True
            except Exception:
                continue

        # Also tolerate raw challenge signature inside proofValue
        try:
            pubkey.verify(sig_bytes, nonce.encode("utf-8"))
            return True
        except Exception:
            return False

    if signature:
        try:
            sig_bytes = decode_ed25519_signature(signature)
            pubkey.verify(sig_bytes, nonce.encode("utf-8"))
            return True
        except Exception:
            return False

    return False


def evaluate_persona_admin_posture(user: Any) -> None:
    """Strictly evaluate sovereign admin privilege for ``user`` so L1 admin
    permissions NEVER bleed onto L2+ burner personas."""
    configured_admin = str(
        getattr(settings, "ADMIN_DID", "")
        or getattr(settings, "SOVEREIGN_ADMIN_DID", "")
        or ""
    ).strip()
    is_admin = bool(configured_admin and str(getattr(user, "username", "")).strip() == configured_admin)

    update_fields: list[str] = []
    if hasattr(user, "is_staff") and bool(user.is_staff) != is_admin:
        user.is_staff = is_admin
        update_fields.append("is_staff")
    if hasattr(user, "is_superuser") and bool(user.is_superuser) != is_admin:
        user.is_superuser = is_admin
        update_fields.append("is_superuser")
    if update_fields and hasattr(user, "save"):
        try:
            user.save(update_fields=update_fields)
        except TypeError:
            user.save()


def _hydrate_profile_from_link(request: HttpRequest, target_did: str) -> dict[str, str]:
    """Fail-open profile lookup against ``iyou_link`` ``/api/deck/by-did/<did>/``."""
    if not getattr(settings, "IYOU_LINK_BY_DID_ENABLED", True):
        return {}
    result: dict[str, str] = {"handle": "", "display_name": "", "nip05": "", "avatar_url": "", "nostr_pubkey_hex": ""}
    if _requests is None or not target_did:
        return result
    link_base = str(getattr(settings, "IYOU_LINK_BASE_URL", DEFAULT_LINK_BASE_URL) or DEFAULT_LINK_BASE_URL).rstrip("/")
    encoded_did = quote(target_did, safe=":")
    try:
        resp = _requests.get(
            f"{link_base}/api/deck/by-did/{encoded_did}/",
            headers={"Accept": "application/json"},
            timeout=1.5,
        )
        if getattr(resp, "status_code", 0) != 200:
            return result
        data = resp.json()
        if not isinstance(data, dict):
            return result
        handle = str(data.get("handle") or "").lstrip("@").strip()
        display_name = str(data.get("display_name") or "").strip()
        nip05 = str(data.get("nip05") or "").strip()
        avatar_url = str(data.get("avatar_url") or "").strip()
        pk = str(data.get("nostr_pubkey_hex") or "").strip().lower()
        if not _HEX64_RE.match(pk):
            pk = ""
        result = {
            "handle": handle,
            "display_name": display_name,
            "nip05": nip05,
            "avatar_url": avatar_url,
            "nostr_pubkey_hex": pk,
        }
        session = getattr(request, "session", None)
        if session is not None:
            if handle:
                session["user_handle"] = handle
            if display_name:
                session["user_display_name"] = display_name
            if nip05:
                session["user_nip05"] = nip05
            if avatar_url:
                session["user_avatar_url"] = avatar_url
            if pk:
                session["nostr_pubkey_hex"] = pk
            session["identity_hydrated_at"] = int(time.time())
    except Exception:
        pass
    return result


@login_required
@require_POST
def api_persona_switch_challenge(request: HttpRequest) -> JsonResponse:
    """Step 1: Mint a 60s single-use challenge nonce for switching to ``target_did``."""
    if _is_managed_session(request):
        return _no_store_json(
            {"error": "managed_tier_forbidden", "message": "Managed Tier 1 sessions cannot switch sovereign personas."},
            status=403,
        )

    payload = _parse_json_body(request)
    target_did = str(payload.get("target_did") or payload.get("did") or "").strip()
    if not target_did or target_did.startswith("did:web:"):
        return _no_store_json(
            {"error": "invalid_target_did", "message": "Target DID must be a sovereign did:key:z... identifier."},
            status=403,
        )
    try:
        decode_did_key_ed25519(target_did)
    except Exception:
        return _no_store_json(
            {"error": "invalid_target_did", "message": "Target DID must be a valid Ed25519 did:key:z... identifier."},
            status=403,
        )

    level = _parse_positive_level(payload.get("level", 1))
    if level is None:
        return _no_store_json(
            {"error": "level_zero_forbidden", "message": "Level 0 Anchor identities cannot authenticate web sessions."},
            status=403,
        )

    nonce = secrets.token_hex(32)
    expires_at = int(time.time()) + CHALLENGE_TTL_SECONDS
    origin = request.get_host() if hasattr(request, "get_host") else ""

    request.session[CHALLENGE_SESSION_KEY] = {
        "nonce": nonce,
        "target_did": target_did,
        "level": level,
        "origin": origin,
        "expires_at": expires_at,
    }
    request.session.modified = True

    return _no_store_json(
        {
            "challenge": nonce,
            "target_did": target_did,
            "level": level,
            "expires_at": expires_at,
        },
        status=200,
    )


def make_persona_switch_view(
    on_persona_switched: Callable[[HttpRequest, Any, dict[str, Any]], dict[str, Any] | None] | None = None,
):
    """Build the Step 2 ``POST /api/auth/persona-switch/`` view with an optional
    satellite hook ``on_persona_switched(request, target_user, payload)``."""

    @login_required
    @require_POST
    def api_persona_switch(request: HttpRequest) -> JsonResponse:
        if _is_managed_session(request):
            return _no_store_json(
                {"error": "managed_tier_forbidden", "message": "Managed Tier 1 sessions cannot switch sovereign personas."},
                status=403,
            )

        # Pop immediately (strictly single-use; prevents replay even on verification failure)
        stored = request.session.pop(CHALLENGE_SESSION_KEY, None)
        request.session.modified = True

        if not isinstance(stored, dict) or not stored.get("nonce"):
            return _no_store_json(
                {"error": "missing_challenge", "message": "No active persona switch challenge in session."},
                status=403,
            )

        now = int(time.time())
        if now > int(stored.get("expires_at") or 0):
            return _no_store_json(
                {"error": "challenge_expired", "message": "Persona switch challenge has expired."},
                status=403,
            )

        payload = _parse_json_body(request)
        target_did = str(payload.get("target_did") or payload.get("did") or "").strip()
        expected_did = str(stored.get("target_did") or "").strip()
        expected_nonce = str(stored.get("nonce") or "").strip()
        expected_origin = str(stored.get("origin") or "").strip()
        current_origin = request.get_host() if hasattr(request, "get_host") else ""

        if not target_did or target_did != expected_did:
            return _no_store_json(
                {"error": "did_mismatch", "message": "Target DID does not match issued challenge."},
                status=403,
            )
        if expected_origin and current_origin and current_origin != expected_origin:
            return _no_store_json(
                {"error": "origin_mismatch", "message": "Request origin does not match issued challenge."},
                status=403,
            )

        submitted_challenge = str(payload.get("challenge") or "").strip()
        if submitted_challenge and submitted_challenge != expected_nonce:
            return _no_store_json(
                {"error": "challenge_mismatch", "message": "Submitted challenge does not match session nonce."},
                status=403,
            )

        level = _parse_positive_level(payload.get("level", stored.get("level", 1)))
        if level is None:
            return _no_store_json(
                {"error": "level_zero_forbidden", "message": "Level 0 Anchor identities cannot authenticate web sessions."},
                status=403,
            )

        vp = payload.get("vp")
        if not isinstance(vp, dict):
            proof_alt = payload.get("proof")
            vp = proof_alt if isinstance(proof_alt, dict) else None
        signature = str(payload.get("signature") or "").strip()

        if not verify_persona_switch_proof(
            target_did=target_did,
            nonce=expected_nonce,
            vp=vp,
            signature=signature,
        ):
            return _no_store_json(
                {"error": "invalid_signature", "message": "Ed25519 signature verification failed for target DID."},
                status=403,
            )

        # Provision or fetch target_user anchored strictly to target_did
        UserModel = get_user_model()
        target_user, created = UserModel.objects.get_or_create(username=target_did)
        if created:
            target_user.set_unusable_password()
            target_user.save()

        # Re-evaluate sovereign admin posture strictly for target_did (zero L1->L2 privilege bleed)
        evaluate_persona_admin_posture(target_user)

        persona_name = str(payload.get("persona_name") or "").strip()[:80]

        # Flush old session completely so ZERO stale User A keys survive
        request.session.flush()
        auth_backend = str(
            getattr(settings, "PERSONA_SWITCH_AUTH_BACKEND", "django.contrib.auth.backends.ModelBackend")
        )
        login(request, target_user, backend=auth_backend)

        # Populate clean canonical RFC-007 session metadata for target_did
        request.session["user_did"] = target_did
        request.session["custodial_did"] = target_did
        request.session["account_tier"] = "sovereign"
        request.session["did_method"] = "key"
        request.session["derivation_level"] = level
        request.session["active_persona_level"] = level
        request.session["active_persona_name"] = persona_name
        request.session["is_sovereign"] = True

        hydrated = _hydrate_profile_from_link(request, target_did)
        extra: dict[str, Any] = {}
        if callable(on_persona_switched):
            hook_out = on_persona_switched(request, target_user, payload)
            if isinstance(hook_out, dict):
                extra = hook_out

        request.session.modified = True

        handle = str(extra.get("handle") or hydrated.get("handle") or "")
        return _no_store_json(
            {
                "success": True,
                "reanchored": True,
                "did": target_did,
                "active_did": target_did,
                "handle": handle,
                "persona_name": persona_name,
                "level": level,
                "active_persona_level": level,
            },
            status=200,
        )

    return api_persona_switch


api_persona_switch = make_persona_switch_view()


def persona_switch_urlpatterns(
    on_persona_switched: Callable[[HttpRequest, Any, dict[str, Any]], dict[str, Any] | None] | None = None,
) -> list[Any]:
    """Return canonical URL routes for drop-in mounting in ``config/urls.py``."""
    switch_view = make_persona_switch_view(on_persona_switched=on_persona_switched) if on_persona_switched else api_persona_switch
    return [
        path(
            "api/auth/persona-switch/challenge/",
            api_persona_switch_challenge,
            name="api_persona_switch_challenge",
        ),
        path(
            "api/auth/persona-switch/",
            switch_view,
            name="api_persona_switch",
        ),
    ]
