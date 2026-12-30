# Copyright (C) 2026 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Bearer authentication for the BCF-API (Phase F / §12).

BCF Managers authenticate via OAuth 2.0 (Phase 1.7 / ldap_manager); the tokens are
HS256 JWTs signed with the shared ``FILEENGINE_JWT_SECRET`` (as the bridges/mcp/
discussion issue + verify). Verification is self-contained and pins HS256 —
``alg: none`` and RS/HS-confusion tokens are rejected — mirroring the discussion
service's ``jwt_verify``. The service then acts *under the token's identity*
(impersonation), so every BCF read/write runs through FileEngine's ACLs.

Tests inject ``app.state.verify_bearer`` to supply an identity without minting real
tokens; production wires the config-secret verifier in ``app.build_app``.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import time
import urllib.request
from dataclasses import dataclass, field
from typing import List, Optional

from fastapi import HTTPException, Request

from . import token_revocation
from .tenant_access import scope_claims_to_tenant, strip_reserved_roles, valid_tenant_name


@dataclass
class Identity:
    user: str
    tenant: str = "default"
    roles: List[str] = field(default_factory=list)

    @property
    def is_admin(self) -> bool:
        """A tenant administrator. Tokens carry the GROUP name
        (``administrators``); reserved names such as ``system_admin`` and a
        literal ``tenant_admin`` are stripped from every user credential (S1 /
        S12), so they are not what makes an admin here."""
        return "administrators" in self.roles or "tenant_admin" in self.roles


def _b64url(seg: str) -> bytes:
    seg += "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg.encode("ascii"))


def verify_hs256(token: str, secret: str, *, leeway: int = 0) -> Optional[dict]:
    """Decoded claims if ``token`` is a valid, unexpired HS256 JWT signed with
    ``secret``; otherwise None. The algorithm is pinned to HS256."""
    if not token or not secret:
        return None
    # A JWT is base64url text. Anything else (a non-ASCII header value reaches
    # here as latin-1 text) is not a token; encoding it below raised and turned
    # an unauthenticated request into a 500 instead of a 401.
    if not token.isascii():
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    h_seg, p_seg, s_seg = parts
    try:
        header = json.loads(_b64url(h_seg))
    except Exception:
        return None
    if not isinstance(header, dict) or header.get("alg") != "HS256":
        return None
    expected = hmac.new(secret.encode("utf-8"), f"{h_seg}.{p_seg}".encode("ascii"), hashlib.sha256).digest()
    try:
        signature = _b64url(s_seg)
    except Exception:
        return None
    if not hmac.compare_digest(expected, signature):
        return None
    try:
        claims = json.loads(_b64url(p_seg))
    except Exception:
        return None
    if not isinstance(claims, dict):
        return None
    # An exp that is present must be a finite number. A string, list, bool or
    # NaN used to be ignored, so the token never expired; +inf meant the same.
    if "exp" in claims:
        exp = claims["exp"]
        if isinstance(exp, bool) or not isinstance(exp, (int, float)) \
                or not math.isfinite(exp):
            return None
        if time.time() > exp + leeway:
            return None
    return claims


def identity_from_claims(claims: dict, *, default_tenant: str = "default") -> Identity:
    """The caller a verified token stands for, scoped to the token's own tenant.

    The tenant comes from the claim and never from a header, so this door was
    not tenant-switchable — but the roles were wrong in a way that mattered.
    The bridge mints ``roles`` as a ``{tenant: [roles]}`` MAP, and ``list()``
    over a map yields its KEYS: the caller arrived holding the names of the
    tenants they belong to as though those were role names.

    For a bridge session, take the roles held in the token's own tenant and
    refuse a token that does not attest membership of it (an empty ``user`` is
    what :func:`current_identity` turns into a 401). Tokens whose ``roles`` are
    a plain list or string are not bridge sessions (OAuth); they are left
    exactly as they were, except that reserved role names (``system_*``,
    ``tenant_admin`` ...) are stripped from them too: no user credential may
    confer those here (S1 / S12).
    """
    active = claims.get("tenant") or default_tenant
    # A tenant that is not a tenant name ([a-z0-9_]+ after lower-casing) is as
    # malformed as a non-string one, and refused the same way.
    tenant = valid_tenant_name(active)
    if not tenant:
        return Identity(user="", tenant=default_tenant, roles=[])   # malformed: refused
    raw = claims.get("roles")

    if isinstance(raw, dict):
        # A role list in the map that is a bare string is ONE role (list() over
        # it split it into characters); any other non-list shape confers none.
        # Normalised here so tenant_access stays the verbatim shared copy.
        held = raw.get(active)
        if isinstance(held, str):
            held = [held]
        elif not isinstance(held, (list, tuple)):
            held = []
        if active in raw:
            claims = {**claims, "roles": {**raw, active: [r for r in held if isinstance(r, str)]}}
        got = scope_claims_to_tenant(claims, active)
        if got is None:
            return Identity(user="", tenant=tenant, roles=[])
        user, roles = got
    else:
        user = claims.get("sub") or claims.get("user") or ""
        if isinstance(raw, str):
            raw = [raw]
        elif not isinstance(raw, (list, tuple)):
            raw = []                        # an int/None/other shape confers nothing
        roles = strip_reserved_roles([r for r in raw if isinstance(r, str)])

    return Identity(user=user or claims.get("user") or "",
                    tenant=tenant, roles=list(roles))


def make_secret_verifier(secret: str, *, default_tenant: str = "default"):
    """A verify_bearer(token) -> Identity|None backed by the shared HS256 secret."""
    def verify(token: str) -> Optional[Identity]:
        claims = verify_hs256(token, secret)
        if not claims:
            return None
        # A stateless JWT cannot say it was revoked; the shared Redis can. Honour
        # the bridge's signed-out denylist (jti), and the S5 per-user revocation
        # epoch written when the user is suspended in the tenant this token acts
        # in. Unknown (Redis unreachable) fails closed, like every other door.
        if not token_revocation.permits(str(claims.get("jti") or "")):
            return None
        ident = identity_from_claims(claims, default_tenant=default_tenant)
        if not token_revocation.permits_user(
                ident.tenant, str(claims.get("sub") or ident.user or ""), claims.get("iat")):
            return None
        return ident
    return verify


def make_service_cred_verifier(ldap_manager_url: str, internal_secret: str, *,
                               scope: str = "bcf", default_tenant: str = "default",
                               timeout: float = 3.0):
    """A verify_basic(key_id, secret, tenant, source_ip) -> Identity|None backed by a
    ``bcf``-scoped ``key:secret`` service credential (the gateway/non-interactive
    door). Delegates to ldap_manager's ``/internal/service-cred/verify`` — the SAME
    server-to-server API the WebDAV and MCP doors use — guarded by the shared
    ``SERVICE_CRED_INTERNAL_SECRET``. The credential carries no roles, so the caller
    acts as a plain member of its tenant (reads/writes still run through ACLs)."""
    url = ldap_manager_url.rstrip("/") + "/internal/service-cred/verify"

    def verify(key_id: str, secret: str, tenant: str, source_ip: Optional[str] = None) -> Optional[Identity]:
        if not key_id or not secret:
            return None
        payload = {
            "key_id": key_id, "secret": secret,
            "tenant": tenant or default_tenant, "scope": scope,
        }
        if source_ip:
            payload["source_ip"] = source_ip
        req = urllib.request.Request(
            url, data=json.dumps(payload).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json", "X-Internal-Auth": internal_secret})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    return None
                body = json.loads(resp.read().decode("utf-8"))
        except Exception:
            return None  # bad credential (401), verifier down, or network error → deny
        uid = body.get("uid")
        if not uid:
            return None
        named = valid_tenant_name(body.get("tenant") or tenant or default_tenant)
        if not named:
            return None                      # not a tenant name: refused, never passed on
        return Identity(user=uid, tenant=named, roles=[])
    return verify


def current_identity(request: Request) -> Identity:
    """FastAPI dependency: the authenticated caller, or 401. Accepts EITHER a
    ``Bearer`` token (OAuth / the WebUI session JWT — ``app.state.verify_bearer``)
    or ``Basic key:secret`` (a ``bcf``-scoped gateway service credential —
    ``app.state.verify_basic``, when configured). Tests inject either verifier."""
    header = request.headers.get("authorization", "")
    scheme, _, rest = header.partition(" ")
    scheme = scheme.strip().lower()
    ident: Optional[Identity] = None

    if scheme == "bearer":
        verify = getattr(request.app.state, "verify_bearer", None)
        ident = verify(rest.strip()) if verify else None
    elif scheme == "basic":
        verify_basic = getattr(request.app.state, "verify_basic", None)
        if verify_basic:
            try:
                raw = base64.b64decode(rest.strip()).decode("utf-8")
                key_id, _, secret = raw.partition(":")
            except Exception:
                key_id = secret = ""
            source_ip = request.client.host if request.client else None
            # An explicit X-Tenant must be a tenant name; one that is not is a
            # 400, never forwarded to the verifier verbatim.
            explicit = request.headers.get("x-tenant", "").strip(" \t")
            tenant = valid_tenant_name(explicit)
            if explicit and not tenant:
                raise HTTPException(status_code=400, detail="invalid X-Tenant")
            ident = verify_basic(key_id, secret, tenant, source_ip)

    if ident is None or not ident.user:
        raise HTTPException(status_code=401, detail="authentication required")
    _require_plan(request, ident)
    return ident


def _require_plan(request: Request, ident: Identity) -> None:
    """The whole BCF door is an AEC (Project plan) feature — the issue hub, its
    REST API and BCF-XML import/export alike. Checked AFTER authentication, so an
    anonymous caller learns nothing about a tenant's plan. A no-op unless the
    deployment enforces plan gating (see plan_features)."""
    from .plan_features import AEC, GateUnavailable

    gate = getattr(request.app.state, "feature_gate", None)
    if gate is None:
        return
    try:
        allowed = gate.allows(ident.tenant, AEC)
    except GateUnavailable as e:
        raise HTTPException(status_code=503,
                            detail="the workspace's plan could not be checked; "
                                   "try again shortly") from e
    if not allowed:
        raise HTTPException(status_code=403, detail=gate.refusal(AEC))
