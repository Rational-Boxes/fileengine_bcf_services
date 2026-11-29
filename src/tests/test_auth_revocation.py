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

"""The bridge session JWT at this door honours the shared revocation state:
the signed-out jti denylist, and the S5 per-user revocation epoch for the
tenant the token acts in. Before this, signature + exp were the whole test."""
import base64
import hashlib
import hmac
import json
import time

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

import bcf_service.token_revocation as tr
from bcf_service.auth import current_identity, make_secret_verifier

SECRET = "shared-test-secret"
NOW = int(time.time())


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def mint(claims: dict) -> str:
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64(json.dumps(claims).encode())
    sig = _b64(hmac.new(SECRET.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def session(iat, tenant="acme", sub="Alice", jti=None):
    claims = {"sub": sub, "tenant": tenant, "exp": NOW + 600,
              "jti": jti or "j-" + str(iat), "roles": {tenant: ["users"]}}
    if iat is not None:
        claims["iat"] = iat
    return mint(claims)


@pytest.fixture
def state(monkeypatch):
    s = {"epochs": {}, "revoked": set()}
    checker = tr.RevocationChecker(
        cache_ttl=0,
        lookup=lambda jti: jti in s["revoked"],
        epoch_lookup=lambda key: s["epochs"].get(key, tr.NO_EPOCH),
    )
    monkeypatch.setattr(tr, "_default", checker)
    yield s
    tr.reset_default()


def verify(tok):
    return make_secret_verifier(SECRET)(tok)


def test_token_issued_before_the_epoch_is_refused(state):
    state["epochs"]["auth:revoked_user:acme:alice"] = NOW - 10
    assert verify(session(NOW - 100)) is None


def test_token_issued_after_the_epoch_is_allowed(state):
    state["epochs"]["auth:revoked_user:acme:alice"] = NOW - 10
    ident = verify(session(NOW - 5))
    assert ident is not None and ident.user == "Alice"


def test_token_without_iat_is_refused_when_the_epoch_exists(state):
    state["epochs"]["auth:revoked_user:acme:alice"] = NOW - 10
    assert verify(session(None)) is None


def test_another_tenant_is_unaffected(state):
    state["epochs"]["auth:revoked_user:acme:alice"] = NOW - 10
    assert verify(session(NOW - 100, tenant="other")) is not None


def test_a_signed_out_token_is_refused(state):
    state["revoked"].add("j-gone")
    assert verify(session(NOW - 100, jti="j-gone")) is None
    assert verify(session(NOW - 100, jti="j-live")) is not None


def test_unreachable_revocation_state_fails_closed(monkeypatch):
    checker = tr.RevocationChecker(cache_ttl=0, lookup=lambda jti: False,
                                   epoch_lookup=lambda key: None)
    monkeypatch.setattr(tr, "_default", checker)
    try:
        assert verify(session(NOW - 100)) is None
    finally:
        tr.reset_default()


def test_the_http_door_answers_401(state):
    state["epochs"]["auth:revoked_user:acme:alice"] = NOW - 10
    app = FastAPI()
    app.state.verify_bearer = make_secret_verifier(SECRET)

    @app.get("/probe")
    def probe(ident=Depends(current_identity)):
        return {"user": ident.user}

    c = TestClient(app)
    assert c.get("/probe", headers={"Authorization": "Bearer " + session(NOW - 100)}).status_code == 401
    assert c.get("/probe", headers={"Authorization": "Bearer " + session(NOW - 1)}).json() == {"user": "Alice"}
