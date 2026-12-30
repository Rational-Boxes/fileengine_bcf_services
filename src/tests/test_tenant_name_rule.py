"""Decision 1 (2026-12-30): a tenant name taken from a request is only a tenant
if it FULLY matches ``[a-z0-9_]+`` (the console's tenant-id rule, as
webdav_bridge's ``extractTenantFromHostname`` applies it). A case variant is
lower-cased first; anything else fails closed and is never passed through.

This door's answers: an unusable ``X-Tenant`` on the Basic (gateway) path is a
400 and never reaches the verifier; a token or verifier response naming a
tenant that is not a tenant name is refused (401), the way a malformed tenant
claim already was; ``schema_name`` refuses instead of sanitising.
Hermetic: no LDAP, core or Postgres.
"""
import base64
import json

import pytest
from fastapi.testclient import TestClient

from bcf_service import auth
from bcf_service.app import build_app
from bcf_service.auth import Identity, identity_from_claims, make_service_cred_verifier
from bcf_service.config import Config
from bcf_service.tenant_access import valid_tenant_name

BAD = ["acme\n", "acme,ou=x", "ac me", "a-b", "a.b", "a=b", "a\\b", "a\x00b", "*", "é",
       "Kcme", "İ", "аcme", "acme ", "Acme-1"]


@pytest.mark.parametrize("value", BAD + ["", None, 1, b"acme", ["acme"]])
def test_a_value_that_is_not_a_tenant_name_is_refused(value):
    assert valid_tenant_name(value) == ""


@pytest.mark.parametrize("value,expected", [("acme", "acme"), ("ACME", "acme"), ("A_1", "a_1")])
def test_a_tenant_name_is_accepted_lower_cased(value, expected):
    assert valid_tenant_name(value) == expected


def _basic_client():
    seen = []

    def verify_basic(key_id, secret, tenant, source_ip=None):
        seen.append(tenant)
        return Identity(user="svc", tenant=tenant or "default", roles=[])
    c = TestClient(build_app(Config(), verify_basic=verify_basic))
    hdr = "Basic " + base64.b64encode(b"fek_abc:fesks_xyz").decode()
    return c, hdr, seen


@pytest.mark.parametrize("explicit", ["a-b", "acme,ou=evil", "a b", "Kcme"])
def test_an_unusable_x_tenant_is_a_400_and_never_reaches_the_verifier(explicit):
    c, hdr, seen = _basic_client()
    r = c.post("/bcf/2.1/bcf-xml/export", json={"topics": []},
               headers={"Authorization": hdr, "X-Tenant": explicit.encode("utf-8")})
    assert r.status_code == 400, r.text
    assert seen == []


def test_a_case_variant_x_tenant_is_lower_cased_for_the_verifier():
    c, hdr, seen = _basic_client()
    r = c.post("/bcf/2.1/bcf-xml/export", json={"topics": []},
               headers={"Authorization": hdr, "X-Tenant": "ACME"})
    assert r.status_code == 200 and seen == ["acme"]


def test_no_x_tenant_still_reaches_the_verifier_empty():
    c, hdr, seen = _basic_client()
    assert c.post("/bcf/2.1/bcf-xml/export", json={"topics": []},
                  headers={"Authorization": hdr}).status_code == 200
    assert seen == [""]


@pytest.mark.parametrize("tenant", ["a-b", "x,y", "Kcme", "acme\n"])
def test_a_token_tenant_that_is_not_a_tenant_name_is_refused(tenant):
    ident = identity_from_claims({"sub": "jo", "tenant": tenant, "roles": {tenant: ["users"]}})
    assert ident.user == "" and ident.roles == []


def test_a_case_variant_token_tenant_is_lower_cased():
    ident = identity_from_claims({"sub": "jo", "tenant": "ACME", "roles": {"ACME": ["users"]}})
    assert ident.user == "jo" and ident.tenant == "acme" and ident.roles == ["users"]


class _Resp:
    status = 200

    def __init__(self, body):
        self._b = json.dumps(body).encode()

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.mark.parametrize("tenant", ["a-b", "x,y", "é"])
def test_a_verifier_answer_naming_an_unusable_tenant_is_refused(monkeypatch, tenant):
    monkeypatch.setattr(auth.urllib.request, "urlopen",
                        lambda *a, **k: _Resp({"uid": "svc", "tenant": tenant}))
    verify = make_service_cred_verifier("http://idm", "s", default_tenant="default")
    assert verify("k", "s", "acme") is None


def test_a_verifier_answer_is_lower_cased(monkeypatch):
    monkeypatch.setattr(auth.urllib.request, "urlopen",
                        lambda *a, **k: _Resp({"uid": "svc", "tenant": "ACME"}))
    verify = make_service_cred_verifier("http://idm", "s", default_tenant="default")
    assert verify("k", "s", "acme") == Identity(user="svc", tenant="acme", roles=[])
