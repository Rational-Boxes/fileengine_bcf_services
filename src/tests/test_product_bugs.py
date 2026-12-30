"""Product bugs found on test/hardening-mutation-fuzz (2026-12-30). They were
pinned as STRICT expected failures and are fixed on fix/hardening-findings; each
test now asserts the correct behaviour as an ordinary regression test (bug ids
as in TESTING_REPORT.md, "Resolved").
"""
import base64
import hashlib
import hmac
import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from bcf_service.app import build_app
from bcf_service.auth import Identity, identity_from_claims, verify_hs256
from bcf_service.bcf_xml import export_bcfzip, import_bcfzip
from bcf_service.config import Config
from bcf_service.stores import BcfStore

AUTH = {"Authorization": "Bearer test"}


def _client(store=None, verify=None):
    store = store or BcfStore()
    if not store.get_project("p1"):
        store.upsert_project("p1")
    return TestClient(build_app(Config(), store=store,
                                verify_bearer=verify or (lambda t: Identity(user="alice"))),
                      raise_server_exceptions=False)


# ── BUG-1: non-object / malformed JSON bodies are a 500 on the data API ──────

@pytest.mark.parametrize("body", [b"[1]", b'"x"', b"null", b"5", b"{", b""])
@pytest.mark.parametrize("route", ["topics", "comments", "viewpoints"])
def test_bug1_a_non_object_body_is_a_4xx_not_a_500(body, route):
    c = _client()
    tg = c.post("/bcf/2.1/projects/p1/topics", headers=AUTH, json={"title": "t"}).json()["guid"]
    path = {"topics": "/bcf/2.1/projects/p1/topics",
            "comments": f"/bcf/2.1/projects/p1/topics/{tg}/comments",
            "viewpoints": f"/bcf/2.1/projects/p1/topics/{tg}/viewpoints"}[route]
    r = c.post(path, headers={**AUTH, "Content-Type": "application/json"}, content=body)
    assert 400 <= r.status_code < 500, r.status_code


@pytest.mark.parametrize("guid", [["a"], {"a": 1}])
def test_bug1b_a_non_string_guid_is_a_4xx(guid):
    r = _client().post("/bcf/2.1/projects/p1/topics", headers=AUTH, json={"guid": guid})
    assert 400 <= r.status_code < 500, r.status_code


# ── BUG-2: export 500s on wrongly-typed fields and lone surrogates ──────────

@pytest.mark.parametrize("topic", [
    {"guid": 5},
    {"guid": "g", "topic_type": 5},
    {"guid": "g", "comments": "abc"},
    {"guid": "g", "comments": [{"guid": 7}]},
    {"guid": "g", "viewpoints": [{"guid": "v", "viewpoint": "str"}]},
    {"guid": "g", "viewpoints": [{"guid": "v", "viewpoint": {"components": []}}]},
])
def test_bug2_export_answers_400_for_wrongly_typed_fields(topic):
    r = _client().post("/bcf/2.1/bcf-xml/export", headers=AUTH, json={"topics": [topic]})
    assert r.status_code == 400, r.status_code


def test_bug2b_export_with_a_lone_surrogate_is_not_a_500():
    r = _client().post("/bcf/2.1/bcf-xml/export",
                       headers={**AUTH, "Content-Type": "application/json"},
                       content=b'{"topics":[{"guid":"g","title":"\\ud800"}]}')
    assert r.status_code == 400, r.status_code


# ── BUG-3: export writes archives its own import refuses ────────────────────

@pytest.mark.parametrize("topic", [
    {"guid": "g", "title": "a\x00b"},
    {"guid": "g", "title": "bell\x07"},
    {"guid": "g", "comments": [{"guid": "c", "comment": "￾"}]},
    {"guid": "g", "viewpoints": [{"guid": "v", "viewpoint":
                                  {"perspective_camera": {"camera_view_point": {"x": "abc"}}}}]},
])
def test_bug3_whatever_export_accepts_import_can_read(topic):
    try:
        archive = export_bcfzip([topic])
    except ValueError:
        return                                      # refusing at export is also a fix
    import_bcfzip(archive)


# ── BUG-4: a client-chosen topic guid becomes a raw zip path ─────────────────

@pytest.mark.parametrize("guid", ["../../evil", "/abs/path", "a/../../b", "..\\..\\win"])
def test_bug4_export_never_writes_a_member_outside_the_archive_root(guid):
    r = _client().post("/bcf/2.1/bcf-xml/export", headers=AUTH, json={"topics": [{"guid": guid}]})
    if r.status_code == 400:
        return
    for name in zipfile.ZipFile(io.BytesIO(r.content)).namelist():
        parts = name.replace("\\", "/").split("/")
        assert not name.startswith("/") and ".." not in parts, name


# ── BUG-5: comment update/delete ignore the topic in the URL ────────────────

@pytest.mark.parametrize("method", ["put", "delete"])
def test_bug5_a_comment_is_only_reachable_under_its_own_topic(method):
    c = _client()
    t1 = c.post("/bcf/2.1/projects/p1/topics", headers=AUTH, json={"title": "1"}).json()["guid"]
    t2 = c.post("/bcf/2.1/projects/p1/topics", headers=AUTH, json={"title": "2"}).json()["guid"]
    cg = c.post(f"/bcf/2.1/projects/p1/topics/{t1}/comments", headers=AUTH,
                json={"comment": "mine"}).json()["guid"]
    kw = {"json": {"comment": "hijack"}} if method == "put" else {}
    r = getattr(c, method)(f"/bcf/2.1/projects/p1/topics/{t2}/comments/{cg}", headers=AUTH, **kw)
    assert r.status_code == 404, r.status_code


# ── BUG-6: a client-supplied guid overwrites an existing record ─────────────

def test_bug6_creating_with_an_existing_guid_does_not_replace_another_projects_topic():
    store = BcfStore()
    store.upsert_project("p1")
    store.upsert_project("p2")
    c = _client(store)
    tg = c.post("/bcf/2.1/projects/p1/topics", headers=AUTH, json={"title": "orig"}).json()["guid"]
    c.post("/bcf/2.1/projects/p2/topics", headers=AUTH, json={"guid": tg, "title": "hijack"})
    r = c.get(f"/bcf/2.1/projects/p1/topics/{tg}", headers=AUTH)
    assert r.status_code == 200 and r.json()["title"] == "orig"


def test_bug6_a_reused_guid_is_409_for_topics_comments_and_viewpoints():
    c = _client()
    tg = c.post("/bcf/2.1/projects/p1/topics", headers=AUTH, json={"title": "t"}).json()["guid"]
    assert c.post("/bcf/2.1/projects/p1/topics", headers=AUTH,
                  json={"guid": tg}).status_code == 409
    base = f"/bcf/2.1/projects/p1/topics/{tg}"
    cg = c.post(base + "/comments", headers=AUTH, json={"comment": "a"}).json()["guid"]
    r = c.post(base + "/comments", headers=AUTH, json={"guid": cg, "comment": "b"})
    assert r.status_code == 409
    assert c.get(base + "/comments", headers=AUTH).json()[0]["comment"] == "a"
    vg = c.post(base + "/viewpoints", headers=AUTH, json={}).json()["guid"]
    assert c.post(base + "/viewpoints", headers=AUTH, json={"guid": vg}).status_code == 409


@pytest.mark.parametrize("guid", ["../../evil", "g", "fz-1", "x" * 36, 5,
                                  "11111111-1111-4111-8111-11111111111g"])
@pytest.mark.parametrize("route", ["topics", "comments", "viewpoints"])
def test_a_client_guid_that_is_not_a_uuid_is_refused_on_write(guid, route):
    c = _client()
    tg = c.post("/bcf/2.1/projects/p1/topics", headers=AUTH, json={"title": "t"}).json()["guid"]
    path = {"topics": "/bcf/2.1/projects/p1/topics",
            "comments": f"/bcf/2.1/projects/p1/topics/{tg}/comments",
            "viewpoints": f"/bcf/2.1/projects/p1/topics/{tg}/viewpoints"}[route]
    assert c.post(path, headers=AUTH, json={"guid": guid}).status_code == 400


def test_a_client_uuid_guid_is_kept():
    g = "11111111-1111-4111-8111-111111111111"
    r = _client().post("/bcf/2.1/projects/p1/topics", headers=AUTH, json={"guid": g})
    assert r.status_code == 201 and r.json()["guid"] == g


# ── BUG-7: a non-ASCII bearer token is a 500 before authentication ──────────

def _seg(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def test_bug7_a_non_ascii_token_is_a_401_not_a_500():
    from bcf_service.auth import make_secret_verifier
    c = _client(verify=make_secret_verifier("s"))
    h = _seg(json.dumps({"alg": "HS256"}).encode())
    r = c.get("/bcf/2.1/projects", headers={"Authorization": f"Bearer {h}.é.x".encode("latin-1")})
    assert r.status_code == 401, r.status_code


# ── BUG-8: correctly-signed but malformed claims (needs the secret) ─────────

def _mint(claims_raw: bytes, secret="s"):
    h = _seg(json.dumps({"alg": "HS256"}).encode())
    p = _seg(claims_raw)
    sig = _seg(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


@pytest.mark.parametrize("payload", [b"[1]", b'"x"', b"5", b"null"])
def test_bug8a_a_non_object_payload_is_refused_not_raised(payload):
    assert verify_hs256(_mint(payload), "s") is None


@pytest.mark.parametrize("exp", ['"1"', "NaN", "[1]", "Infinity", "-Infinity", "true"])
def test_bug8b_a_token_whose_exp_is_not_a_number_is_refused(exp):
    assert verify_hs256(_mint(('{"sub":"a","exp":%s}' % exp).encode()), "s") is None


def test_bug8c_odd_role_shapes_are_read_safely():
    assert identity_from_claims({"sub": "a", "roles": {"default": "users"}}).roles == ["users"]
    assert identity_from_claims({"sub": "a", "roles": 5}).roles == []


# ── BUG-9: a lone surrogate poisons a project's topic list ───────────────────

def test_bug9_a_lone_surrogate_does_not_poison_the_project():
    store = BcfStore()
    c = _client(store)
    r = c.post("/bcf/2.1/projects/p1/topics",
               headers={**AUTH, "Content-Type": "application/json"},
               content=b'{"title":"\\ud800"}')
    assert r.status_code != 500
    assert c.get("/bcf/2.1/projects/p1/topics", headers=AUTH).status_code == 200
