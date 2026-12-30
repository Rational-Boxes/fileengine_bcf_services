"""Product bugs found on test/hardening-mutation-fuzz (2026-12-30), pinned as
STRICT expected failures: each asserts the correct behaviour, so it fails today
and the run turns red (XPASS strict) the day the bug is fixed — then drop the
marker. Source is deliberately unchanged on this branch; see TESTING_REPORT.md.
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

@pytest.mark.xfail(strict=True, reason="BUG-1: data API passes the raw JSON body to the store; "
                                       "a non-object or malformed body raises -> 500")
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


@pytest.mark.xfail(strict=True, reason="BUG-1b: a non-string client guid (list/dict) is used as a "
                                       "dict key -> TypeError -> 500")
@pytest.mark.parametrize("guid", [["a"], {"a": 1}])
def test_bug1b_a_non_string_guid_is_a_4xx(guid):
    r = _client().post("/bcf/2.1/projects/p1/topics", headers=AUTH, json={"guid": guid})
    assert 400 <= r.status_code < 500, r.status_code


# ── BUG-2: export 500s on wrongly-typed fields and lone surrogates ──────────

@pytest.mark.xfail(strict=True, reason="BUG-2: export validates only the guids' presence; non-string "
                                       "attribute values, non-list comments, non-object viewpoints "
                                       "and lone surrogates raise inside the serializer -> 500")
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


@pytest.mark.xfail(strict=True, reason="BUG-2b: a lone surrogate in a text field -> "
                                       "UnicodeEncodeError in _serialize -> 500")
def test_bug2b_export_with_a_lone_surrogate_is_not_a_500():
    r = _client().post("/bcf/2.1/bcf-xml/export",
                       headers={**AUTH, "Content-Type": "application/json"},
                       content=b'{"topics":[{"guid":"g","title":"\\ud800"}]}')
    assert r.status_code != 500


# ── BUG-3: export writes archives its own import refuses ────────────────────

@pytest.mark.xfail(strict=True, reason="BUG-3: export writes XML-illegal characters and non-numeric "
                                       "coordinates unchecked; the import side then refuses the "
                                       "whole archive (round-trip broken)")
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

@pytest.mark.xfail(strict=True, reason="BUG-4: export lays the archive out by the client's guid "
                                       "unchecked: '../../x' yields the member '../../x/markup.bcf' "
                                       "(zip-slip for any tool that extracts it)")
@pytest.mark.parametrize("guid", ["../../evil", "/abs/path", "a/../../b", "..\\..\\win"])
def test_bug4_export_never_writes_a_member_outside_the_archive_root(guid):
    r = _client().post("/bcf/2.1/bcf-xml/export", headers=AUTH, json={"topics": [{"guid": guid}]})
    if r.status_code == 400:
        return
    for name in zipfile.ZipFile(io.BytesIO(r.content)).namelist():
        parts = name.replace("\\", "/").split("/")
        assert not name.startswith("/") and ".." not in parts, name


# ── BUG-5: comment update/delete ignore the topic in the URL ────────────────

@pytest.mark.xfail(strict=True, reason="BUG-5: PUT/DELETE .../topics/{guid}/comments/{cguid} never "
                                       "checks the comment belongs to {guid} (viewpoints do)")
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

@pytest.mark.xfail(strict=True, reason="BUG-6: create_topic/add_comment/add_viewpoint store under the "
                                       "client's guid unconditionally; re-using another project's "
                                       "topic guid silently moves (replaces) that topic")
def test_bug6_creating_with_an_existing_guid_does_not_replace_another_projects_topic():
    store = BcfStore()
    store.upsert_project("p1")
    store.upsert_project("p2")
    c = _client(store)
    tg = c.post("/bcf/2.1/projects/p1/topics", headers=AUTH, json={"title": "orig"}).json()["guid"]
    c.post("/bcf/2.1/projects/p2/topics", headers=AUTH, json={"guid": tg, "title": "hijack"})
    r = c.get(f"/bcf/2.1/projects/p1/topics/{tg}", headers=AUTH)
    assert r.status_code == 200 and r.json()["title"] == "orig"


# ── BUG-7: a non-ASCII bearer token is a 500 before authentication ──────────

def _seg(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


@pytest.mark.xfail(strict=True, reason="BUG-7: verify_hs256 encodes the segments as ASCII without a "
                                       "guard; any unauthenticated caller sending a non-ASCII token "
                                       "gets a 500 instead of a 401")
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


@pytest.mark.xfail(strict=True, reason="BUG-8a: a signed payload that is not a JSON object raises "
                                       "AttributeError instead of returning None")
@pytest.mark.parametrize("payload", [b"[1]", b'"x"', b"5", b"null"])
def test_bug8a_a_non_object_payload_is_refused_not_raised(payload):
    assert verify_hs256(_mint(payload), "s") is None


@pytest.mark.xfail(strict=True, reason="BUG-8b: a non-numeric (or NaN) exp is ignored, so the token "
                                       "never expires")
@pytest.mark.parametrize("exp", ['"1"', "NaN", "[1]"])
def test_bug8b_a_token_whose_exp_is_not_a_number_is_refused(exp):
    assert verify_hs256(_mint(('{"sub":"a","exp":%s}' % exp).encode()), "s") is None


@pytest.mark.xfail(strict=True, reason="BUG-8c: identity_from_claims: int roles raise TypeError; a "
                                       "string role inside the tenant map is split into characters")
def test_bug8c_odd_role_shapes_are_read_safely():
    assert identity_from_claims({"sub": "a", "roles": {"default": "users"}}).roles == ["users"]
    assert identity_from_claims({"sub": "a", "roles": 5}).roles == []


# ── BUG-9: a lone surrogate poisons a project's topic list ───────────────────

@pytest.mark.xfail(strict=True, reason="BUG-9: a JSON \\ud800 escape is stored as a lone surrogate; the "
                                       "create answers 500 AFTER storing it, and every later list "
                                       "of that project's topics 500s too")
def test_bug9_a_lone_surrogate_does_not_poison_the_project():
    store = BcfStore()
    c = _client(store)
    r = c.post("/bcf/2.1/projects/p1/topics",
               headers={**AUTH, "Content-Type": "application/json"},
               content=b'{"title":"\\ud800"}')
    assert r.status_code != 500
    assert c.get("/bcf/2.1/projects/p1/topics", headers=AUTH).status_code == 200
