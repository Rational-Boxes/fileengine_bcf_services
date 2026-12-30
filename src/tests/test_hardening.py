"""Tests added on test/hardening-mutation-fuzz to kill mutants that survived the
original suite (see TESTING_REPORT.md). Each names the property it pins."""
import base64
import hashlib
import hmac
import json
import time

import pytest
from fastapi.testclient import TestClient

from bcf_service.app import build_app
from bcf_service.auth import Identity, make_secret_verifier, verify_hs256
from bcf_service.config import Config
from bcf_service.plan_features import AEC, FeatureGate
from bcf_service.stores import BcfStore

SECRET = "hardening-secret"
AUTH = {"Authorization": "Bearer test"}


def _seg(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def mint(claims, header=None, secret=SECRET) -> str:
    h = _seg(json.dumps(header or {"alg": "HS256", "typ": "JWT"}).encode())
    p = _seg(json.dumps(claims).encode())
    sig = _seg(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


# ── verify_hs256: the docstring's promises, each pinned ─────────────────────

def test_alg_none_and_other_algs_are_refused_even_when_signed():
    claims = {"sub": "alice", "exp": time.time() + 60}
    assert verify_hs256(mint(claims), SECRET) == claims          # control: accepted
    for alg in ("none", "None", "HS512", "RS256", "hs256", ""):
        assert verify_hs256(mint(claims, header={"alg": alg}), SECRET) is None, alg
    # A header that is not an object is refused, not crashed on.
    assert verify_hs256(mint(claims, header=["HS256"]), SECRET) is None


def test_an_expired_token_is_refused_and_leeway_extends_it():
    past = time.time() - 30
    tok = mint({"sub": "alice", "exp": past})
    assert verify_hs256(tok, SECRET) is None
    assert verify_hs256(tok, SECRET, leeway=60) is not None
    assert verify_hs256(mint({"sub": "alice", "exp": time.time() + 30}), SECRET) is not None


def test_a_token_signed_with_another_secret_or_empty_secret_is_refused():
    tok = mint({"sub": "alice"})
    assert verify_hs256(tok, "other") is None
    assert verify_hs256(tok, "") is None
    assert verify_hs256("", SECRET) is None
    assert verify_hs256(tok + ".x", SECRET) is None              # four segments


# ── the HTTP door: an empty user is a 401, not a nameless caller ────────────

def test_a_bridge_token_without_membership_of_its_tenant_is_401_at_the_door(monkeypatch):
    import bcf_service.token_revocation as tr
    # No Redis here: the jti denylist would fail closed and refuse BOTH tokens,
    # which would make the 401 below meaningless. Nothing is revoked.
    monkeypatch.setattr(tr, "_default", tr.RevocationChecker(
        cache_ttl=0, lookup=lambda jti: False, epoch_lookup=lambda key: tr.NO_EPOCH))
    app = build_app(Config(), store=BcfStore(), verify_bearer=make_secret_verifier(SECRET))
    c = TestClient(app)
    good = mint({"sub": "alice", "tenant": "alpha", "roles": {"alpha": ["users"]},
                 "exp": time.time() + 60, "jti": "j1"})
    foreign = mint({"sub": "alice", "tenant": "gamma", "roles": {"alpha": ["users"]},
                    "exp": time.time() + 60, "jti": "j2"})
    assert c.get("/bcf/2.1/current-user", headers={"Authorization": f"Bearer {good}"}).json() == \
        {"id": "alice", "name": "alice"}
    assert c.get("/bcf/2.1/current-user",
                 headers={"Authorization": f"Bearer {foreign}"}).status_code == 401


def test_basic_is_refused_when_no_service_credential_verifier_is_configured():
    c = TestClient(build_app(Config(), store=BcfStore(), verify_bearer=lambda t: Identity(user="x")))
    basic = base64.b64encode(b"fek:fesks").decode()
    assert c.get("/bcf/2.1/projects", headers={"Authorization": f"Basic {basic}"}).status_code == 401
    assert c.get("/bcf/2.1/projects", headers={"Authorization": "Token abc"}).status_code == 401


# ── the plan gate's cache boundary ──────────────────────────────────────────

class _Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_a_cached_answer_expires_exactly_at_the_ttl():
    clock, calls, table = _Clock(), [], {"t": ()}

    def read(tenant):
        calls.append(tenant)
        return table[tenant]

    g = FeatureGate(enforce=True, reader=read, ttl=60, clock=clock)
    assert not g.allows("t", AEC)
    table["t"] = (AEC,)
    clock.t = 59.999
    assert not g.allows("t", AEC) and len(calls) == 1
    clock.t = 60.0                                   # age == ttl: no longer fresh
    assert g.allows("t", AEC) and len(calls) == 2


def test_the_gate_only_allows_the_feature_it_was_asked_about():
    g = FeatureGate(enforce=True, reader=lambda t: ("other",))
    assert not g.allows("t", AEC)
    assert g.allows("t", "other")


def test_a_failed_reread_keeps_serving_the_last_answer_and_a_refusal_stays_a_refusal():
    clock, state = _Clock(), {"v": ()}

    def read(tenant):
        if isinstance(state["v"], Exception):
            raise state["v"]
        return state["v"]

    g = FeatureGate(enforce=True, reader=read, ttl=10, clock=clock)
    assert not g.allows("t", AEC)
    state["v"] = RuntimeError("db down")
    clock.t = 100
    assert not g.allows("t", AEC), "the last answer was a refusal; an outage must not lift it"


# ── deleting a topic deletes what hangs off it ──────────────────────────────

def test_deleting_a_topic_removes_its_comments_and_viewpoints_from_the_store():
    store = BcfStore()
    store.upsert_project("p1")
    keep = store.create_topic("p1", "alice", {"title": "keep"})
    gone = store.create_topic("p1", "alice", {"title": "gone"})
    for t in (keep, gone):
        store.add_comment(t["guid"], "alice", {"comment": "c"})
        store.add_viewpoint(t["guid"], {"viewpoint": {"x": 1}}, b"PNG")
    assert store.delete_topic(gone["guid"]) is True
    assert store.list_comments(gone["guid"]) == [] and store.list_viewpoints(gone["guid"]) == []
    assert len(store.list_comments(keep["guid"])) == 1
    assert len(store.list_viewpoints(keep["guid"])) == 1
    assert store.delete_topic(gone["guid"]) is False


def test_comments_and_viewpoints_need_an_existing_topic():
    store = BcfStore()
    assert store.add_comment("nope", "alice", {"comment": "c"}) is None
    assert store.add_viewpoint("nope", {"viewpoint": {}}) is None


def test_update_topic_changes_only_the_named_fields_and_records_the_editor():
    store = BcfStore()
    store.upsert_project("p1")
    t = store.create_topic("p1", "alice", {"title": "T", "priority": "Low"})
    u = store.update_topic(t["guid"], "bob", {"topic_status": "Closed", "creation_author": "eve"})
    assert u["topic_status"] == "Closed" and u["priority"] == "Low" and u["title"] == "T"
    assert u["creation_author"] == "alice", "creation_author is not client-writable"
    assert u["modified_author"] == "bob"
    assert store.update_topic("nope", "bob", {}) is None


@pytest.mark.parametrize("default_visibility", [True, False])
def test_visibility_default_round_trips_both_ways(default_visibility):
    from bcf_service.bcf_xml import bcfv_to_viewpoint_json, viewpoint_json_to_bcfv
    vp = {"components": {"visibility": {"default_visibility": default_visibility,
                                        "exceptions": [{"ifc_guid": "0abc"}]}}}
    back = bcfv_to_viewpoint_json(viewpoint_json_to_bcfv(vp, "g"))
    assert back["components"]["visibility"]["default_visibility"] is default_visibility


def test_orthogonal_camera_round_trips():
    from bcf_service.bcf_xml import bcfv_to_viewpoint_json, viewpoint_json_to_bcfv
    oc = {"camera_view_point": {"x": 1.0, "y": -2.0, "z": 3.5},
          "camera_direction": {"x": 0.0, "y": 0.0, "z": -1.0},
          "camera_up_vector": {"x": 0.0, "y": 1.0, "z": 0.0},
          "view_to_world_scale": 12.5}
    back = bcfv_to_viewpoint_json(viewpoint_json_to_bcfv({"orthogonal_camera": oc}, "g"))
    assert back == {"orthogonal_camera": oc}


def test_a_comment_edit_is_stored_and_attributed():
    """No test edited a comment before this branch: dropping the write
    (mutant M20) survived the whole suite."""
    store = BcfStore()
    store.upsert_project("p1")
    c = TestClient(build_app(Config(), store=store, verify_bearer=lambda t: Identity(user="bob")))
    tg = c.post("/bcf/2.1/projects/p1/topics", headers=AUTH, json={"title": "T"}).json()["guid"]
    cg = c.post(f"/bcf/2.1/projects/p1/topics/{tg}/comments", headers=AUTH,
                json={"comment": "first"}).json()["guid"]
    r = c.put(f"/bcf/2.1/projects/p1/topics/{tg}/comments/{cg}", headers=AUTH,
              json={"comment": "second", "viewpoint_guid": "vp-1"})
    assert r.status_code == 200
    got = c.get(f"/bcf/2.1/projects/p1/topics/{tg}/comments", headers=AUTH).json()
    assert [(x["comment"], x["viewpoint_guid"], x["modified_author"]) for x in got] == \
        [("second", "vp-1", "bob")]
    assert c.put(f"/bcf/2.1/projects/p1/topics/{tg}/comments/nope", headers=AUTH,
                 json={"comment": "x"}).status_code == 404
