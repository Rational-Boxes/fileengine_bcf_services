"""Seeded, bounded fuzzing of the BCF door's input boundaries.

Iterations: FUZZ_ITERATIONS (default 200). Seed: FUZZ_SEED (default 20261230).
Every assertion message carries the seed, the iteration and the input.

Each target mixes deliberately out-of-range inputs (fuzzutil.BAD_STRINGS /
HUGE_INTS / BAD_NUMBERS / WRONG_TYPES) into its random stream and asserts a
property, not merely "did not throw". Input classes that hit a pinned product
bug (test_product_bugs.py) are steered around HERE and asserted THERE, so this
file stays a regression guard for everything else.
"""
import base64
import hashlib
import hmac
import io
import json
import math
import re
import string
import time
import uuid
import zipfile

import pytest
from fastapi.testclient import TestClient

from bcf_service.app import build_app
from bcf_service.auth import Identity, identity_from_claims, make_secret_verifier, verify_hs256
from bcf_service.bcf_xml import (bcfv_to_viewpoint_json, export_bcfzip, import_bcfzip,
                                 markup_to_topic, topic_to_markup, viewpoint_json_to_bcfv)
from bcf_service.config import Config
from bcf_service.plan_features import AEC, FeatureGate, GateUnavailable
from bcf_service.store import schema_name
from bcf_service.stores import BcfStore
from bcf_service.tenant_access import escape_filter_value, is_reserved_role_name

from .fuzzutil import (BAD_NUMBERS, BAD_STRINGS, HUGE_INTS, ITERATIONS, SEED, WRONG_TYPES,
                       json_safe, junk, rng, where)

AUTH = {"Authorization": "Bearer test"}
_XML_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]")


def xml_legal(s: str) -> bool:
    return not _XML_ILLEGAL.search(s)


def as_parsed(s: str):
    """What an XML parser hands back for text ``s``: CR/CRLF normalised to LF
    (XML 1.0 §2.11) — a documented round-trip loss — and "" read as absent."""
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    return s or None


def text(r, legal_only=False):
    """A random text value, out-of-range strings mixed in."""
    for _ in range(50):
        p = r.random()
        if p < 0.3:
            s = r.choice(BAD_STRINGS)
        elif p < 0.6:
            s = "".join(r.choice(string.printable) for _ in range(r.randint(0, 30)))
        else:
            s = "".join(chr(r.randint(0x20, 0x2FFF)) for _ in range(r.randint(1, 15)))
        if any("\ud800" <= ch <= "\udfff" for ch in s):
            continue                    # lone surrogates: BUG-2b, pinned elsewhere
        if legal_only and not xml_legal(s):
            continue
        return s
    return "fallback"


def number(r):
    p = r.random()
    if p < 0.3:
        return r.choice(BAD_NUMBERS)
    if p < 0.45:
        return r.choice(HUGE_INTS)
    if p < 0.7:
        return r.uniform(-1e6, 1e6)
    return r.randint(-10 ** 9, 10 ** 9)


def same_float(a, b) -> bool:
    fa = float(a)
    return (math.isnan(fa) and math.isnan(b)) or fa == b


# ── 1. viewpoint JSON <-> .bcfv ─────────────────────────────────────────────

def test_fuzz_viewpoint_round_trip_keeps_every_number():
    r = rng("viewpoint")
    for i in range(ITERATIONS):
        vec = lambda: {k: number(r) for k in "xyz" if r.random() < 0.9}
        vp = {}
        if r.random() < 0.7:
            vp["perspective_camera"] = {"camera_view_point": vec(), "camera_direction": vec(),
                                        "camera_up_vector": vec(), "field_of_view": number(r)}
        if r.random() < 0.4:
            vp["orthogonal_camera"] = {"camera_view_point": vec(), "view_to_world_scale": number(r)}
        if r.random() < 0.5:
            vp["clipping_planes"] = [{"location": vec(), "direction": vec()}
                                     for _ in range(r.randint(0, 4))]
        guid = text(r, legal_only=True)
        msg = where("viewpoint", i, vp)
        back = bcfv_to_viewpoint_json(viewpoint_json_to_bcfv(vp, guid))
        for cam in ("perspective_camera", "orthogonal_camera"):
            for key, val in (vp.get(cam) or {}).items():
                got = back[cam][key]
                if isinstance(val, dict):
                    if not val:
                        assert got is None, msg
                        continue
                    assert set(got) == set(val), msg
                    for axis in val:
                        assert same_float(val[axis], got[axis]), (msg, cam, key, axis)
                else:
                    assert same_float(val, got), (msg, cam, key)
        planes = [p for p in vp.get("clipping_planes") or []]
        assert len(back.get("clipping_planes") or []) == len(planes), msg


def test_fuzz_bcfv_parser_answers_parse_or_value_error_only():
    """Hostile .bcfv bytes: the parser either returns a viewpoint dict or raises
    ParseError/ValueError/LookupError (an unknown encoding= in the XML
    declaration, found at FUZZ_SEED=7), which the import endpoint turns into a 400."""
    from xml.etree.ElementTree import ParseError
    r = rng("bcfv-parse")
    good = viewpoint_json_to_bcfv({"perspective_camera": {"field_of_view": 1.0,
                                   "camera_view_point": {"x": 1, "y": 2, "z": 3}}}, "g")
    for i in range(ITERATIONS):
        b = bytearray(good)
        for _ in range(r.randint(1, 8)):
            op = r.random()
            pos = r.randrange(len(b)) if b else 0
            if op < 0.4 and b:
                b[pos] = r.randrange(256)
            elif op < 0.7:
                b[pos:pos] = r.choice([b"\x00", b"\xff\xfe", b"<", b"&", b"]]>", b"<X>nan</X>",
                                       b"<X>" + str(r.choice(HUGE_INTS)).encode() + b"</X>",
                                       b"<!DOCTYPE x [<!ENTITY a 'b'>]>", b"\xed\xa0\x80"])
            else:
                del b[pos:pos + r.randint(1, 20)]
        try:
            out = bcfv_to_viewpoint_json(bytes(b))
        except (ParseError, ValueError, LookupError):
            continue
        assert isinstance(out, dict), where("bcfv-parse", i, bytes(b))


# ── 2. markup.bcf (topic + comments) ────────────────────────────────────────

def test_fuzz_markup_round_trip_or_known_refusal():
    """XML-legal text round-trips exactly (modulo CR normalisation); text the
    XML format cannot carry is refused at SERIALISE (BUG-3, fixed), never
    written into a markup the import cannot read, nor come back different."""
    r = rng("markup")
    for i in range(ITERATIONS):
        topic = {"guid": text(r, legal_only=True) or "g", "title": text(r),
                 "topic_type": text(r, legal_only=True), "topic_status": text(r, legal_only=True),
                 "priority": text(r), "creation_author": text(r),
                 "comments": [{"guid": text(r, legal_only=True) or "c", "comment": text(r),
                               "author": text(r)} for _ in range(r.randint(0, 3))]}
        msg = where("markup", i, topic)
        strings = [topic["title"], topic["priority"], topic["creation_author"]] + \
            [c[k] for c in topic["comments"] for k in ("comment", "author")]
        if not all(xml_legal(s) for s in strings):
            with pytest.raises(ValueError):
                topic_to_markup(topic)
            continue
        back = markup_to_topic(topic_to_markup(topic))
        assert back["guid"] == topic["guid"], msg
        for k in ("title", "priority", "creation_author"):
            assert back[k] == as_parsed(topic[k]), (msg, k)
        assert [c["guid"] for c in back["comments"]] == [c["guid"] for c in topic["comments"]], msg
        for got, want in zip(back["comments"], topic["comments"]):
            assert got["comment"] == (as_parsed(want["comment"]) or ""), msg
            assert got["author"] == as_parsed(want["author"]), msg


# ── 3. the import endpoint on hostile archives ──────────────────────────────

def _client(store=None, **kw):
    return TestClient(build_app(Config(), store=store or BcfStore(),
                                verify_bearer=lambda t: Identity(user="alice"), **kw),
                      raise_server_exceptions=False)


def test_fuzz_import_endpoint_is_200_or_400_never_500():
    r = rng("import")
    c = _client()
    base = export_bcfzip([{"guid": "t1", "title": "T", "comments": [{"guid": "c1", "comment": "x"}],
                           "viewpoints": [{"guid": "v1", "viewpoint": {"perspective_camera":
                                          {"field_of_view": 60}}, "snapshot": b"PNG"}]}])
    for i in range(ITERATIONS):
        p = r.random()
        if p < 0.25:
            body = bytes(r.randrange(256) for _ in range(r.randint(0, 200)))
        elif p < 0.5:
            b = bytearray(base)
            for _ in range(r.randint(1, 5)):
                b[r.randrange(len(b))] = r.randrange(256)
            body = bytes(b)
        else:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                for _ in range(r.randint(0, 4)):
                    folder = r.choice(["t1", "../x", "/abs", "a" * 300, "%2e%2e", "é", ""])
                    member = r.choice(["markup.bcf", "v1.bcfv", "v1.png", "x"])
                    data = r.choice([b"<Markup><Topic Guid='g'><Title>t</Title></Topic>"
                                     b"<Viewpoints Guid='v1'><Viewpoint>v1.bcfv</Viewpoint>"
                                     b"</Viewpoints></Markup>",
                                     b"<VisualizationInfo><PerspectiveCamera><CameraViewPoint>"
                                     b"<X>abc</X></CameraViewPoint></PerspectiveCamera>"
                                     b"</VisualizationInfo>",
                                     b"", b"\x00" * 50, "é".encode("latin-1"),
                                     b"<Markup/>", b"<a>" * 200])
                    z.writestr(f"{folder}/{member}", data)
            body = buf.getvalue()
        resp = c.post("/bcf/2.1/bcf-xml/import", headers=AUTH, content=body)
        msg = where("import", i, body[:120])
        assert resp.status_code in (200, 400), (msg, resp.status_code, resp.text[:200])
        if resp.status_code == 200:
            topics = resp.json()["topics"]
            assert isinstance(topics, list) and resp.json()["persisted"] is False, msg


# ── 4. the export endpoint ──────────────────────────────────────────────────

def test_fuzz_export_structural_validation_is_a_clean_400():
    """Wrong shapes at the levels the endpoint validates: always 400 with a
    detail naming the problem, never a 500."""
    r = rng("export-shape")
    c = _client()
    for i in range(ITERATIONS):
        p = r.random()
        if p < 0.25:
            body = r.choice(WRONG_TYPES[:4] + [[{"guid": "g"}], "topics", 5])
            expect = 400 if not isinstance(body, dict) or body.get("topics") not in (None, [], {}) \
                else 200
        elif p < 0.5:
            body = {"topics": r.choice(["s", 5, {"guid": "g"}, True])}
            expect = 400
        elif p < 0.75:
            bad = r.choice([None, 5, "s", [], ["g"]])
            body = {"topics": [{"guid": "ok"}, bad]}
            expect = 400
        else:
            body = {"topics": [{"guid": r.choice(["", None, 0, False]), "title": text(r)}]}
            expect = 400
        msg = where("export-shape", i, body)
        resp = c.post("/bcf/2.1/bcf-xml/export", headers=AUTH,
                      content=json.dumps(body).encode(),
                      )
        assert resp.status_code != 500, (msg, resp.text[:200])
        if isinstance(body, dict):
            assert resp.status_code == expect, (msg, resp.status_code, resp.text[:200])
        else:
            assert resp.status_code == 400, (msg, resp.status_code)


def test_fuzz_export_then_import_round_trips_text_values():
    """Random (out-of-range included) text in the fields export writes as
    element text: export is 200, and the import of that archive gives the
    values back. Exactly for XML-illegal text, the export itself answers 400
    (BUG-3, fixed: it used to write an archive its own import refused)."""
    r = rng("export-values")
    c = _client()
    for i in range(max(1, ITERATIONS // 4)):        # two HTTP calls per case
        guid = "".join(r.choice(string.ascii_letters + string.digits + "-") for _ in range(12))
        topic = {"guid": guid, "title": text(r), "priority": text(r),
                 "creation_author": text(r), "creation_date": text(r),
                 "comments": [{"guid": f"c{j}", "comment": text(r), "author": text(r)}
                              for j in range(r.randint(0, 3))]}
        msg = where("export-values", i, topic)
        resp = c.post("/bcf/2.1/bcf-xml/export", headers=AUTH, json={"topics": [topic]})
        strings = [topic[k] for k in ("title", "priority", "creation_author", "creation_date")] + \
            [cm[k] for cm in topic["comments"] for k in ("comment", "author")]
        if not all(xml_legal(s) for s in strings):
            assert resp.status_code == 400, (msg, resp.status_code, resp.text[:200])
            continue
        assert resp.status_code == 200, (msg, resp.status_code, resp.text[:200])
        back = c.post("/bcf/2.1/bcf-xml/import", headers=AUTH, content=resp.content)
        assert back.status_code == 200, (msg, back.text[:200])
        t = back.json()["topics"][0]
        assert t["guid"] == guid, msg
        for k in ("title", "priority", "creation_author", "creation_date"):
            assert t[k] == as_parsed(topic[k]), (msg, k)


# ── 5. the data API ─────────────────────────────────────────────────────────

def test_fuzz_data_api_object_bodies_never_500_and_stay_in_their_project():
    """Object bodies with junk field values (wrong types, huge ints, long and
    hostile strings, deep nesting). Never a 500; whatever is created is stored
    under the project and topic of the URL. A client guid that is not a UUID
    is a 400, and one already in use a 409 (BUG-1b / BUG-6, fixed)."""
    r = rng("data-api")
    store = BcfStore()
    store.upsert_project("p1")
    store.upsert_project("p2")
    c = _client(store)
    for i in range(max(1, ITERATIONS // 2)):
        body = {k: junk(r) for k in r.sample(["title", "topic_type", "topic_status", "priority",
                                               "labels", "assigned_to", "stage", "due_date",
                                               "comment", "viewpoint_guid",
                                               "perspective_camera", "clipping_planes"],
                                              r.randint(0, 6))}
        bad_guid = False
        if r.random() < 0.3:
            if r.random() < 0.5:
                body["guid"] = str(uuid.UUID(int=r.getrandbits(128), version=4))
            else:
                body["guid"] = "fz-" + str(SEED) + "-" + str(i) + r.choice(["", "-é", "-x" * 50])
                bad_guid = True
        if not json_safe(body):
            continue
        msg = where("data-api", i, body)
        proj = r.choice(["p1", "p2"])
        t = c.post(f"/bcf/2.1/projects/{proj}/topics", headers=AUTH, json=body)
        if bad_guid:
            assert t.status_code == 400, (msg, t.status_code, t.text[:200])
            continue
        assert t.status_code == 201, (msg, t.status_code, t.text[:200])
        if "guid" in body:     # re-using it, in either project, never replaces the topic
            again = c.post(f"/bcf/2.1/projects/{r.choice(['p1', 'p2'])}/topics",
                           headers=AUTH, json=body)
            assert again.status_code == 409, (msg, again.status_code)
            assert store.get_topic(body["guid"])["project_id"] == proj, msg
        tg = t.json()["guid"]
        assert store.get_topic(tg)["project_id"] == proj, msg
        cm = c.post(f"/bcf/2.1/projects/{proj}/topics/{tg}/comments", headers=AUTH,
                    json={k: v for k, v in body.items() if k != "guid"})
        assert cm.status_code == 201, (msg, cm.status_code)
        assert store.get_comment(cm.json()["guid"])["topic_guid"] == tg, msg
        vp = c.post(f"/bcf/2.1/projects/{proj}/topics/{tg}/viewpoints", headers=AUTH,
                    json={k: v for k, v in body.items() if k != "guid"})
        assert vp.status_code == 201, (msg, vp.status_code)
        assert store.get_viewpoint(vp.json()["guid"])["topic_guid"] == tg, msg
        up = c.put(f"/bcf/2.1/projects/{proj}/topics/{tg}", headers=AUTH, json=body)
        assert up.status_code == 200, (msg, up.status_code)
        other = "p2" if proj == "p1" else "p1"
        assert c.get(f"/bcf/2.1/projects/{other}/topics/{tg}", headers=AUTH).status_code == 404, msg


def test_fuzz_path_ids_are_404_never_500():
    r = rng("path-ids")
    store = BcfStore()
    store.upsert_project("p1")
    c = _client(store)
    tg = c.post("/bcf/2.1/projects/p1/topics", headers=AUTH, json={"title": "t"}).json()["guid"]
    from urllib.parse import quote
    for i in range(ITERATIONS):
        raw = r.choice(BAD_STRINGS[:4] + BAD_STRINGS[5:] + [str(x) for x in HUGE_INTS]) \
            if r.random() < 0.6 else junk(r)
        # surrogatepass: a lone surrogate reaches the server as invalid UTF-8.
        ident = quote(str(raw)[:2000].encode("utf-8", "surrogatepass"), safe="")
        if not ident or ident in (".", ".."):
            continue
        path = r.choice([f"/bcf/2.1/projects/{ident}", f"/bcf/2.1/projects/{ident}/topics",
                         f"/bcf/2.1/projects/p1/topics/{ident}",
                         f"/bcf/2.1/projects/p1/topics/{tg}/viewpoints/{ident}/snapshot",
                         f"/bcf/{ident}/projects"])
        method = r.choice(["get", "delete"])
        resp = getattr(c, method)(path, headers=AUTH)
        msg = where("path-ids", i, path[:200])
        assert resp.status_code in (404, 405), (msg, method, resp.status_code)


# ── 6. the bearer door ──────────────────────────────────────────────────────

def _seg(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _mint(claims, secret="fz-secret", alg="HS256"):
    h = _seg(json.dumps({"alg": alg}).encode())
    p = _seg(json.dumps(claims).encode())
    return f"{h}.{p}.{_seg(hmac.new(secret.encode(), f'{h}.{p}'.encode(), hashlib.sha256).digest())}"


def _decoded(tok):
    out = []
    for s in tok.split("."):
        try:
            out.append(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
        except Exception:
            out.append(None)
    return out


def test_fuzz_tampered_tokens_are_refused(monkeypatch):
    """Any change to a valid token's bytes is refused, unless it only touched
    base64 padding bits (the decoded header/payload/signature are identical).
    ASCII only: a non-ASCII token is BUG-7 (pinned)."""
    r = rng("tamper")
    good = _mint({"sub": "alice", "exp": time.time() + 3600})
    alphabet = string.ascii_letters + string.digits + "-_.=+/ "
    for i in range(ITERATIONS):
        t = list(good)
        for _ in range(r.randint(1, 3)):
            op = r.random()
            pos = r.randrange(len(t))
            if op < 0.6:
                t[pos] = r.choice(alphabet)
            elif op < 0.8:
                del t[pos]
            else:
                t.insert(pos, r.choice(alphabet))
        tok = "".join(t)
        msg = where("tamper", i, tok)
        got = verify_hs256(tok, "fz-secret")
        if got is not None:
            assert tok.count(".") == 2 and _decoded(tok) == _decoded(good), msg


def test_fuzz_authorization_header_garbage_is_401(monkeypatch):
    r = rng("auth-header")
    c = TestClient(build_app(Config(), store=BcfStore(),
                             verify_bearer=make_secret_verifier("fz-secret")),
                   raise_server_exceptions=False)
    for i in range(ITERATIONS):
        scheme = r.choice(["Bearer", "bearer", "Basic", "BEARER", "", "Token", "Bearer  "])
        p = r.random()
        if p < 0.3:
            cred = "".join(r.choice(string.printable[:94]) for _ in range(r.randint(0, 300)))
        elif p < 0.5:
            cred = ".".join(_seg(bytes(r.randrange(256) for _ in range(r.randint(0, 40))))
                            for _ in range(r.randint(1, 4)))
        elif p < 0.7:
            cred = _mint({"sub": junk(r) if r.random() < 0.5 else "x", "exp": r.choice(
                [time.time() - 10, -1, 0])}, secret=r.choice(["fz-secret", "wrong"]))
        else:
            cred = _mint({"sub": "x"}, alg=r.choice(["none", "HS512", "RS256", ""]))
        msg = where("auth-header", i, f"{scheme} {cred}")
        resp = c.get("/bcf/2.1/projects", headers={"Authorization": f"{scheme} {cred}"})
        assert resp.status_code == 401, (msg, resp.status_code)


def test_fuzz_signed_claims_expiry_is_honoured():
    r = rng("exp")
    now = time.time()
    for i in range(ITERATIONS):
        exp = r.choice([now - 1, now + 1000, now - 10 ** 6, -1, 0, 2 ** 31, 2 ** 63, 1e308,
                        float("inf"), float("-inf"), now + r.uniform(-1e5, 1e5)])
        claims = {"sub": "alice", "exp": exp}     # +/-inf travel as JSON Infinity
        tok = _mint(claims)
        got = verify_hs256(tok, "fz-secret")
        msg = where("exp", i, exp)
        if not math.isfinite(exp) or time.time() > exp:   # non-finite: BUG-8b, fixed
            assert got is None, msg
        else:
            assert got is not None and got["sub"] == "alice", msg


def test_fuzz_identity_from_claims_never_confers_a_reserved_role():
    r = rng("claims")
    reserved = ["system_admin", "System_Admin ", "tenant_admin", "erasure_admin", "system_",
                "accountability_reader", "SYSTEM_OWNER"]
    for i in range(ITERATIONS):
        tenant = r.choice(["alpha", "beta", "", None, "a" * 1000, "é", "default"])
        pool = lambda: [r.choice(reserved + ["users", "administrators", text(r)])
                        for _ in range(r.randint(0, 5))]
        shape = r.random()
        if shape < 0.4:
            roles = {r.choice(["alpha", "beta", "default", ""]): pool() for _ in range(r.randint(0, 3))}
        elif shape < 0.7:
            roles = pool()
        elif shape < 0.85:
            roles = r.choice(reserved + ["users"])
        else:
            roles = None
        claims = {"tenant": tenant, "roles": roles}
        if r.random() < 0.9:
            claims[r.choice(["sub", "user"])] = r.choice(["alice", "", "svc-x", "x" * 500])
        msg = where("claims", i, claims)
        ident = identity_from_claims(claims, default_tenant="default")
        assert not any(is_reserved_role_name(x) for x in ident.roles), msg
        active = tenant or "default"
        if active == "é":            # not a tenant name (decision 1): refused outright
            assert ident.user == "" and ident.roles == [], msg
            continue
        assert ident.tenant == active, msg
        if isinstance(roles, dict):
            if active not in roles:
                assert ident.user == "", msg
            else:
                assert set(ident.roles) <= set(roles[active]), msg


# ── 7. the AEC plan gate (model-checked) ────────────────────────────────────

def test_fuzz_plan_gate_matches_its_model():
    r = rng("gate")
    for i in range(max(1, ITERATIONS // 4)):
        ttl = r.choice([0, -5, 1, 60, 1e9, float("inf"), float("nan"), 0.5])
        clock = {"t": r.choice([0.0, -1e6, 1e12])}
        table, reads, history = {}, [], []
        tenants = ["acme", "", "é", "a" * 300, "../x", "team"]

        def read(t):
            reads.append(t)
            v = table.get(t, ())
            if isinstance(v, Exception):
                raise v
            return v

        g = FeatureGate(enforce=True, reader=read, ttl=ttl, clock=lambda: clock["t"])
        cache = {}
        for step in range(30):
            op = r.random()
            t = r.choice(tenants)
            if op < 0.3:
                table[t] = r.choice([(AEC,), (), ("other",), (AEC, "x"), RuntimeError("down")])
                history.append(("set", t, table[t]))
                continue
            if op < 0.45:
                clock["t"] += r.choice([0, 0.25, 1, 59, 60, 61, -10, 1e6])
                history.append(("tick", clock["t"]))
                continue
            msg = where("gate", i, {"ttl": ttl, "history": history[-8:], "tenant": t})
            hit = cache.get(t)
            fresh = hit is not None and clock["t"] - hit[1] < ttl
            v = table.get(t, ())
            if fresh:
                expect = AEC in hit[0]
            elif isinstance(v, Exception):
                if hit is None:
                    with pytest.raises(GateUnavailable):
                        g.allows(t, AEC)
                    history.append(("ask", t, "unavailable"))
                    continue
                expect = AEC in hit[0]
            else:
                cache[t] = (tuple(v), clock["t"])
                expect = AEC in v
            got = g.allows(t, AEC)
            history.append(("ask", t, got))
            assert got is expect, msg


def test_fuzz_a_non_enforcing_gate_allows_everything_and_never_reads():
    r = rng("gate-off")
    g = FeatureGate(enforce=False, reader=lambda t: pytest.fail("read while not enforcing"))
    for i in range(ITERATIONS):
        assert g.allows(str(junk(r)), r.choice([AEC, "", "x" * 1000])) is True


# ── 8. identifiers that end up in SQL / LDAP ────────────────────────────────

_SAFE_SCHEMA = re.compile(r"^tenant_[A-Za-z0-9_]+$")


def test_fuzz_schema_name_is_always_a_safe_identifier():
    r = rng("schema")
    for i in range(ITERATIONS):
        t = junk(r) if r.random() < 0.5 else text(r)
        if not isinstance(t, str) and t is not None:
            t = str(t)
        try:
            name = schema_name(t)
        except ValueError:
            assert t and not _tenant_name_oracle(t), where("schema", i, t)
            continue
        assert _SAFE_SCHEMA.match(name), where("schema", i, t)
        assert '"' not in name and ";" not in name
        # Decision 1: exactly the tenant name, lower-cased; no sanitising.
        assert name == "tenant_" + (_tenant_name_oracle(t) or "default"), where("schema", i, t)


def _tenant_name_oracle(value) -> str:
    """Written independently of tenant_access.valid_tenant_name: an ASCII string
    whose lower-case form is one or more of [a-z0-9_], lower-cased; else ""."""
    if not isinstance(value, str) or not value or not value.isascii():
        return ""
    low = value.lower()
    return low if all(c in "abcdefghijklmnopqrstuvwxyz0123456789_" for c in low) else ""


_TENANT_ALPHABET = "abcXYZ019_-.,= +\\\x00\n\t\u00e9\u212a\u0130\u0430K*:/"


def test_fuzz_valid_tenant_name_matches_the_oracle():
    from bcf_service.tenant_access import valid_tenant_name
    r = rng("tenant-name")
    for i in range(ITERATIONS):
        kind = r.randrange(3)
        if kind == 0:
            v = "".join(r.choice(_TENANT_ALPHABET) for _ in range(r.randint(0, 14)))
        elif kind == 1:
            v = junk(r)
        else:
            v = r.choice(["acme\n", "ACME", "Acme-1", "acme_1", "a" * 5000, "\u212acme", None, 7])
        assert valid_tenant_name(v) == _tenant_name_oracle(v), where("tenant-name", i, v)


def test_fuzz_claims_tenant_is_a_tenant_name_or_refused():
    from bcf_service.auth import identity_from_claims
    r = rng("claims-tenant")
    for i in range(ITERATIONS):
        v = r.choice([junk(r), text(r), "ACME", "a-b", "acme\n", "\u212acme"])
        key = v if isinstance(v, str) else "x"
        ident = identity_from_claims({"sub": "jo", "tenant": v, "roles": {key: ["users"]}})
        msg = where("claims-tenant", i, v)
        want = _tenant_name_oracle(v) if v else "default"
        if not want:
            assert ident.user == "", msg            # refused
        else:
            assert ident.tenant == want, msg


_UNESC = re.compile(r"\\([0-9a-f]{2})")


def test_fuzz_ldap_escape_leaves_no_filter_metacharacter_and_round_trips():
    r = rng("ldap-escape")
    for i in range(ITERATIONS):
        s = text(r) if r.random() < 0.7 else "".join(r.choice("*()\\\x00a=,") for _ in range(20))
        out = escape_filter_value(s)
        msg = where("ldap-escape", i, s)
        assert not re.search(r"[*()\x00]", out), msg
        assert not re.search(r"\\(?![0-9a-f]{2})", out), msg
        assert _UNESC.sub(lambda m: chr(int(m.group(1), 16)), out) == s, msg
