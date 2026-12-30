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

"""The AEC (Project plan) fence on the BCF door.

The whole door is an AEC feature: a tenant without `aec` in
public.tenants.features is refused on every authenticated route — but only where
the deployment enforces plan gating. Self-hosted deployments never set it and
must see no change at all.

Live Postgres tests skip without BCF_TEST_CORE_PG_DSN.
"""
from __future__ import annotations

import os
import pathlib

import pytest
from fastapi.testclient import TestClient

from bcf_service import plan_features as pf
from bcf_service.app import build_app
from bcf_service.auth import Identity
from bcf_service.config import Config
from bcf_service.plan_features import (
    AEC, NOT_IN_PLAN, ColumnMissing, FeatureGate, GateUnavailable, gating_enabled,
)
from bcf_service.stores import BcfStore

AUTH = {"Authorization": "Bearer test"}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def _reader(table, calls=None):
    def read(tenant):
        if calls is not None:
            calls.append(tenant)
        v = table[tenant] if tenant in table else ()
        if isinstance(v, Exception):
            raise v
        return v
    return read


# ── the gate ───────────────────────────────────────────────────────────────

def test_off_by_default_and_only_a_clear_on_enables_it():
    assert not gating_enabled({})
    for v in ("", "0", "off", "false", "no", "maybe"):
        assert not gating_enabled({pf.GATING_ENV: v}), v
    for v in ("1", "on", "true", "YES", " On "):
        assert gating_enabled({pf.GATING_ENV: v}), v


def test_not_enforcing_allows_everything_and_never_reads():
    calls = []
    g = FeatureGate(enforce=False, reader=_reader({}, calls))
    assert g.allows("anyone", AEC) and g.features("anyone") is None
    assert calls == []


def test_an_enforcing_gate_needs_a_reader():
    with pytest.raises(ValueError):
        FeatureGate(enforce=True)


def test_enforcing_follows_the_row():
    g = FeatureGate(enforce=True, reader=_reader({"proj": (AEC,), "team": ()}))
    assert g.allows("proj", AEC)
    assert not g.allows("team", AEC)
    assert not g.allows("no-row", AEC), "a tenant with no row starts on Team"


def test_a_missing_column_means_the_gate_is_not_introduced_yet():
    g = FeatureGate(enforce=True, reader=_reader({"t": ColumnMissing("no column")}))
    assert g.allows("t", AEC)


def test_answers_are_cached_for_the_ttl_refusals_included():
    calls, clock = [], Clock()
    table = {"t": ()}
    g = FeatureGate(enforce=True, reader=_reader(table, calls), ttl=60, clock=clock)
    assert not g.allows("t", AEC)
    table["t"] = (AEC,)                       # the console switches it on
    clock.t += 59
    assert not g.allows("t", AEC), "still the cached answer inside the ttl"
    clock.t += 2
    assert g.allows("t", AEC), "the change lands once the ttl has passed"
    assert calls == ["t", "t"]


def test_an_unreadable_registry_uses_the_last_answer():
    clock = Clock()
    table = {"t": (AEC,)}
    g = FeatureGate(enforce=True, reader=_reader(table), ttl=60, clock=clock)
    assert g.allows("t", AEC)
    table["t"] = RuntimeError("db down")
    clock.t += 120
    assert g.allows("t", AEC)


def test_an_unreadable_registry_with_no_earlier_answer_is_unavailable_not_a_no():
    g = FeatureGate(enforce=True, reader=_reader({"t": RuntimeError("db down")}))
    with pytest.raises(GateUnavailable):
        g.allows("t", AEC)


def test_the_refusal_names_the_feature_and_the_code():
    body = FeatureGate(enforce=False).refusal(AEC)
    assert body["error"] == NOT_IN_PLAN == "feature_not_in_plan"
    assert body["feature"] == "aec" and "Project" in body["message"]


def test_the_aec_id_matches_the_console():
    # The console writes this id; a different spelling here would refuse every
    # Project customer. Checked against the sibling repo when it is present.
    console = pathlib.Path(__file__).resolve().parents[3] / \
        "admin_master_control/src/admin_master_control/registry.py"
    if not console.exists():
        pytest.skip("admin_master_control is not checked out beside this repo")
    assert 'AEC = "aec"' in console.read_text()


def test_the_copy_in_difference_service_is_identical():
    mine = pathlib.Path(pf.__file__)
    other = mine.resolve().parents[3] / \
        "difference_service/src/difference_service/plan_features.py"
    if not other.exists():
        pytest.skip("difference_service is not checked out beside this repo")
    assert other.read_text() == mine.read_text(), "plan_features.py is copied verbatim"


# ── the door ───────────────────────────────────────────────────────────────

def _client(gate, tenant="acme"):
    store = BcfStore()
    store.upsert_project("proj1", name="Tower")
    return TestClient(build_app(
        Config(), store=store, feature_gate=gate,
        verify_bearer=lambda t: Identity(user="alice", tenant=tenant, roles=["users"])))


def test_without_gating_the_door_is_unchanged(monkeypatch):
    monkeypatch.delenv(pf.GATING_ENV, raising=False)
    c = TestClient(build_app(Config(), store=BcfStore(),
                             verify_bearer=lambda t: Identity(user="alice", roles=["users"])))
    assert c.app.state.feature_gate.enforce is False
    assert c.get("/bcf/2.1/projects", headers=AUTH).status_code == 200


def test_a_project_tenant_is_served():
    c = _client(FeatureGate(enforce=True, reader=_reader({"acme": (AEC,)})))
    r = c.get("/bcf/2.1/projects", headers=AUTH)
    assert r.status_code == 200 and r.json() == [{"project_id": "proj1", "name": "Tower"}]


def _authenticated_routes(app):
    """Every (method, path) whose handler depends on current_identity — read off
    the app, so a route added later is covered without editing this list. The
    hand-written list this replaced named 5 of the door's 21 routes (no import,
    PUT, DELETE, comments or viewpoints)."""
    from fastapi.routing import APIRoute

    from bcf_service.auth import current_identity

    def deps(d):
        for sub in d.dependencies:
            yield sub.call
            yield from deps(sub)

    # FastAPI now wraps included routers (`_IncludedRouter`), so walk the
    # routers the app is built from rather than app.routes.
    from bcf_service import bcf_api, bcf_data_api, bcf_xml_api
    routes = [r for m in (bcf_api, bcf_data_api, bcf_xml_api) for r in m.router.routes]
    out = []
    for r in routes:
        if isinstance(r, APIRoute) and current_identity in set(deps(r.dependant)):
            path = (r.path.replace("{version}", "2.1").replace("{project_id}", "proj1")
                    .replace("{guid}", "t1").replace("{cguid}", "c1").replace("{vguid}", "v1"))
            for m in sorted(r.methods):
                out.append((m.lower(), path))
    return out


def test_a_team_tenant_is_refused_on_every_authenticated_route():
    c = _client(FeatureGate(enforce=True, reader=_reader({"acme": ()})))
    routes = _authenticated_routes(c.app)
    assert len(routes) >= 20, routes          # the enumeration itself found the door
    for method, path in routes:
        kw = {"json": {"title": "x"}} if method in ("post", "put") else {}
        r = getattr(c, method)(path, headers=AUTH, **kw)
        assert r.status_code == 403, (method, path, r.status_code, r.text)
        assert r.json()["detail"]["error"] == NOT_IN_PLAN, path
        assert r.json()["detail"]["feature"] == AEC


def test_the_refusal_comes_after_authentication():
    # An anonymous caller learns nothing about a tenant's plan.
    c = _client(FeatureGate(enforce=True, reader=_reader({"acme": ()})))
    assert c.get("/bcf/2.1/projects").status_code == 401


def test_discovery_stays_open_so_tools_can_still_sign_in():
    c = _client(FeatureGate(enforce=True, reader=_reader({"acme": ()})))
    assert c.get("/bcf/versions").status_code == 200
    assert c.get("/bcf/2.1/auth").status_code == 200


def test_the_plan_is_per_tenant():
    gate = FeatureGate(enforce=True, reader=_reader({"proj": (AEC,), "team": ()}))
    assert _client(gate, tenant="proj").get("/bcf/2.1/projects", headers=AUTH).status_code == 200
    assert _client(gate, tenant="team").get("/bcf/2.1/projects", headers=AUTH).status_code == 403


def test_an_unreadable_plan_is_503_not_a_refusal():
    c = _client(FeatureGate(enforce=True, reader=_reader({"acme": RuntimeError("down")})))
    r = c.get("/bcf/2.1/projects", headers=AUTH)
    assert r.status_code == 503 and NOT_IN_PLAN not in r.text


# ── live Postgres ──────────────────────────────────────────────────────────

live = pytest.mark.skipif(not os.environ.get("BCF_TEST_CORE_PG_DSN"),
                          reason="set BCF_TEST_CORE_PG_DSN to run the live plan tests")


@live
def test_live_reads_the_registry():
    import psycopg

    dsn = os.environ["BCF_TEST_CORE_PG_DSN"]
    with psycopg.connect(dsn, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 FROM information_schema.columns WHERE table_schema='public' "
                    "AND table_name='tenants' AND column_name='features'")
        if cur.fetchone() is None:
            pytest.skip("the console has not introduced public.tenants.features here")
        cur.execute("DELETE FROM public.tenants WHERE tenant_id LIKE 'zztest-bcfplan-%'")
        cur.execute("INSERT INTO public.tenants (tenant_id, schema_name, state, features) VALUES "
                    "('zztest-bcfplan-p', 'tenant_zztestbcfplanp', 'live', '{aec}'), "
                    "('zztest-bcfplan-t', 'tenant_zztestbcfplant', 'live', '{}')")
    try:
        read = pf.postgres_reader(dsn)
        assert read("zztest-bcfplan-p") == (AEC,)
        assert read("zztest-bcfplan-t") == ()
        assert read("zztest-bcfplan-none") == ()
        g = FeatureGate(enforce=True, reader=read)
        assert g.allows("zztest-bcfplan-p", AEC) and not g.allows("zztest-bcfplan-t", AEC)
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM public.tenants WHERE tenant_id LIKE 'zztest-bcfplan-%'")
