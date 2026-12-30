#!/usr/bin/env python3
"""Curated mutation harness for bcf_services.

Each case names a source file, an exact text that must occur there exactly
once, the mutant text, and the pytest selectors expected to FAIL under it. The
harness applies ONE mutant at a time in the working tree, runs only those
selectors, records killed/survived, and always restores the original bytes
(and mtime) in a ``finally``. It refuses to start if any target file has
uncommitted changes, and it first checks every selector passes unmutated — a
selector that already fails would "kill" every mutant and prove nothing.

    python3 tests/mutation/run_mutations.py            # all cases
    python3 tests/mutation/run_mutations.py M03 M10    # just these
    python3 tests/mutation/run_mutations.py --list
    python3 tests/mutation/run_mutations.py --full     # whole suite per mutant

Exit status: 0 when every mutant is killed, 1 otherwise.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PKG = "src/bcf_service/"
T = "src/tests/"

CASES = [
    # id, file, find, replace, selectors, what it breaks
    ("M01", PKG + "auth.py",
     'if not isinstance(header, dict) or header.get("alg") != "HS256":',
     'if not isinstance(header, dict):',
     [T + "test_hardening.py::test_alg_none_and_other_algs_are_refused_even_when_signed"],
     "accept any JWT alg (alg=none)"),
    ("M02", PKG + "auth.py",
     "time.time() > exp + leeway:",
     "time.time() > exp + leeway + 3600:",
     [T + "test_hardening.py::test_an_expired_token_is_refused_and_leeway_extends_it"],
     "expired tokens accepted for an hour"),
    ("M03", PKG + "auth.py",
     "if not hmac.compare_digest(expected, signature):",
     "if False and not hmac.compare_digest(expected, signature):",
     [T + "test_auth.py::test_bearer_verifier_accepts_valid_and_rejects_tampered"],
     "signature never checked"),
    ("M04", PKG + "auth.py",
     "if ident is None or not ident.user:",
     "if ident is None:",
     [T + "test_hardening.py::test_a_bridge_token_without_membership_of_its_tenant_is_401_at_the_door"],
     "nameless (non-member) caller let through the door"),
    ("M05", PKG + "auth.py",
     "    _require_plan(request, ident)\n",
     "    pass\n",
     [T + "test_plan_features.py::test_a_team_tenant_is_refused_on_every_authenticated_route"],
     "AEC plan gate dropped"),
    ("M06", PKG + "plan_features.py",
     "return have is None or feature in have",
     "return have is None or bool(have)",
     [T + "test_hardening.py::test_the_gate_only_allows_the_feature_it_was_asked_about"],
     "any feature row admits AEC"),
    ("M07", PKG + "plan_features.py",
     "now - hit[1] < self._ttl:",
     "now - hit[1] <= self._ttl:",
     [T + "test_hardening.py::test_a_cached_answer_expires_exactly_at_the_ttl"],
     "off-by-one at the cache ttl"),
    ("M08", PKG + "plan_features.py",
     "            if hit is not None:\n                log.warning",
     "            if False:\n                log.warning",
     [T + "test_plan_features.py::test_an_unreadable_registry_uses_the_last_answer"],
     "outage no longer falls back to the last answer"),
    ("M09", PKG + "bcf_data_api.py",
     'if not t or t["project_id"] != project_id:',
     "if not t:",
     [T + "test_bcf_data_api.py::test_topic_scoped_to_its_project"],
     "topic reachable under any project"),
    ("M10", PKG + "bcf_data_api.py",
     '    if not v or v["topic_guid"] != guid:\n        raise HTTPException(status_code=404, '
     'detail="viewpoint not found")\n    return _viewpoint_json(v)',
     '    if not v:\n        raise HTTPException(status_code=404, '
     'detail="viewpoint not found")\n    return _viewpoint_json(v)',
     [T + "test_bcf_api_end_to_end.py::test_cross_version_and_unknown_ids_are_rejected"],
     "viewpoint readable under another topic (survived the original suite)"),
    ("M11", PKG + "bcf_data_api.py",
     '    if not v or v["topic_guid"] != guid or not v.get("snapshot"):',
     '    if not v or not v.get("snapshot"):',
     [T + "test_bcf_api_end_to_end.py::test_cross_version_and_unknown_ids_are_rejected"],
     "snapshot readable under another topic"),
    ("M12", PKG + "bcf_xml_api.py",
     'if not t.get("guid"):',
     'if False:',
     [T + "test_bcf_xml.py::test_export_rejects_a_topic_without_a_guid"],
     "export guid validation dropped"),
    ("M13", PKG + "bcf_xml.py",
     'return "true" if v else "false"',
     'return "true"',
     [T + "test_hardening.py::test_visibility_default_round_trips_both_ways"],
     "DefaultVisibility always true"),
    ("M14", PKG + "bcf_xml.py",
     '(("x", "X"), ("y", "Y"), ("z", "Z"))',
     '(("x", "X"), ("y", "Z"), ("z", "Y"))',
     [T + "test_bcf_xml.py::test_viewpoint_json_bcfv_roundtrip"],
     "y/z swapped on read"),
    ("M15", PKG + "bcf_xml.py",
     "if sf and (folder + sf) in names:",
     "if sf and sf in names:",
     [T + "test_bcf_xml.py::test_bcfzip_roundtrip_end_to_end"],
     "snapshot looked up outside its topic folder"),
    ("M16", PKG + "stores.py",
     'for cid in [c for c, v in self._comments.items() if v["topic_guid"] == guid]:',
     "for cid in []:",
     [T + "test_hardening.py::test_deleting_a_topic_removes_its_comments_and_viewpoints_from_the_store"],
     "topic delete leaves orphan comments"),
    ("M17", PKG + "tenant_access.py",
     "return [r for r in (roles or []) if not is_reserved_role_name(r)]",
     "return [r for r in (roles or [])]",
     [T + "test_tenant_membership_invariant.py::test_reserved_names_in_an_oauth_list_confer_nothing"],
     "reserved roles no longer stripped"),
    ("M18", PKG + "auth.py",
     '            return Identity(user="", tenant=active, roles=[])',
     '            return Identity(user=claims.get("sub") or "", tenant=active, roles=[])',
     [T + "test_tenant_membership_invariant.py::test_a_token_that_does_not_attest_its_own_tenant_is_refused"],
     "non-member token keeps its subject"),
    ("M19", PKG + "plan_features.py",
     'in ("1", "true", "yes", "on")',
     'in ("1", "true", "yes", "on", "maybe")',
     [T + "test_plan_features.py::test_off_by_default_and_only_a_clear_on_enables_it"],
     "gating enabled by a non-'on' value"),
    ("M20", PKG + "stores.py",
     '        if "comment" in data:\n            c["comment"] = data["comment"]',
     '        if "comment" in data:\n            pass',
     [T + "test_hardening.py::test_a_comment_edit_is_stored_and_attributed"],
     "comment edits silently dropped (no test edited a comment before this branch)"),
    # ── fix/hardening-findings regressions ──
    ("M21", PKG + "bcf_xml.py",
     'tg = _path_guid(topic["guid"], "topic guid")',
     'tg = topic["guid"]',
     [T + "test_product_bugs.py::test_bug4_export_never_writes_a_member_outside_the_archive_root"],
     "zip-slip: topic guid used raw as an archive path (BUG-4)"),
    ("M22", PKG + "bcf_data_api.py",
     '    _comment_of_topic_or_404(_store(request), guid, cguid)\n    c = _store(request)',
     '    c = _store(request)',
     [T + "test_product_bugs.py::test_bug5_a_comment_is_only_reachable_under_its_own_topic"],
     "comment PUT not scoped to its topic (BUG-5)"),
    ("M23", PKG + "bcf_data_api.py",
     '    _comment_of_topic_or_404(_store(request), guid, cguid)\n    if not _store(request).delete_comment',
     '    if not _store(request).delete_comment',
     [T + "test_product_bugs.py::test_bug5_a_comment_is_only_reachable_under_its_own_topic"],
     "comment DELETE not scoped to its topic (BUG-5)"),
    ("M24", PKG + "stores.py",
     "        if guid in self._topics:\n            raise GuidInUse(guid)",
     "        if False:\n            raise GuidInUse(guid)",
     [T + "test_product_bugs.py::test_bug6_creating_with_an_existing_guid_does_not_replace_another_projects_topic"],
     "client guid overwrites another project's topic (BUG-6)"),
    ("M25", PKG + "bcf_data_api.py",
     'if not isinstance(g, str) or not _UUID_RE.fullmatch(g):',
     'if not isinstance(g, str):',
     [T + "test_product_bugs.py::test_a_client_guid_that_is_not_a_uuid_is_refused_on_write"],
     "non-UUID client guids accepted on write"),
    ("M26", PKG + "auth.py",
     "    if not token.isascii():\n        return None\n",
     "",
     [T + "test_product_bugs.py::test_bug7_a_non_ascii_token_is_a_401_not_a_500"],
     "non-ASCII bearer token 500s before auth (BUG-7)"),
    ("M27", PKG + "auth.py",
     "or not math.isfinite(exp):",
     "or False:",
     [T + "test_product_bugs.py::test_bug8b_a_token_whose_exp_is_not_a_number_is_refused",
      T + "test_fuzz.py::test_fuzz_signed_claims_expiry_is_honoured"],
     "NaN/inf exp means a token that never expires (BUG-8b)"),
    ("M28", PKG + "bcf_data_api.py",
     "        json.dumps(data, allow_nan=False, ensure_ascii=False).encode(\"utf-8\")",
     "        pass",
     [T + "test_product_bugs.py::test_bug9_a_lone_surrogate_does_not_poison_the_project"],
     "a lone surrogate is stored and poisons the project list (BUG-9)"),
    ("M29", PKG + "bcf_data_api.py",
     '    if not isinstance(data, dict):\n        raise HTTPException(status_code=400, detail="Body must be a JSON object")',
     '    if False:\n        raise HTTPException(status_code=400, detail="Body must be a JSON object")',
     [T + "test_product_bugs.py::test_bug1_a_non_object_body_is_a_4xx_not_a_500"],
     "non-object data-API body reaches the store (BUG-1)"),
    ("M30", PKG + "bcf_xml.py",
     "    el.text = _legal(str(value), tag)",
     "    el.text = str(value)",
     [T + "test_product_bugs.py::test_bug3_whatever_export_accepts_import_can_read"],
     "XML-illegal text written into the archive (BUG-3)"),
    ("M31", PKG + "bcf_xml.py",
     '    if isinstance(value, bool) or not isinstance(value, (int, float)):\n        raise ValueError(f"{tag} must be a number")',
     '    if False:\n        raise ValueError(f"{tag} must be a number")',
     [T + "test_product_bugs.py::test_bug3_whatever_export_accepts_import_can_read"],
     "non-numeric coordinate written into the archive (BUG-3)"),
    ("M32", PKG + "auth.py",
     "    if not isinstance(claims, dict):\n        return None\n",
     "",
     [T + "test_product_bugs.py::test_bug8a_a_non_object_payload_is_refused_not_raised"],
     "non-object signed payload raises (BUG-8a)"),
    # decision 1: the tenant name rule
    ("M33", PKG + "tenant_access.py",
     'return name if TENANT_NAME.fullmatch(name) else ""',
     'return name if TENANT_NAME.match(name) else ""',
     [T + "test_tenant_name_rule.py"],
     "tenant name rule uses match (a prefix) instead of fullmatch"),
    ("M34", PKG + "tenant_access.py",
     "if not isinstance(value, str) or not value.isascii():",
     "if not isinstance(value, str):",
     [T + "test_tenant_name_rule.py", T + "test_fuzz.py::test_fuzz_valid_tenant_name_matches_the_oracle"],
     "non-ASCII accepted before lower-casing (KELVIN SIGN becomes k)"),
    ("M35", PKG + "store.py",
     "    name = valid_tenant_name(tenant)\n    if not name:\n        raise ValueError",
     "    name = valid_tenant_name(tenant) or tenant.replace('-', '_')\n    if not name:\n        raise ValueError",
     [T + "test_schema.py::test_schema_name_refuses_what_is_not_a_tenant_name"],
     "schema_name sanitises again (distinct tenants share a schema)"),
    ("M36", PKG + "auth.py",
     "            if explicit and not tenant:\n                raise HTTPException(status_code=400",
     "            tenant = tenant or explicit\n            if False:\n                raise HTTPException(status_code=400",
     [T + "test_tenant_name_rule.py::test_an_unusable_x_tenant_is_a_400_and_never_reaches_the_verifier"],
     "Basic path: an unusable X-Tenant forwarded to the verifier verbatim"),
    ("M37", PKG + "auth.py",
     "    tenant = valid_tenant_name(active)\n    if not tenant:\n",
     "    tenant = valid_tenant_name(active) or str(active)\n    if not tenant:\n",
     [T + "test_tenant_name_rule.py::test_a_token_tenant_that_is_not_a_tenant_name_is_refused"],
     "a token whose tenant is not a tenant name is accepted"),
    ("M38", PKG + "auth.py",
     "        if not named:\n            return None",
     "        if False:\n            return None",
     [T + "test_tenant_name_rule.py::test_a_verifier_answer_naming_an_unusable_tenant_is_refused"],
     "a verifier answer naming an unusable tenant is accepted"),
]


def dirty(path: str) -> bool:
    out = subprocess.run(["git", "status", "--porcelain", "--", path], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout
    return bool(out.strip())


def run_tests(selectors) -> int:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
                           "-p", "no:randomly", *selectors], cwd=ROOT, env=env,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def main(argv) -> int:
    if "--list" in argv:
        for c in CASES:
            print(f"{c[0]}  {c[1]}  {c[5]}")
        return 0
    full = "--full" in argv
    wanted = [a for a in argv if not a.startswith("-")]
    cases = [c for c in CASES if not wanted or c[0] in wanted]
    targets = sorted({c[1] for c in cases})
    bad = [t for t in targets if dirty(t)]
    if bad:
        print("refusing to start: uncommitted changes in " + ", ".join(bad), file=sys.stderr)
        return 2
    for cid, path, find, _rep, _sel, _why in cases:
        n = (ROOT / path).read_text().count(find)
        if n != 1:
            print(f"{cid}: the text to replace occurs {n} times in {path} (must be once)",
                  file=sys.stderr)
            return 2
    if full:                          # every case runs the whole default suite
        cases = [(c[0], c[1], c[2], c[3], [T], c[5]) for c in cases]
    for sel in sorted({s for c in cases for s in c[4]}):
        if run_tests([sel]) != 0:
            print(f"refusing to start: {sel} fails WITHOUT a mutant", file=sys.stderr)
            return 2

    results = []
    for cid, path, find, rep, sel, why in cases:
        f = ROOT / path
        original = f.read_bytes()
        st = f.stat()
        try:
            f.write_bytes(original.replace(find.encode(), rep.encode(), 1))
            rc = run_tests(sel)
        finally:
            f.write_bytes(original)
            os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
        status = "killed" if rc == 1 else ("SURVIVED" if rc == 0 else f"error(rc={rc})")
        results.append((cid, path, why, status))
        print(f"{cid}  {status:9}  {path}  — {why}", flush=True)

    for t in targets:
        assert not dirty(t), f"{t} was left modified"
    killed = sum(1 for r in results if r[3] == "killed")
    print(f"\n{killed}/{len(results)} killed")
    return 0 if killed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
