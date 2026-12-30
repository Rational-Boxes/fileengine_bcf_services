# bcf_services: testing report (branch `test/hardening-mutation-fuzz`, 2026-12-30)

## Scope and how to run

- Unit suite (hermetic, with no DB, core or LDAP): `python3 -m pytest -q -p no:cacheprovider` (system Python 3.14; no venv in this repo).
- Mutation harness: `python3 tests/mutation/run_mutations.py` runs the curated cases against their selectors. Other forms:
  - `--full` runs the whole suite for each mutant.
  - `M03 M10` runs only the named cases.
  - `--list` lists the cases.

  The harness will not start in these cases:
  - a target source file has uncommitted changes;
  - a find-text does not occur exactly once;
  - a selector already fails without a mutant.

  It restores the original bytes and mtime in a `finally`, and checks that the tree is clean at the end. It sets `PYTHONDONTWRITEBYTECODE=1`, so no mutant `.pyc` is cached.
- Fuzzing: `src/tests/test_fuzz.py` (helpers are in `src/tests/fuzzutil.py`).
  - `FUZZ_ITERATIONS` defaults to 200. A few HTTP-heavy targets use 1/4 or 1/2 of it.
  - `FUZZ_SEED` defaults to `20261230`.
  - Every assertion message carries `FUZZ_SEED=… test=… iteration=… input=…`.
- Strict expected failures for product bugs: `src/tests/test_product_bugs.py`. Mutant-killing tests: `src/tests/test_hardening.py`.

## Baseline vs after

| | passed | failed | skipped | xfailed |
|---|---|---|---|---|
| Baseline (`main` 6f67be1) | 145 | 0 | 1 | 0 |
| After (this branch) | 176 | 0 | 1 | 48 (all strict) |

The extra fuzz runs below also passed:
- `FUZZ_ITERATIONS=1000` with seeds 7, 11 and 12345: all 16 fuzz tests passed.
- Seed 7 first found the `LookupError` noted under fuzz target 2.

**Not run:** `test_plan_features.py::test_live_reads_the_registry`. It needs `BCF_TEST_CORE_PG_DSN`, which points at a core Postgres with `public.tenants.features`. The skip reason is truthful. The dev infra (Postgres :5434, LDAP :1389, Redis :6379) was not listening during this work; the containers that were up belong to another project and use other ports. Nothing was started.

## Short-circuit findings

| file:line (original) | problem | fix |
|---|---|---|
| `test_bcf_api_end_to_end.py:159` | "A viewpoint guid that isn't under this topic 404s (no cross-topic leak)" probed `deadbeef`, a guid that exists nowhere. So it never reached the `topic_guid != guid` check it claimed to cover, and mutants M10/M11 survived the whole suite. | It now creates a viewpoint under topic B, then asserts GET, snapshot and DELETE of that viewpoint through topic A all answer 404, and that the viewpoint is still there afterwards. |
| `test_bcf_xml.py:116` | `pytest.raises(Exception)` on a non-zip import was also satisfied by a TypeError, ValueError or NameError bug inside the codec. Verified: an injected `ZipFile(..., 'q')` ValueError passed it. | Narrowed to `zipfile.BadZipFile`. Verified that the same injected bug now fails it. |
| `test_bcf_data_api.py:84` | Comment and topic deletion were asserted only by a 204 status. A store `delete_comment` that returned True without removing anything passed (verified). | It now asserts the comment list is empty and that a second delete is a 404. Verified to fail under that mutant. |
| `test_bcf_data_api.py:111` | Viewpoint deletion was likewise asserted only by its status (verified to pass under a no-op delete). | It now asserts the viewpoint list is empty and the snapshot is a 404. Verified to fail under the mutant. |
| `test_plan_features.py:176` | "Refused on **every** authenticated route" hand-listed 5 of the door's 21 routes, with no import, PUT, DELETE, comments or viewpoints. | It now enumerates every APIRoute that depends on `current_identity` (asserting at least 20 are found) and checks each one is 403 with `feature_not_in_plan`. FastAPI now wraps included routers, so the test walks the three routers rather than `app.routes`. A first version that walked `app.routes` found 0 routes, and its `len >= 20` guard failed, which is that guard doing its job. |
| `test_app.py:28` | Note only: `_client(**env)` ignores its argument and is never called. It is harmless and was left alone. | none |

Nothing else matched the short-circuit patterns: no `if resp: assert`, swallowed exceptions, `assert True`, self-comparisons, unconditional skips or shared counters. The conftest stubs only the revocation-epoch lookup; the jti path stays real. One consequence: a test that drives the real secret verifier must install its own checker, or Redis being unreachable makes every token fail closed. `test_hardening.py` does this, and says why.

## Mutation results

Twenty curated mutants. The "original suite" column is the whole HEAD suite per mutant (`--full`, run in a scratch export of HEAD). The "after" column is the branch: 20/20 killed with `--full` and 20/20 with the curated selectors.

| id | file | mutation | killing test | original suite | after |
|---|---|---|---|---|---|
| M01 | auth.py | accept any JWT `alg` | test_hardening::test_alg_none_and_other_algs_are_refused_even_when_signed | SURVIVED | killed |
| M02 | auth.py | expiry + 3600 s | test_hardening::test_an_expired_token_is_refused_and_leeway_extends_it | SURVIVED | killed |
| M03 | auth.py | HMAC never compared | test_auth::test_bearer_verifier_accepts_valid_and_rejects_tampered | killed | killed |
| M04 | auth.py | door admits an empty user | test_hardening::test_a_bridge_token_without_membership_of_its_tenant_is_401_at_the_door | SURVIVED | killed |
| M05 | auth.py | `_require_plan` dropped | test_plan_features::test_a_team_tenant_is_refused_on_every_authenticated_route | killed | killed |
| M06 | plan_features.py | any feature admits AEC | test_hardening::test_the_gate_only_allows_the_feature_it_was_asked_about | SURVIVED | killed |
| M07 | plan_features.py | ttl `<` → `<=` | test_hardening::test_a_cached_answer_expires_exactly_at_the_ttl | SURVIVED | killed |
| M08 | plan_features.py | no last-answer fallback | test_plan_features::test_an_unreadable_registry_uses_the_last_answer | killed | killed |
| M09 | bcf_data_api.py | topic not scoped to project | test_bcf_data_api::test_topic_scoped_to_its_project | killed | killed |
| M10 | bcf_data_api.py | viewpoint not scoped to topic | test_bcf_api_end_to_end::test_cross_version_and_unknown_ids_are_rejected (fixed) | SURVIVED | killed |
| M11 | bcf_data_api.py | snapshot not scoped to topic | same (fixed) | SURVIVED | killed |
| M12 | bcf_xml_api.py | export guid check dropped | test_bcf_xml::test_export_rejects_a_topic_without_a_guid | killed | killed |
| M13 | bcf_xml.py | DefaultVisibility always true | test_hardening::test_visibility_default_round_trips_both_ways | SURVIVED | killed |
| M14 | bcf_xml.py | Y/Z swapped on read | test_bcf_xml::test_viewpoint_json_bcfv_roundtrip | killed | killed |
| M15 | bcf_xml.py | snapshot looked up outside its topic folder | test_bcf_xml::test_bcfzip_roundtrip_end_to_end | killed | killed |
| M16 | stores.py | topic delete leaves orphan comments | test_hardening::test_deleting_a_topic_removes_its_comments_and_viewpoints_from_the_store | SURVIVED | killed |
| M17 | tenant_access.py | reserved roles not stripped | test_tenant_membership_invariant::test_reserved_names_in_an_oauth_list_confer_nothing | killed | killed |
| M18 | auth.py | non-member token keeps its subject | test_tenant_membership_invariant::test_a_token_that_does_not_attest_its_own_tenant_is_refused | killed | killed |
| M19 | plan_features.py | gating on for "maybe" | test_plan_features::test_off_by_default_and_only_a_clear_on_enables_it | killed | killed |
| M20 | stores.py | comment edit dropped | test_hardening::test_a_comment_edit_is_stored_and_attributed | SURVIVED | killed |

**Original suite: 10/20 killed. After: 20/20 killed.** The test that kills each survivor is named in the table. `test_hardening.py` also adds tests for the orthogonal-camera round trip, update-topic field scoping, the Basic/unknown-scheme 401, and "an outage never lifts a cached refusal". No mutant is equivalent.

## Fuzz targets (`src/tests/test_fuzz.py`)

All targets passed at the default seed and at seeds 7, 11 and 12345 with 1000 iterations.

| target | iterations | out-of-range classes | property |
|---|---|---|---|
| viewpoint JSON ↔ .bcfv | N | NaN, ±inf, -0.0, 5e-324, ±1e308, 2^63, 2^64, missing axes, empty vectors | every number round-trips (NaN stays NaN; ints come back as their float) |
| .bcfv parser on mutated bytes | N | NUL, invalid UTF-8 (`\xed\xa0\x80`), BOM, DOCTYPE/entities, `]]>`, truncation, huge ints | returns a dict, or raises only ParseError, ValueError or LookupError (an unknown `encoding=`, found at seed 7) |
| markup.bcf round trip | N | the BAD_STRINGS corpus: empty, NUL, control characters, 100k characters, `../`, `%2e%2e`, homoglyphs, RTL override, BOM, `]]>`, XML entities, LDAP metacharacters | XML-legal text round-trips exactly (CR normalised to LF, `""` read as absent); XML-illegal text must fail at parse (BUG-3), never come back altered |
| import endpoint | N | random bytes; bit-flipped real archives; zips with `../`, `/abs`, 300-character, `%2e%2e` and non-ASCII folders, empty, NUL, non-numeric coordinates, 200-deep tags | always 200 or 400, never 500; a 200 carries a topics list and `persisted: false` |
| export endpoint shape | N | non-object body, non-list topics, non-object topic, empty/None/0/False guid | 400 exactly where expected, never 500 |
| export → import values | N/4 | the BAD_STRINGS corpus in every text field | export 200; import gives the values back, or answers 400 for exactly the XML-illegal ones (BUG-3) |
| data API object bodies | N/2 | wrong types, 2^63, 2^64, NaN-free numbers, 100k strings, 60-deep nested JSON, hostile strings, long or non-ASCII guids | 201/200, never 500; topics, comments and viewpoints are stored under the URL's project and topic; the topic 404s under the other project |
| path ids | N | empty, NUL, 100k, lone surrogates as invalid UTF-8, traversal, encoded traversal, huge ints | 404/405, never 500 |
| tampered tokens | N | character substitution, insertion and deletion, `=+/ ` | refused unless the decoded segments are identical (base64 padding-bit malleability only) |
| Authorization header garbage | N | random printable text, random base64 segments, expired tokens (including exp -1 and 0), wrong secret, `none`/HS512/RS256/empty alg, odd schemes | always 401 |
| signed exp values | N | -1, 0, 2^31, 2^63, 1e308, ±inf, past and future | accepted exactly when now ≤ exp |
| identity_from_claims | N | roles as a map, list, string or None; reserved names in odd case and spacing; empty, None, 1000-character and non-ASCII tenants; empty or 500-character sub | no reserved role is ever conferred; the tenant is the claim's or the default; a map that lacks the active tenant gives an empty user; roles are a subset of that tenant's |
| AEC plan gate (model-checked) | N/4 × 30 steps | ttl 0, negative, NaN, inf, 1e9, 0.5; clock jumps ±1e6 and backwards; reader outages; empty, 300-character, `../` and non-ASCII tenants | `allows()` matches a reference model of cache, fallback and GateUnavailable at every step |
| non-enforcing gate | N | junk tenant and feature names | always True and never reads |
| schema_name | N | the full junk corpus | always `^tenant_[A-Za-z0-9_]+$` |
| LDAP filter escaping | N | `*()\` and NUL dense strings plus the corpus | no unescaped metacharacter, and unescaping returns the input |

## Product bugs (found on the hardening branch; all RESOLVED on `fix/hardening-findings`, see below)

1. **BUG-1:** non-object or malformed JSON bodies on POST topics, comments or viewpoints cause a 500 (`AttributeError` or `JSONDecodeError`). **BUG-1b:** a list or dict `guid` is used as a dict key, causing a 500.
2. **BUG-2:** BCF-XML export validates only that guids are present. A non-string guid or topic_type, string `comments`, a non-object viewpoint or components, or a lone surrogate in a text field (BUG-2b) raises in the serializer and causes a 500.
3. **BUG-3:** export writes XML-illegal characters (NUL, C0 controls, U+FFFE) and non-numeric coordinates unchecked, and its own import then refuses the whole archive. Related losses that are not pinned:
   - CR in text comes back as LF.
   - `""` comes back as absent.
   - NaN and inf are written as `nan`/`inf`, which are not valid `xs:double`, so other BCF tools may reject them.
4. **BUG-4:** export lays the archive out by the client's guid, so `../../evil` becomes the zip member `../../evil/markup.bcf` (zip-slip for any tool that extracts it naively).
5. **BUG-5:** comment PUT and DELETE never check that the comment belongs to the topic in the URL; viewpoints do. This allows a cross-topic edit or delete.
6. **BUG-6:** a client-supplied topic, comment or viewpoint guid overwrites an existing record. Re-using project A's topic guid in project B moves the topic away from A.
7. **BUG-7:** a non-ASCII bearer token (for example `Bearer h.é.x`) raises `UnicodeEncodeError` in `verify_hs256`. That is a 500 for **unauthenticated** callers, on every authenticated route.
8. **BUG-8** (each case needs a correctly signed token, so low severity):
   - a non-object payload raises `AttributeError`;
   - a string, NaN or list `exp` is ignored, so the token never expires;
   - int `roles` raise `TypeError`;
   - a string role inside the tenant map is split into characters.
9. **BUG-9:** a lone surrogate in a topic field (`"\ud800"` in JSON) is **stored**, then the create answers 500, and every later topic list for that project answers 500. One request poisons the project.

## Remaining gaps and recommendations

- **The store is tenant-blind and in-memory.** `build_app` uses the in-memory `BcfStore` whenever none is injected, and nothing in it is keyed by tenant (`Identity.tenant` is read only by the plan gate). Production therefore has no persistence and no tenant isolation. Nothing in `src` calls `upsert_project`, so in practice there are no projects and the data API is inert. This is not pinned as a bug because it is the documented Phase F scaffold. It should be fixed before Phase F ships.
- **RESOLVED (decision 1, see below).** ~~`schema_name` maps distinct tenants to one schema.~~ For example, `a-b`, `a.b` and `a b` all become `tenant_a_b`, and long names get truncated by PostgreSQL at 63 bytes. It is used only by the DDL scaffold today, and console tenant ids are restricted, but Phase F should reject rather than rewrite.
- **Import has no size bound.** `import_bcfzip` reads the whole body and every member into memory (zip bomb). This matches the platform's open streaming item.
- The live plan test is the only live coverage. Run it with a DSN once the infra is up.

## Resolved (fix/hardening-findings)

The 48 strict xfails in `src/tests/test_product_bugs.py` are now ordinary tests, none deleted. The branch adds 10 more: the 409 on a re-used comment or viewpoint guid, UUID-only client guids on all three write routes plus a UUID being kept, and `Infinity`/`-Infinity`/`true` as `exp`.

| bug | fix |
|---|---|
| BUG-1 | `bcf_data_api.py` `_json_object`: a malformed or deeply nested body, or one that is not an object, is a 400 (`Body must be JSON` / `Body must be a JSON object`, the export endpoint's wording) on topic/comment/viewpoint POST and PUT. |
| BUG-1b | `bcf_data_api.py` `_client_guid`: a client guid must be a UUID string, otherwise 400. |
| BUG-2 / 2b | `bcf_xml.py` `_attr` / `_path_guid` / type checks on comments, viewpoints, components, selection, visibility and clipping planes raise `ValueError`. `bcf_xml_api.py` maps that to 400. An empty list where an object belongs is refused too: `{"components": []}` was silently 200 before. The export endpoint also checks that `viewpoints` is a list. |
| BUG-3 | `bcf_xml.py` `_legal`: XML-illegal text, which includes lone surrogates, is refused at export (400). `_num`: coordinates, FieldOfView and ViewToWorldScale must be numbers. Non-finite values are written as `NaN`/`INF`/`-INF` (xs:double), not `nan`/`inf`. |
| BUG-4 | `bcf_xml.py` `_path_guid`: topic and viewpoint guids must be one plain path segment (`[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}`, no `..`) before they name an archive member. Otherwise 400. |
| BUG-5 | `bcf_data_api.py` `_comment_of_topic_or_404`: comment PUT/DELETE answer 404 unless the comment belongs to the URL's topic. |
| BUG-6 | `stores.py` `GuidInUse`: create_topic, add_comment and add_viewpoint refuse a guid already stored. The API answers 409. |
| BUG-7 | `auth.py` `verify_hs256`: a token that is not ASCII is refused (401), never encoded. |
| BUG-8a/b | `auth.py` `verify_hs256`: a payload that is not an object is refused. An `exp` that is present must be a finite, non-bool number. String, list, bool, NaN and ±inf are now refused, where before they were ignored, so the token never expired. |
| BUG-8c | `auth.py` `identity_from_claims`: int or other `roles` confer nothing, and a string role in the tenant map is one role. A non-string `tenant` claim gives the refused (empty) identity. `tenant_access.py` was left untouched because it is the verbatim shared copy. |
| BUG-9 | `bcf_data_api.py` `_json_object`: a body that cannot be re-serialised as strict JSON (lone surrogate, NaN/Infinity) is a 400 before anything is stored. |

The not-pinned loss "NaN/inf written as `nan`/`inf`" is also fixed (BUG-3 row). These remain documented round-trip losses: CR comes back as LF, and `""` comes back as absent.

Fuzz properties were updated to the fixed behaviour:
- markup and export→import: XML-illegal text is refused at serialise/export.
- data API: a non-UUID guid gives 400, and a re-used UUID gives 409 and never moves the topic.
- signed exp: non-finite values are refused.

### After the fixes

| | passed | failed | skipped | xfailed |
|---|---|---|---|---|
| `fix/hardening-findings` | 247 | 0 | 1 | 0 |

- Fuzz at `FUZZ_ITERATIONS=1000`, seeds 7, 11 and 12345: all 16 pass. The default seed passes in the full run.
- Mutation: 32/32 killed with the curated selectors, including the new M21–M32, one per fix. With `--full` (the whole suite per mutant): 32/32 killed.

### Integration (dev infra up, 2026-12-30)

- `test_plan_features.py::test_live_reads_the_registry` was run with `BCF_TEST_CORE_PG_DSN` built from this repo's `.env` (dev Postgres :5434, database `fileengine`). It **passed**, so the whole suite is now 248 passed, 0 skipped.
  - The test creates and deletes only its own `zztest-bcfplan-%` tenant rows. A count afterwards confirmed 0 left behind.
- This repo has no other live suite. The conftest stubs the Redis revocation-epoch lookup, so Redis, LDAP and MinIO were not used.

### Deploy notes

No env keys changed. Client-visible changes:
- Data API POSTs with a client `guid` that is not a UUID now get 400. A guid already in use gets 409 instead of silently replacing the record.
- Exports that used to produce an archive the import refused, or that used to 500, now answer 400 with a detail. This covers XML-illegal text, non-numeric coordinates, wrongly typed fields, and guids that are not plain path segments.
- Signed tokens with a non-numeric or non-finite `exp` are refused. The platform's bridge mints integer `exp`, so no valid session should be affected.

### Decisions needed

None.

### Still open

The items in "Remaining gaps and recommendations" above, except `schema_name`:
- the in-memory, tenant-blind store (Phase F);
- import has no size bound.
- PostgreSQL truncates identifiers at 63 bytes, so two tenant names over 56
  characters that share a prefix would still share a schema. The rule (decision 1)
  sets no length cap; the console's own ids are at most 31 characters.

## Resolved: decision 1, the tenant name rule (2026-12-30)

A tenant name taken from a request is a tenant only if it fully matches
`[a-z0-9_]+` after lower-casing (the console's `TENANT_ID` rule, as webdav_bridge's
`extractTenantFromHostname` applies it). The check is
`tenant_access.valid_tenant_name`, added to the shared `tenant_access.py` and
byte-identical across the Python doors. It is ASCII-only, because `str.lower` folds
KELVIN SIGN onto `k`, and it uses `fullmatch`.

| where | change |
|---|---|
| `auth.py` `current_identity` (Basic path) | An `X-Tenant` that is not a tenant name is a **400** (`invalid X-Tenant`) and never reaches the verifier. A case variant is lower-cased. Only HTTP whitespace (space and tab) is trimmed. |
| `auth.py` `identity_from_claims` | A token whose `tenant` is not a tenant name is refused (empty user, so 401), as a non-string tenant already was. A case variant is lower-cased. |
| `auth.py` `make_service_cred_verifier` | A verifier answer naming an unusable tenant is refused rather than passed on. |
| `store.py` `schema_name` | Refuses (`ValueError`) instead of sanitising. Empty or None is still `tenant_default`. This closes the `a-b`/`a.b`/`a b` -> `tenant_a_b` collision. Its only caller is the Phase F DDL scaffold. |

Tests: `src/tests/test_tenant_name_rule.py` (38). `test_schema.py` has the refusals,
and the old sanitising case was removed. New fuzz targets
`test_fuzz_valid_tenant_name_matches_the_oracle` and
`test_fuzz_claims_tenant_is_a_tenant_name_or_refused` check against an independent
oracle. The schema fuzz target now asserts exact names or a refusal, and the
claims fuzz target expects `é` to be refused. New mutants M33–M38; M18's text
follows the renamed variable.

Results: **295 passed, 0 skipped** with `BCF_TEST_CORE_PG_DSN` set to the dev
Postgres :5434 (the live plan test passed and left 0 `zztest-bcfplan-%` rows).
Without it: 294 passed, 1 skipped. Fuzz at FUZZ_ITERATIONS=1000, seeds 7 and 8:
18/18 pass. Mutation: **38/38 killed**.

### Deploy notes (decision 1)

- A Basic (gateway key) request whose `X-Tenant` is not `[a-z0-9_]+` after
  lower-casing now gets 400. It used to be forwarded to ldap_manager as given.
- A bearer token whose `tenant` claim is not a tenant name is refused (401). The
  bridge mints real tenant ids, so valid sessions are unaffected.
- No env key changed.
