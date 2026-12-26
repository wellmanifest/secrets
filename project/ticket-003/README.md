# ticket-003: Align `dsl-manifest.json` with `wellmanifest/dsl@c9b44856`

Closes proven manifest-shape errors tracked in Issue #3 (`PLF-004`, canonical Scope ID `wellmanifest/secrets/manifest-migration-01`).

## Scope

- Update `dsl-manifest.json` to match `wellmanifest.dsl/manifest/v1` pinned at `wellmanifest/dsl@c9b44856168e80a0738342d0551c0f2ff64012c2`.
- Add missing required sections (`namespaces`, `projections`, `lifecycle`, `semantics`, `llm` with `decisionProtocol: "none"`, `documentation`, `findingPolicy`, `publicationPolicy`, `conformance`, `mappings`, `standardsLock`).
- Replace legacy artifact metadata (`id`/`mediaType`/`purpose`) with `path`/`role`/`sha256` digests for all 5 schemas, 3 docs, `standard/conformance.py`, and `standard/test_profiles_conformance.py`.
- Leave existing `schemas/*.json` `$id` URLs unchanged so historical consumers are not altered in this slice.

## Validation

- `python3 ../dsl/src/dsl_check.py validate --root . dsl-manifest.json`
- `python3 ../dsl/src/dsl_check.py standards --root . dsl-manifest.json`
- `python3 -B standard/conformance.py`
- `python3 -B standard/test_profiles_conformance.py`
