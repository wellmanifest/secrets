# ticket-004: Document `exec --fields`/`--prefix` contract and `api.*` host verification

Tracks `PLF-44484` for `wellmanifest/secrets`.

## Scope

- Extend `docs/ADOPTION_GUIDE.md` with the standardized `exec --fields ... --prefix ...` environment-injection pattern and the rule never to assume an `api.<provider>` hostname is a JSON REST endpoint without live verification.
- Refresh the pinned `sha256` digest of `docs/ADOPTION_GUIDE.md` in `dsl-manifest.json` (`DSL-HASH-001`).

## Validation

- `python3 ../dsl/src/dsl_check.py validate --root . dsl-manifest.json`
- `python3 ../dsl/src/dsl_check.py standards --root . dsl-manifest.json`
- `python3 -B standard/conformance.py --all`
- `python3 -B standard/test_profiles_conformance.py`
