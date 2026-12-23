# Acceptance

Every requirement in the assignment maps to a command, a test, and a committed
artifact. Nothing here depends on a database, a network connection, or an SSIS
installation.

## One-command reproduction

```bash
python3 -m pytest -q                                      # unit, CLI, schema, golden samples, release
python3 -m ruff check src tests scripts                   # lint
python3 scripts/verify_release.py --clean-checkout        # build + install the wheel, run the corpus
python3 scripts/generate_evidence.py                      # rebuild evidence/
python3 scripts/render_rules_doc.py                       # rebuild docs/RULES.md
(cd evidence && sha256sum -c SHA256SUMS)                  # verify the recorded digests
```

## Requirement to evidence

| Requirement | Where it is implemented | How it is proven |
|-------------|-------------------------|------------------|
| Static analysis of `.dtsx` | `src/ssis_validator/package.py` | `tests/test_parser.py` (30 tests), `samples/*.dtsx` |
| Configuration validation | `rules/configuration.py` (`SSV401`–`SSV410`, `SSV604`) | `tests/test_rules_configuration.py` (29 tests), `samples/configuration_errors.dtsx` |
| Missing references | `rules/references.py`, `rules/connections.py` | `tests/test_rules_references.py`, `tests/test_rules_connections.py`, `samples/broken_references.dtsx`, `samples/missing_connection_reference.dtsx` |
| Duplicate identifiers | `rules/duplicates.py` | `tests/test_rules_duplicates.py`, `samples/duplicate_identifiers.dtsx` |
| Connection-manager references | `rules/connections.py` (`SSV101`–`SSV108`) | same as above, plus scope-shadowing test |
| Actionable warnings | every `RuleMeta.remediation`; `SSV5xx` advisory family | `docs/RULES.md` (generated), `tests/test_rules_catalog.py` |
| CLI | `src/ssis_validator/cli.py` | `tests/test_cli.py` (24 tests), `tests/test_entry_points.py` |
| JSON reports | `src/ssis_validator/report.py`, `schemas/report.schema.json` | `tests/test_report_schema.py`, `evidence/samples-report.json` |
| Synthetic SSIS packages | `samples/` (14 files) | `tests/test_samples.py` asserts the exact rule set per file |
| Safe XML parsing | `src/ssis_validator/safe_xml.py` | `tests/test_safe_xml.py` (24 tests incl. XXE, bombs, limits) |
| Comprehensive tests | `tests/` (320 tests) | `evidence/pytest.txt` |
| Working documentation | `README.md`, `docs/` | `tests/test_docs.py` (catalog/link/doc sync) |
| No execution, no DB, no decryption | by construction; no such code paths | `tests/test_safe_xml.py`, `tests/test_samples.py` (no secret leakage), `docs/SECURITY.md` |
| Installed-package testing | `scripts/verify_release.py` | builds wheel + sdist, inspects contents, installs with `--no-index --no-deps` into a clean venv, runs the console script, schema, privacy, determinism, and XXE checks |
| Supported Python versions | `pyproject.toml` (`>=3.9`, classifiers 3.9–3.13) | CI `test` matrix 3.9–3.13 and `installed-smoke` on 3.9/3.10/3.13 |
| Clean-checkout verification | `verify_release.py --clean-checkout` | verifies an exact `git archive HEAD` tree; CI `release-artifacts` job |
| Reproducible synthetic demonstrations | pinned `SSIS_VALIDATOR_TIMESTAMP`, `--relative-paths` | byte-identical reports in CI and `tests/test_release_contract.py` |
| Privacy-safe reports | `engine.options_payload` records `path_base` symbolically; `redaction.py` | `tests/test_release_contract.py` (no secrets, no absolute paths), verifier privacy checks |
| Documented limitations | `docs/RELEASE.md` | `tests/test_release_contract.py` |

## Expected CLI outcomes

```text
$ ssis-validate samples/valid_package.dtsx
ssis-package-validator 1.0.0
scanned 1 package(s) (1 parsed, 0 failed)

OK   samples/valid_package.dtsx  (Reference_Valid_Package)

PASSED: 0 error(s), 0 warning(s), 0 info(s) — exit 0
```

```text
$ ssis-validate samples/
...

FAILED: 32 error(s), 23 warning(s), 5 info(s) — exit 1
```

```text
$ ssis-validate missing.dtsx
ssis-package-validator: error: input path does not exist: 'missing.dtsx'
try 'ssis-package-validator --help' for usage
# exit 2
```

The full text and JSON output of the corpus run is committed as
`evidence/samples-report.txt` and `evidence/samples-report.json`.

## Corpus summary

| Metric | Value |
|--------|-------|
| Synthetic packages | 14 |
| Parsed | 11 |
| Rejected on purpose (`malformed`, `unsafe_doctype`, `not_a_package`) | 3 |
| Findings | 60 (32 error, 23 warning, 5 info) |
| Rules exercised by files | 52 of 53 (`SSV003` needs a limit override) |
| Test suite | 320 passed |
| Coverage (statement + branch, `src/ssis_validator`) | 95% |

## Manual spot checks

```bash
# 1. Deliberate XXE payload is refused, not parsed
printf '%s' '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>' > /tmp/xxe.dtsx
ssis-validate /tmp/xxe.dtsx          # SSV002 doctype_forbidden, exit 1

# 2. A real rename defect is caught by name, not by guesswork
ssis-validate samples/missing_connection_reference.dtsx | grep SSV106

# 3. Secrets never reach the report
ssis-validate samples/ --format json | grep -c 'SuperSecret' || echo "0 leaks"

# 4. Reports are portable: no absolute paths, stable timestamps
ssis-validate samples/ --format json --relative-paths | grep -c '/workspace' || echo "0 absolute paths"

# 5. Reports are deterministic
SSIS_VALIDATOR_TIMESTAMP=2000-01-01T00:00:00Z ssis-validate samples/ --format json > /tmp/a.json
SSIS_VALIDATOR_TIMESTAMP=2000-01-01T00:00:00Z ssis-validate samples/ --format json > /tmp/b.json
diff /tmp/a.json /tmp/b.json && echo identical
```

## Definition of done

* [x] Package parses and validates every committed sample
* [x] 53 rules, all documented, all with regression tests
* [x] CLI with JSON and text output, documented exit codes
* [x] JSON Schema for the report, enforced by tests
* [x] Hardened XML reader with explicit, tested limits
* [x] Secret redaction asserted by tests, including the committed corpus
* [x] Reproducible evidence, checksummed
* [x] CI that lints, tests on five Python versions, and validates the corpus
* [x] Documentation that stays in sync with the code (`tests/test_docs.py`)
* [x] Wheel and sdist verified from a clean checkout, installed into a clean venv
* [x] Console script exercised on the oldest and newest supported interpreters
* [x] Reports proven reproducible and privacy-safe (no secrets, no host paths)
* [x] Limitations, supported versions, and the release checklist documented
