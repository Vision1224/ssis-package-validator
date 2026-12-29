# AGENTS.md

Repository-specific knowledge for future sessions. Read this before changing
code; it records decisions that are easy to break by accident.

## What this project is

A static analyzer for SSIS `.dtsx` packages. Pure standard library, CLI-first,
JSON reports. The product promise is: *no execution, no database connection, no
decryption, no writes to input files*. Do not add features that break it.

## Commands

```bash
python3 -m pytest -q                                   # full suite (375 tests)
python3 -m pytest -q --cov=ssis_validator --cov-report=term
python3 -m ruff check src tests scripts                # lint
python3 scripts/verify_release.py --clean-checkout     # installed-wheel release gate
python3 scripts/render_rules_doc.py                    # regenerate docs/RULES.md
python3 scripts/generate_evidence.py                   # regenerate evidence/
python3 -m ssis_validator samples/                     # run without installing
```

`verify_release.py` needs `build` and (optionally) `jsonschema` to produce the
sdist and validate the report. It builds the wheel, installs it into a throwaway
venv with `--no-index --no-deps`, and drives the installed console script. It is
the only gate that proves the *artifact*, not the `src/` tree.

`pytest` is configured with `pythonpath = ["src", "tests"]`, so no environment
variables are needed. `tests/support.py` is importable as `support`.

## Invariants

1. **Rule ids are permanent.** `SSV<number>` is a public API. Never renumber or
   reuse an id; add the next free number in the family.
2. **Rules are pure.** A `Rule.check()` may only read the parsed model. No file
   I/O, no clock, no network, no environment access.
3. **Reports never contain secret material.** Anything put into `Finding.evidence`
   must pass through `redaction.py` first. `tests/test_samples.py` and
   `tests/test_rules_security.py` assert this.
4. **XML is untrusted.** All reading goes through `safe_xml.py`. Never call
   `ElementTree.parse` on a raw file or `bytes` elsewhere; never add DTD support.
5. **Deterministic output.** Findings sort by severity, rule id, package, path,
   line. `SSIS_VALIDATOR_TIMESTAMP` pins the timestamp.
6. **Docs are generated or tested.** `docs/RULES.md` comes from
   `scripts/render_rules_doc.py`; `tests/test_docs.py` fails when it drifts, and
   also checks README links resolve.
7. **Reports are privacy-safe.** Never write a host path into a report. The
   engine records `path_base` symbolically (`"."` when relative rendering is on,
   `null` otherwise); `tests/test_release_contract.py` asserts no absolute path
   or sample secret reaches a report.
8. **Release verification runs against the wheel.** Source-tree tests are not
   enough: `scripts/verify_release.py` must pass, including the no-index install,
   console script, corpus, schema, determinism, privacy, and XXE checks.

## Layout

```text
src/ssis_validator/
  safe_xml.py      hardened reader: no DOCTYPE, limits, reason codes
  package.py       tolerant .dtsx parser + scope resolution (largest file)
  redaction.py     secret detection/masking
  models.py        Finding/Report dataclasses and the schema version
  engine.py        discovery, orchestration, exit codes
  report.py        text/JSON rendering
  cli.py           argparse, exit codes 0/1/2/3
  rules/           one module per family + base registry + parse rules
tests/             unit, CLI, schema, golden-sample, release-contract tests
samples/           14 synthetic packages; one concern each, exact expectations
schemas/           report.schema.json (version 1.0)
docs/RELEASE.md    supported versions, artifact checks, limitations, checklist
scripts/verify_release.py  installed-wheel release gate
MANIFEST.in        makes the sdist self-testable (tests, samples, docs, scripts)
evidence/          generated artifacts + SHA256SUMS (do not hand-edit)
```

## Adding a rule

1. Implement in the matching `rules/*.py`, `@register` it, choose a free id.
2. Unit test with `tests/support.py::make_package()` — the default fixture is
   clean, so insert exactly one defect and assert the exact rule set.
3. `python3 scripts/render_rules_doc.py` to refresh the reference.
4. If it is demonstrable end-to-end, add/extend a sample and update `EXPECTED`
   in `tests/test_samples.py` (that mapping is the golden contract).
5. `python3 scripts/generate_evidence.py` and commit the refreshed evidence.

## Gotchas

* Do not name a `@property` `property` inside a class: it shadows the builtin for
  the rest of the class body and breaks later decorators. `Executable` uses
  `get_property()` for that reason.
* `xml.etree` elements are not weak-referenceable or subclass-friendly by
  default; `safe_xml.XmlElement` is a slotted subclass for that reason. Keep
  `__slots__` if you touch it.
* `ssis_validator.rules.rule_metadata()` is empty until `load_builtin_rules()`
  runs. The CLI and the docs generator both call it; tests get it via a
  `conftest.py` autouse fixture.
* Connection and variable resolution is innermost-scope-first, matching the SSIS
  runtime. Sorting `connections_in_scope()` differently breaks shadowing tests.
* `redact_text()` masks every quoted literal plus credential assignments and
  procedure names; `redact_sql()` is the SQL evidence wrapper. Any dynamic text
  placed in a finding message or evidence must go through one of them.
* SSDT's save shape differs from the older `DTS:Property` form: the connection
  string is a `DTS:ConnectionString` attribute on the provider element inside
  `DTS:ObjectData`, Execute SQL state is on `SQLTask:SqlTaskData`, Data Flow
  connections are nested `<connection>` elements, and object paths come from
  `DTS:refId` (root literal is `Package`, not the package's `ObjectName`).
  `valid_package` and `security_issues` are committed in this shape; keep both
  forms parsing.
* Real package configuration entries usually have no `PropertyPath`; the paths
  live in the external source. Do not report an absent path as a defect.
* `samples/*.dtsx` files are fixtures with fake secrets
  (`SuperSecret!2024`, `Hunter2!`). Tests assert those strings never reach a
  report; do not add real credentials.

## Ownership

Repository: `Vision1224/ssis-package-validator`. Default branch `main`. The CI
workflow lints, tests on Python 3.9–3.13, runs the installed console script on
3.9/3.10/3.13, validates and reproduces the corpus, verifies `SHA256SUMS`, and
fails if `docs/RULES.md` or `evidence/` drift from the code. A separate
`release-artifacts` job runs `verify_release.py --clean-checkout` and uploads the
wheel, sdist, and verification summary.
