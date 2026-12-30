# Release readiness

What "release candidate" means for this repository, how to verify one, and what
the tool deliberately does not do. Everything here is reproducible from a clean
checkout with the standard library, `pytest`, `ruff`, and `build`.

## Supported Python versions

| Version | Status | Evidence |
|---------|--------|----------|
| 3.9 | Supported (oldest) | CI `test (python 3.9)` and `installed-smoke (3.9)` |
| 3.10 | Supported | CI `test (python 3.10)` and `installed-smoke (3.10)` |
| 3.11 | Supported | CI `test (python 3.11)` |
| 3.12 | Supported | CI `test (python 3.12)` and release artifacts job |
| 3.13 | Supported (newest) | CI `test (python 3.13)` and `installed-smoke (3.13)` |

`pyproject.toml` declares `requires-python = ">=3.9"`, publishes classifiers for
3.9 through 3.13, and Ruff targets `py39`. Python 3.9 is pinned to
`ubuntu-22.04` in CI because current `ubuntu-latest` images no longer ship that
interpreter. No other platform is exercised by CI (see limitations).

## Artifacts

A release candidate produces two artifacts:

* `ssis_package_validator-<version>-py3-none-any.whl` — the installable wheel.
  It contains only `ssis_validator/`, the distribution metadata, and `LICENSE`.
* `ssis_package_validator-<version>.tar.gz` — the source distribution. It also
  contains `tests/`, `samples/`, `schemas/`, `docs/`, `scripts/`, and `evidence/`
  so the acceptance suite can be run from the sdist alone.

Both are pure Python (`py3-none-any`) with **zero runtime dependencies**. The
wheel must install with `pip install --no-index --no-deps <wheel>`.

## Verify a release candidate

The installed-package gate is `scripts/verify_release.py`. It does not import
the checkout; it builds the artifacts, installs the wheel into a throwaway
virtual environment, and drives the console script from there.

```bash
python3 -m pip install build jsonschema          # release tooling only
python3 scripts/verify_release.py --clean-checkout \
  --json-out release-evidence.json
```

`--clean-checkout` extracts `git archive HEAD` into a temporary directory, so
the run names an exact revision and cannot accidentally test uncommitted edits.
The script fails if the working tree is dirty unless `--allow-dirty` is passed.

The verifier checks, in order:

1. `pyproject.toml` and `__version__` agree; `requires-python` and the 3.9–3.13
   classifiers are present; runtime `dependencies` stay empty.
2. The wheel metadata has the right name, version, Python range, license, no
   `Requires-Dist`, and the `ssis-validate = ssis_validator.cli:main` entry
   point.
3. The wheel contains every source module and no tests, samples, docs, scripts,
   schemas, caches, or bytecode.
4. The sdist contains the inputs needed to run the suite and the verifier itself.
5. The wheel installs with `--no-index --no-deps`; importing `ssis_validator`
   resolves inside the venv, not `src/`.
6. `ssis-validate --version`, `--list-rules` (53 rules), the clean sample
   (exit 0), the corpus (exit 1), `python -m ssis_validator`, and the missing-path
   usage error (exit 2) behave as documented.
7. The corpus summary matches the golden expectation: 14 scanned, 11 parsed,
   3 rejected, 60 findings (32 error, 23 warning, 5 info).
8. The JSON report validates against `schemas/report.schema.json`.
9. Reports are privacy-safe and deterministic (below).
10. A deliberate XXE payload is refused with `SSV002`, the external entity is
    never materialised, and the input samples are byte-identical afterwards.

The verification summary is written as JSON when `--json-out` is given and is
uploaded as a CI artifact. The exact revision is the `HEAD` commit of the clean
checkout, also recorded in the summary.

## Reproducible synthetic demonstrations

The corpus in `samples/` is synthetic: one concern per file, fake credentials
only. `tests/test_samples.py` asserts the exact rule set per file, so the
demonstrations are a contract rather than a snapshot.

Reports are reproducible when both knobs are used:

```bash
SSIS_VALIDATOR_TIMESTAMP=2000-01-01T00:00:00Z ssis-validate samples/ \
  --format json --relative-paths --output report.json
```

* `SSIS_VALIDATOR_TIMESTAMP` pins `generated_at`.
* `--relative-paths` removes the machine-specific base directory.
* Findings sort by severity, rule id, package, object path, and line.

Two runs therefore produce byte-identical files. `evidence/` records the result
and `evidence/SHA256SUMS` pins every committed artifact:

```bash
(cd evidence && sha256sum -c SHA256SUMS)
```

## Privacy

Reports are meant to be attached to tickets and CI logs. The verifier and the
test suite assert that a report never contains:

* the fake credentials committed in `samples/` (`SuperSecret!2024`, `Hunter2!`,
  `TopSecret`, `P@ssw0rd!`),
* an absolute path (`/home/...`, `/tmp/...`, the checkout root, the venv), or
* a credential value where only a masked `***` should appear.

Package paths are relative (`samples/...`) whenever `--relative-paths` is used,
which is how committed evidence is generated.

## XML security and redaction

The threat model and controls are in [SECURITY.md](SECURITY.md). In short:

* any `<!DOCTYPE>` or entity declaration is rejected before the standard library
  parser sees it, so XXE, SSRF through external entities, and entity-expansion
  bombs have no code path;
* size, element count, nesting depth, and text length are capped;
* findings pass through `redaction.py`, which masks connection-string secrets
  and SQL credential literals and never echoes secret property values.

The release verifier re-proves the XXE guard and the redaction marker through
the *installed* console script, not just the source tree.

## Known limitations

These are deliberate boundaries, not defects to be discovered later:

* **Tolerant reader, not a schema implementation.** The parser extracts the
  object model the rules need and ignores designer-only XML. It does not validate
  a `.dtsx` against the SSIS XSD.
* **Expressions are scanned, not parsed.** `@[Namespace::Name]` references are
  found textually; a computed name is not resolved.
* **Projects are out of scope.** `Project.params` and `.ispac` projects are not
  read; `$Project` parameters are reported as informational (`SSV208`).
* **Encryption is described, not proven.** Protection-level findings report
  configuration state. The tool never decrypts a blob or proves a password works.
* **Line numbers are best-effort.** They come from `expat`, not a full XML source
  map.
* **The SSDT save shape is handled, not every dialect.** Tests cover the
  PackageFormatVersion 8 `DTS:ObjectData` connection string, `SQLTask:SqlTaskData`
  state, `DTS:refId` object paths, pipeline `<connection>` references, package
  parameters, event-handler executables, and the absence of per-entry
  `PropertyPath` in real package configurations. Project connection managers
  are not resolved: refs that carry `Project.ConnectionManagers[...]` are treated
  as external, and a GUID-only SQL task ref is treated as external when the
  package also exposes that GUID on a project data-flow connection.
  Assembly-qualified task types and legacy `SSIS.Package.3` roots are not
  resolved.
* **The corpus is synthetic.** `valid_package` and `security_issues` use the
  PackageFormatVersion 8 shape SSDT writes, but the corpus is still designed to
  isolate rules rather than to represent every real-world SSIS dialect.
* **One rule needs an option override to demonstrate.** `SSV003` (resource
  limits) cannot be triggered by a committed sample because the default limits
  are intentionally high; it is covered by unit tests.
* **CI runs on Ubuntu only.** The package is pure Python and the code avoids
  platform assumptions, but Windows and macOS are not exercised by CI.
* **No fuzzing, signing, or SBOM.** Release verification is reproducible, but
  this repository does not sign artifacts itself. Publishing to PyPI is a manual
  step (see below) and nothing has been published there yet.
* **Import name shared with another project.** The unrelated PyPI project
  `ssis-validator` also installs a top-level `ssis_validator` package. Installing
  both in one environment overwrites files and breaks at least one of them. Use a
  separate virtual environment (or `pipx`) for each.
* **Static limits, not runtime tuning.** `--max-bytes`, `--max-elements`, and
  `--max-depth` are per-run options; there is no adaptive or streaming mode for
  packages larger than the 20 MiB default.

## Publishing to PyPI

`.github/workflows/publish.yml` runs only when started by hand, and only from
`main`. It builds the artifacts, runs `twine check --strict`, and uploads them
with PyPI trusted publishing, so no API token is stored.

Before the first run:

1. On PyPI, add a pending trusted publisher: project `ssis-package-validator`,
   owner `Vision1224`, repository `ssis-package-validator`, workflow
   `publish.yml`, environment `pypi`.
2. On GitHub, create the `pypi` environment, ideally with a required reviewer
   and limited to the `main` branch.

`ssis-validator` on PyPI belongs to someone else. The distribution name here is
`ssis-package-validator`.

## Definition of done for a release candidate

1. `python3 -m ruff check src tests scripts` passes.
2. `python3 -m pytest -q --cov=ssis_validator --cov-report=term` passes on
   3.9 through 3.13.
3. `python3 scripts/verify_release.py --clean-checkout` passes.
4. `python3 scripts/generate_evidence.py` and `python3 scripts/render_rules_doc.py`
   leave `docs/RULES.md` and `evidence/` unchanged; `sha256sum -c` passes.
5. The CI workflow is green on the exact revision, including the
   `installed-smoke` matrix and the `release-artifacts` job.
6. The revision is tagged `v<version>-rc<N>` and the CI run URL is recorded with
   the release candidate.
