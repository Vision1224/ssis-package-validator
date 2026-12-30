# ssis-package-validator

Static analysis for SSIS `.dtsx` packages: configuration errors, broken
references, duplicate identifiers, secret exposure, and actionable warnings —
before the package reaches a server.

```bash
python -m pip install "git+https://github.com/Vision1224/ssis-package-validator"
ssis-validate path/to/packages/
```

Python 3.9–3.13 · zero runtime dependencies · MIT · 53 rules · 478 tests

An SSIS package is an XML document that describes a workflow: executables,
connection managers, variables, precedence constraints, and configuration
entries. Almost nothing in that document is checked by a compiler. A task can
point at a connection manager that was renamed last sprint, a precedence
constraint can reference a task that no longer exists, two variables can share
a name in the same scope, and the package still opens in Visual Studio. The
failure arrives at 02:00, in production, as
`The connection "CM_Staging" is not found`.

This tool reads the XML and reports those defects as a reviewable list. It never
executes a package, never opens a database connection, never decrypts a value,
and never writes to the file it inspects.

```text
$ ssis-validate samples/structural_issues.dtsx

ssis-package-validator 1.0.1
scanned 1 package(s) (1 parsed, 0 failed)

FAIL samples/structural_issues.dtsx  (Package)  [1 info, 1 warning, 5 error]
  ERROR   SSV005  Package executable type is missing or not Microsoft.Package
          package root declares ExecutableType 'Microsoft.Pipeline' instead of 'Microsoft.Package'
          at Package
          evidence: ExecutableType=Microsoft.Pipeline
          fix: Open the file in Visual Studio/BIDS and save it as an SSIS package, or validate the correct file from the SSIS project.
  ERROR   SSV102  Duplicate connection manager identifier
          connection manager DTSID {12121212-0000-0000-0000-000000000010} is used by
          'CM_NoProvider' and 'CM_DuplicateId'
          at Package line 14
          evidence: {12121212-0000-0000-0000-000000000010}
          fix: Regenerate the DTSID of the duplicate (designer: delete and recreate the manager).
  ...
  INFO    SSV008  Unrecognised task type
          task 'Third Party Task' uses unrecognised type 'Vendor.SpecialTask'
          at Package\Third Party Task line 20
          fix: Confirm the referenced custom task or third-party component is installed on every server that will run the package.

FAILED: 5 error(s), 1 warning(s), 1 info(s) — exit 1
```

## Install

Supported on Python 3.9 through 3.13. The package is pure Python with zero
runtime dependencies, so it installs into locked-down build agents.

```bash
git clone https://github.com/Vision1224/ssis-package-validator.git
cd ssis-package-validator
python -m pip install .
ssis-validate --version
```

To verify a release candidate from source instead of trusting the wheel, see
[`docs/RELEASE.md`](https://github.com/Vision1224/ssis-package-validator/blob/main/docs/RELEASE.md). The short version:

```bash
python3 -m pip install build jsonschema
python3 scripts/verify_release.py --clean-checkout
```

That builds the wheel and sdist, installs the wheel into a throwaway virtual
environment with `--no-index --no-deps`, and drives the corpus, schema, privacy,
determinism, and XXE checks through the installed console script.

It also runs straight from a checkout, with nothing installed at all:

```bash
PYTHONPATH=src python -m ssis_validator samples/
```

## Use

```bash
ssis-validate packages/                       # scan a tree of packages
ssis-validate one.dtsx other.dtsx             # scan specific files
ssis-validate packages/ --format json --output report.json
ssis-validate packages/ --fail-on warning     # stricter gate for release branches
ssis-validate packages/ --select SSV1*,SSV6*  # only connection and secret rules
ssis-validate packages/ --ignore 'SSV5*'      # switch off advisory rules
ssis-validate packages/ --relative-paths      # portable paths in the report
ssis-validate --list-rules                    # print the catalog
```

| Exit code | Meaning |
|-----------|---------|
| `0` | No findings at or above `--fail-on` (default: `error`) |
| `1` | Findings at or above the threshold |
| `2` | Usage or input error: bad flag, missing path, unknown rule id |
| `3` | Unexpected internal error |

The default threshold is deliberate: a broken reference fails the build, while
an advisory suggestion in `SSV5xx` does not.

## In CI and before commits

GitHub Actions, with findings shown in code scanning (pin `@main` to a commit SHA):

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: Vision1224/ssis-package-validator@main
    with:
      path: packages/
      sarif-file: ssis.sarif
  - uses: github/codeql-action/upload-sarif@v4
    if: always()
    with:
      sarif_file: ssis.sarif
```

[pre-commit](https://pre-commit.com/), in `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/Vision1224/ssis-package-validator
    rev: <commit SHA>
    hooks:
      - id: ssis-validate
```

## What it checks

53 rules in seven families. The full reference, generated from the live
catalog, is in [`docs/RULES.md`](https://github.com/Vision1224/ssis-package-validator/blob/main/docs/RULES.md).

| Family | Examples of what is caught |
|--------|----------------------------|
| `SSV0xx` structure | Not XML, not a package, missing `ObjectName`, empty package, no version metadata |
| `SSV1xx` connections | Duplicate names/ids, missing provider, missing connection string, unused manager, task pointing at a manager that does not exist, shared connection strings |
| `SSV2xx` references | Undefined `@[User::…]`, unknown system variables, missing package parameters, precedence constraint to a ghost task, unreachable tasks, self-links, cycles |
| `SSV3xx` duplicates | Duplicate executable DTSIDs and names, sibling names differing only by case, duplicate variables, duplicate constraint ids, missing DTSID |
| `SSV4xx` configuration | Configuration path pointing at a variable/connection/executable that does not exist, unknown property, empty source, unknown configuration type, `EncryptSensitiveWithPassword` without a password, `UserKey` protection, invalid protection level |
| `SSV5xx` maintainability | Missing descriptions, disabled tasks, logging off, no failure path, empty data flow, no package description, no event handlers |
| `SSV6xx` secrets | Plaintext password in a connection string, secret property not marked `Sensitive`, credential literals in SQL commands, plaintext config writing a secret, SQL authentication instead of integrated security |

Every finding carries a rule id, a severity, the object path, the XML line when
available, redacted evidence, and a remediation sentence.

## JSON report

`--format json` emits a versioned document (`schema_version: "1.0"`) that is
validated against [`schemas/report.schema.json`](https://github.com/Vision1224/ssis-package-validator/blob/main/schemas/report.schema.json) in
the test suite:

```json
{
  "schema_version": "1.0",
  "tool": { "name": "ssis-package-validator", "version": "1.0.1" },
  "generated_at": "2026-01-01T00:00:00Z",
  "options": { "fail_on": "error", "min_severity": "info", "select_rules": null,
               "ignore_rules": [], "recursive": true, "path_base": "." },
  "rules_applied": ["SSV001", "SSV002", "SSV003", "..."],
  "summary": { "packages_scanned": 14, "packages_parsed": 11,
               "packages_failed_to_parse": 3, "findings_total": 60,
               "errors": 32, "warnings": 23, "infos": 5, "exit_code": 1,
               "status": "failed" },
  "packages": [
    {
      "path": "samples/missing_connection_reference.dtsx",
      "package_name": "Missing_Connection_Reference",
      "status": "parsed",
      "stats": { "executables": 3, "connection_managers": 5, "variables": 0,
                 "parameters": 0, "precedence_constraints": 1,
                 "configurations": 0, "expressions": 0 },
      "findings": [
        {
          "rule_id": "SSV106",
          "severity": "error",
          "category": "connections",
          "title": "Reference to a missing connection manager",
          "message": "task 'CM_Orphan_Task' references connection manager 'CM_Ghost' which is not declared",
          "location": { "package": "samples/missing_connection_reference.dtsx",
                        "object_path": "Missing_Connection_Reference\\CM_Orphan_Task",
                        "property": "Connection", "line": 34 },
          "remediation": "Create the missing connection manager, or repoint the task at an existing one.",
          "evidence": "reference=CM_Ghost"
        }
      ]
    }
  ]
}
```

`--relative-paths` renders package paths relative to the working directory, and
`SSIS_VALIDATOR_TIMESTAMP` pins `generated_at`, so a committed report is
byte-identical on any machine. That is how [`evidence/`](https://github.com/Vision1224/ssis-package-validator/blob/main/evidence/SUMMARY.md) is
produced and checked in CI.

## Safety

The parser is hardened, not merely convenient:

* `<!DOCTYPE>` and any entity declaration are rejected outright, so XXE, SSRF
  through external entities, and entity-expansion bombs cannot run. There is no
  `lxml` and no `defusedxml` to configure — the check happens before the standard
  library's resolver is allowed to see the document.
* Size, element count, nesting depth, and text length are bounded
  (`--max-bytes`, `--max-elements`, `--max-depth`).
* Findings never reproduce secret material. Connection strings are masked,
  credential literals in SQL are masked, and a test asserts that the committed
  sample corpus never leaks its own fake passwords into a report.
* No network access, no subprocesses, no database drivers, no writes to input
  files, no decryption of `EncryptedPackage` blobs.

Write-ups: [`docs/SECURITY.md`](https://github.com/Vision1224/ssis-package-validator/blob/main/docs/SECURITY.md).

## Evidence

Everything below is reproducible from a clean checkout after installing the
development tools:

```bash
python3 -m pip install -e ".[dev]"
```

```bash
python3 -m pytest -q                                   # 478 passed, 95% coverage
python3 scripts/verify_release.py --clean-checkout     # installed-wheel release proof
python3 scripts/generate_evidence.py                   # rebuilds evidence/
python3 scripts/render_rules_doc.py                    # rebuilds docs/RULES.md
```

[`evidence/SUMMARY.md`](https://github.com/Vision1224/ssis-package-validator/blob/main/evidence/SUMMARY.md) records the corpus run: 14
synthetic packages, 11 parsed, 3 deliberately unparsable, 60 findings across 52
of the 53 rules. [`evidence/samples-report.json`](https://github.com/Vision1224/ssis-package-validator/blob/main/evidence/samples-report.json)
is the machine-readable result; `tests/test_samples.py` asserts the exact rule
set per sample, so those numbers are a golden expectation rather than a
snapshot.

The synthetic corpus in [`samples/`](https://github.com/Vision1224/ssis-package-validator/tree/main/samples) is the acceptance fixture: one
file per concern, each with a documented expected finding set. Reports are
reproducible: pin `SSIS_VALIDATOR_TIMESTAMP`, pass `--relative-paths`, and two
runs are byte-identical. The host directory is never written into the report.

## Release readiness

Supported versions, artifact contents, the full verification procedure, and the
release checklist are in [`docs/RELEASE.md`](https://github.com/Vision1224/ssis-package-validator/blob/main/docs/RELEASE.md). In short: the
wheel contains only the package, installs with `--no-index --no-deps`, and
`scripts/verify_release.py --clean-checkout` proves the installed console script
against the synthetic corpus before a revision is tagged.

## Design notes

* **Tolerant where SSIS is tolerant, strict where it is not.** Elements are
  matched on local names, so `DTS:`-prefixed, default-namespaced, or bare
  `Executable` roots all parse. A document whose root is not a package is
  reported as `SSV004` instead of crashing.
* **The SSDT save shape is understood.** Connection strings are read from the
  nested `DTS:ObjectData` provider element, Execute SQL state from
  `SQLTask:SqlTaskData` attributes, Data Flow connection use from nested
  `<connection>` elements, and object paths from `DTS:refId`. The older
  `DTS:Property` form still parses.
* **Scope resolution mirrors the runtime.** A task-local connection manager
  shadows a package-level one; variables resolve innermost scope first.
* **Rules are pure functions of the parsed model.** No rule reads the disk, so
  findings are deterministic and ordered.
* **Determinism is a feature.** Findings sort by severity, rule id, package,
  object path, and line; reports pin their timestamp on request.

[`docs/ARCHITECTURE.md`](https://github.com/Vision1224/ssis-package-validator/blob/main/docs/ARCHITECTURE.md) covers the pipeline and how to
add a rule.

## Honest limitations

The release-specific boundaries are listed in full in
[`docs/RELEASE.md`](https://github.com/Vision1224/ssis-package-validator/blob/main/docs/RELEASE.md). The main ones:

* The parser is a *tolerant reader*, not a full SSIS schema implementation:
  it extracts the object model the rules need, and ignores designer-only XML.
* Expressions are scanned for `@[Namespace::Name]` references, not parsed as an
  expression tree, so a computed name is not resolved.
* `Project.params` / `.ispac` projects are not read; `$Project` parameters are
  reported as `info` (`SSV208`) rather than validated.
* Protection-level findings describe configuration state; the tool does not
  attempt to prove that a blob is decryptable.
* Credential detection is pattern based. It covers connection-string credential
  keys, `PASSWORD`/`OLD_PASSWORD`/`pwd`/`SECRET` assignments, `IDENTIFIED BY`,
  `sp_addlogin`, `sp_password`, `sp_addlinkedsrvlogin`, `sp_setapprole`,
  `xp_cmdshell` command text that passes a password flag to `sqlcmd`/`bcp`/`osql`,
  and `AccessKey`/`AccountKey`. It can miss obfuscated, dynamically assembled,
  or less common forms; it is not a SQL parser.
* Line numbers come from `expat` and are best-effort, not a full XML source map.
* The committed corpus is synthetic; `valid_package` and `security_issues` use
  the PackageFormatVersion 8 shape SSDT writes, but the corpus still isolates
  rules rather than claiming to cover every real-world SSIS dialect.
* CI exercises Ubuntu only. The code is pure Python, but Windows and macOS are
  not part of the verified matrix.

## Development

```bash
python3 -m pytest -q --cov=ssis_validator --cov-report=term   # tests + coverage
python3 -m ruff check src tests scripts                       # lint
python3 scripts/verify_release.py --clean-checkout             # installed-wheel proof
python3 scripts/generate_evidence.py                          # refresh evidence
python3 scripts/render_rules_doc.py                           # refresh rule docs
```

Repository layout:

```text
src/ssis_validator/        package (parser, rules, engine, report, CLI)
  safe_xml.py              hardened XML reader
  package.py               .dtsx object model and tolerant parser
  redaction.py             secret detection and masking
  rules/                   one module per rule family
tests/                     478 tests (unit, CLI, schema, golden samples, release)
samples/                   14 synthetic packages, one concern each
schemas/                   JSON Schema for the report
docs/                      rules, architecture, security, CI, acceptance, release
scripts/                   evidence, docs, and release verifiers
evidence/                  committed results of the generators
```

## License

MIT. See [`LICENSE`](https://github.com/Vision1224/ssis-package-validator/blob/main/LICENSE).
