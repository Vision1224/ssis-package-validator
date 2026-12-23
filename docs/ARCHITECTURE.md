# Architecture

## Pipeline

```text
paths ──► discovery ──► safe_xml ──► package model ──► rule engine ──► report ──► CLI
           (engine)     (safe_xml)    (package.py)     (rules/*)      (report.py)
                              │              │
                              ├─ limits ─────┘
                              ├─ DOCTYPE/entity guard
                              └─ reasons → SSV001/002/003/004
```

1. **Discovery** (`engine.discover_packages`) expands files and directories,
   de-duplicates absolute paths, sorts them, and refuses an empty input set.
   Recursion is on by default and can be switched off (`--no-recursive`).
2. **Safe reading** (`safe_xml.parse_file`) reads at most `--max-bytes`, rejects
   `<!DOCTYPE>` and entity declarations before parsing, and only then hands the
   bytes to `xml.etree.ElementTree`. Element count, nesting depth, and text
   length are enforced by a tree builder that stops the parse on violation.
   Every rejection carries a machine reason (`doctype_forbidden`,
   `too_many_elements`, …) that the engine maps to `SSV001`–`SSV003`.
3. **Modelling** (`package.parse_package_*`) walks the XML once and builds
   `SsisPackage`: executables with logical paths, connection managers with their
   scope, variables and parameters, precedence constraints with resolved
   endpoints, configuration entries, and expression records.
4. **Analysis** (`engine.analyze`) runs every registered rule over each parsed
   package, filters by severity and rule selection, and assembles a `Report`.
5. **Rendering** (`report.render_text` / `render_json`) produces the human or
   machine view. Exit codes are computed from the report, never from the
   renderer.

## Module map

| Module | Responsibility |
|--------|----------------|
| `safe_xml.py` | Hardened XML reading and the safety limits |
| `package.py` | `.dtsx` object model, tolerant parsing, scope resolution |
| `redaction.py` | Secret key detection, connection-string masking, SQL credential masking |
| `models.py` | `Severity`, `Location`, `Finding`, `PackageResult`, `Report` |
| `rules/base.py` | `Rule` base class, metadata, registry |
| `rules/parse_rules.py` | Per-file failures as findings (`SSV001`–`SSV004`) |
| `rules/*.py` | One module per rule family |
| `engine.py` | Discovery, orchestration, filtering, exit codes |
| `report.py` | Text and JSON rendering |
| `cli.py` | Argument parsing, output routing, exit codes |

## The object model

Parsing is deliberately *tolerant*: SSIS files exist in many dialects
(`DTS:`-prefixed, default-namespaced, bare elements, endpoints as attributes, as
child elements, or as properties). Everything is matched on local names and
case-insensitively, so one rule implementation handles every dialect that has
been observed.

Logical paths use the SSIS convention `Package\Task` and `Package\Container\Task`.
Connection managers and variables record `scope_path`, the path of the container
that owns them. Resolution then walks the scope chain from the innermost
container outward:

```text
scope_chain("Package\Seq\Task") == ["Package\Seq\Task", "Package\Seq", "Package"]
```

`connections_in_scope()` returns visible managers innermost-first, so a
task-local manager shadows a package-level one with the same name — matching the
runtime. `resolve_variable()` does the same for variables.

## Rules

A rule is a class with metadata and one `check(package)` generator:

```python
@register
class MissingConnectionRule(Rule):
    meta = RuleMeta(
        rule_id="SSV106",
        title="Reference to a missing connection manager",
        severity=Severity.ERROR,
        category="connections",
        description="...",
        remediation="...",
    )

    def check(self, package: SsisPackage) -> Iterator[Finding]:
        for ref in package.connection_references():
            if package.resolve_connection(ref) is None:
                yield self.finding(package, f"...", object_path=ref.owner_path, line=ref.line)
```

Contract:

* `check` is a pure function of the parsed model: no disk, no clock, no network.
* Findings are yielded in a deterministic order; the reporter sorts anyway.
* Rule ids are stable and never reused. `--ignore SSV106` must keep working.

Adding a rule:

1. Pick the next free id in the family.
2. Write the class in the right module, `@register` it.
3. Add a unit test in `tests/test_rules_*.py` that builds a minimal package with
   only that defect (`tests/support.py` provides the builder).
4. Regenerate `docs/RULES.md` with `python3 scripts/render_rules_doc.py`.
5. If the rule should be demonstrable end-to-end, add a sample and update the
   golden table in `tests/test_samples.py`.

The registry rejects duplicate ids at import time, so a copy-paste mistake fails
the test suite rather than silently shadowing a rule.

## Determinism

* Discovery sorts paths.
* Findings sort by `(-severity, rule_id, package, object_path, property, line)`.
* `rules_applied` is sorted.
* `SSIS_VALIDATOR_TIMESTAMP` pins `generated_at` for reproducible evidence.
* `tests/test_samples.py` asserts the per-file rule sets and that two runs of the
  same corpus produce identical reports.

## Error handling

| Situation | Behaviour |
|-----------|-----------|
| File cannot be read | `SSV001` finding, package marked `parse_error` |
| Malformed XML | `SSV001` with line number |
| DOCTYPE / entity | `SSV002` (`XmlSecurityError`) |
| Limit exceeded | `SSV003` (`XmlLimitError`) |
| Root is not a package | `SSV004` |
| Bad CLI input | exit 2, message on stderr |
| Unexpected exception | exit 3, message on stderr, no traceback by default |

One broken file never aborts a directory scan: the remaining packages are still
analysed and reported.
