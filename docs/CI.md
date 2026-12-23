# CI integration

The tool is designed to be the cheapest possible gate: one command, deterministic
output, exit code 1 on real defects, no services to start.

## GitHub Actions

`.github/workflows/ci.yml` in this repository does five things:

1. `lint` — `ruff check src tests scripts`
2. `test` — installs the package (so the console script is exercised) and runs
   `pytest` with coverage on Python 3.9 through 3.13
3. `installed-smoke` — installs the package and runs `ssis-validate` on 3.9,
   3.10, and 3.13: version, clean sample, corpus exit code, module entry point,
   and the XXE refusal
4. `validate-samples` — validates the corpus, checks that two pinned runs are
   byte-identical, scans the report for secrets and absolute paths, verifies
   `evidence/SHA256SUMS`, and fails if `docs/RULES.md` or `evidence/` drift
5. `release-artifacts` — runs `scripts/verify_release.py --clean-checkout`,
   which builds the wheel and sdist from `git archive HEAD`, installs the wheel
   with `--no-index --no-deps`, and uploads the artifacts plus a JSON
   verification summary

`installed-smoke` and `release-artifacts` are the interesting ones for
consumers: they prove what a user installs, not what the checkout imports.

```yaml
- name: Validate SSIS packages
  run: |
    pip install .
    ssis-validate packages/ --format json --output ssis-report.json
  continue-on-error: false
```

A failing step is the point of the exercise: the build stops before the package
is deployed.

## Consuming the report

```yaml
- name: Validate SSIS packages
  run: ssis-validate packages/ --format json --output ssis-report.json
  continue-on-error: true
  id: ssis

- name: Publish summary
  if: always()
  run: |
    python - <<'PY'
    import json, os
    report = json.load(open("ssis-report.json"))
    summary = report["summary"]
    print(f"### SSIS validation: {summary['errors']} error(s), "
          f"{summary['warnings']} warning(s)")
    for package in report["packages"]:
        for finding in package["findings"]:
            print(f"- `{finding['rule_id']}` {finding['message']}")
    PY
```

The JSON is versioned (`schema_version: "1.0"`), validated by
`schemas/report.schema.json`, and safe to store as a build artifact.

## Committed reports stay portable

If a report is checked in (as this repository does under `evidence/`), use both
knobs so CI can regenerate it and diff:

```bash
SSIS_VALIDATOR_TIMESTAMP=2000-01-01T00:00:00Z ssis-validate packages/ \
  --format json --relative-paths --output evidence/report.json
git diff --exit-code -- evidence/report.json
```

Without `--relative-paths` the report contains absolute paths and every machine
produces a different file. The report also records `path_base` symbolically
(`"."` or `null`), so even a library caller that passes an absolute base cannot
leak the host directory.

## Thresholds per environment

| Environment | Command | Rationale |
|-------------|---------|-----------|
| Pull request | `ssis-validate packages/` | Default: block on `error` only |
| Nightly | `ssis-validate packages/ --fail-on warning` | Catch drift while it is still cheap |
| Release branch | `ssis-validate packages/ --fail-on warning --select SSV1*,SSV2*,SSV6*` | Blockers and secrets |
| Legacy package being retired | `ssis-validate packages/ --fail-on none --ignore 'SSV5*'` | Report only, no gate |

## Azure DevOps

```yaml
- task: UsePythonVersion@0
  inputs:
    versionSpec: '3.12'
- script: |
    python -m pip install .
    ssis-validate "$(Build.SourcesDirectory)/packages" --format json --output "$(Build.ArtifactStagingDirectory)/ssis-report.json"
  displayName: Validate SSIS packages
- task: PublishBuildArtifacts@1
  condition: always()
  inputs:
    PathtoPublish: '$(Build.ArtifactStagingDirectory)/ssis-report.json'
    ArtifactName: ssis-report
```

## Suppression policy

Suppressions belong in the pipeline, not in the packages:

```bash
ssis-validate packages/ --ignore SSV507            # this repo has no event handlers yet
ssis-validate packages/ --ignore 'SSV5*'           # advisory rules are not adopted yet
```

Keep the list short, keep it in review-visible configuration, and delete entries
as the packages improve. `rules_applied` in the report shows exactly which rules
were allowed to speak, so an audit can tell "clean" from "silenced".

## Pre-commit

```yaml
repos:
  - repo: local
    hooks:
      - id: ssis-validate
        name: SSIS package validation
        entry: ssis-validate
        language: system
        files: '\.dtsx$'
```

This runs the tool against the staged file list; a package that references a
deleted connection manager cannot be committed.
