#!/usr/bin/env python3
"""Regenerate docs/RULES.md from the live rule catalog.

Run from the repository root:

    python3 scripts/render_rules_doc.py

The documentation is derived from the registered rules so the catalog and the
reference page can never disagree.
"""

from __future__ import annotations

import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))

from ssis_validator.rules import load_builtin_rules, rule_metadata  # noqa: E402

HEADER = """# Rule reference

Every finding carries a stable identifier of the form `SSV<number>`. The
numbering is grouped by concern and is never reused, so a suppression written
into a pipeline today keeps its meaning when new rules appear.

| Range   | Concern                                                        |
|---------|----------------------------------------------------------------|
| `SSV0xx` | File level: XML safety, package structure, version metadata    |
| `SSV1xx` | Connection managers: duplicates, incomplete, unused, dangling  |
| `SSV2xx` | References: variables, parameters, precedence, reachability    |
| `SSV3xx` | Duplicate identifiers: executables, variables, constraints     |
| `SSV4xx` | Configuration entries and package protection level             |
| `SSV5xx` | Maintainability and operational readiness warnings (advisory)  |
| `SSV6xx` | Secret exposure and authentication hygiene                     |

Severity drives the exit code. `error` findings fail the run by default;
`warning` and `info` findings do not, unless you ask for them with
`--fail-on warning` or `--fail-on info`.

* `error` - the package will fail at run time, or is unsafe to ship.
* `warning` - the package will cost somebody time, or is fragile.
* `info` - look once; it may be intentional.

"""

CATEGORY_ORDER = [
    ("structure", "File and package structure"),
    ("connections", "Connection managers"),
    ("references", "Reference integrity"),
    ("duplicates", "Duplicate identifiers"),
    ("configuration", "Configuration and protection"),
    ("security", "Secrets and authentication"),
    ("best-practices", "Maintainability"),
]

FOOTER = """## Suppressing a rule

Suppression is a property of the run, not of the file: a `.dtsx` has no comment
channel that a validator can trust, so the tool never rewrites packages.

```bash
ssis-validate packages/ --ignore SSV507        # switch off one rule
ssis-validate packages/ --ignore 'SSV5*'       # switch off a family
ssis-validate packages/ --select SSV1*,SSV6*   # run only connection and secret rules
```

The report records what actually ran in `rules_applied`, so a reviewer can see
which checks produced the verdict.
"""


def render() -> str:
    load_builtin_rules()
    metas = rule_metadata()
    lines = [HEADER]
    for category, title in CATEGORY_ORDER:
        group = [meta for meta in metas if meta.category == category]
        lines.append(f"## {title}\n")
        lines.append("| Rule | Severity | Detects | Remediation |")
        lines.append("|------|----------|---------|-------------|")
        for meta in group:
            detect = f"**{meta.title}.** {meta.description}".replace("|", "\\|")
            fix = meta.remediation.replace("|", "\\|")
            lines.append(f"| `{meta.rule_id}` | {meta.severity.value} | {detect} | {fix} |")
        lines.append("")
    lines.append(FOOTER)
    return "\n".join(lines)


def main() -> int:
    target = os.path.join(REPO_ROOT, "docs", "RULES.md")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render())
    print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
