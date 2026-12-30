"""Render reports as JSON (machine readable) or text (human readable)."""

from __future__ import annotations

import json
from typing import List

from . import TOOL_NAME
from .models import Report, Severity
from .redaction import printable
from .sarif import render_sarif

_COLORS = {
    Severity.ERROR: "\033[31m",
    Severity.WARNING: "\033[33m",
    Severity.INFO: "\033[36m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_GREEN = "\033[32m"


def render_json(report: Report, *, indent: int = 2) -> str:
    """Stable JSON rendering (key order is defined by the models)."""

    return json.dumps(report.to_dict(), indent=indent, ensure_ascii=False) + "\n"


def _paint(text: str, color: str, *, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{color}{text}{_RESET}"


def render_text(
    report: Report,
    *,
    color: bool = False,
    show_remediation: bool = True,
    quiet: bool = False,
) -> str:
    lines: List[str] = []
    summary = report.summary()

    lines.append(_paint(f"{TOOL_NAME} {report.tool_version}", _BOLD, enabled=color))
    lines.append(
        f"scanned {summary['packages_scanned']} package(s) "
        f"({summary['packages_parsed']} parsed, {summary['packages_failed_to_parse']} failed)"
    )

    for package in report.packages:
        findings = package.sorted_findings()
        header = printable(package.path)
        if package.package_name and package.package_name != package.path:
            header += f"  ({printable(package.package_name)})"
        lines.append("")
        if not findings and package.status == "parse_error":
            lines.append(_paint(f"FAIL {header}  [not parsed]", _BOLD, enabled=color))
            continue
        if not findings:
            lines.append(_paint(f"OK   {header}", _GREEN, enabled=color))
            continue
        counts = package.counts()
        badge = ", ".join(
            f"{count} {name}" for name, count in counts.items() if count
        )
        lines.append(_paint(f"FAIL {header}  [{badge}]", _BOLD, enabled=color))
        if quiet:
            continue
        for finding in findings:
            label = finding.severity.value.upper().ljust(7)
            painted = _paint(label, _COLORS[finding.severity], enabled=color)
            lines.append(f"  {painted} {finding.rule_id}  {printable(finding.title)}")
            lines.append(f"          {printable(finding.message)}")
            location = finding.location
            where = printable(location.object_path) or "(package root)"
            suffix = f" line {location.line}" if location.line else ""
            lines.append(
                _paint(f"          at {where}{suffix}", _DIM, enabled=color)
            )
            if finding.evidence:
                lines.append(_paint(f"          evidence: {printable(finding.evidence)}", _DIM, enabled=color))
            if show_remediation and finding.remediation:
                lines.append(f"          fix: {printable(finding.remediation)}")

    status = "PASSED" if report.exit_code == 0 else "FAILED"
    status_color = _GREEN if report.exit_code == 0 else "\033[31m"
    lines.append("")
    lines.append(
        _paint(
            f"{status}: {summary['errors']} error(s), {summary['warnings']} warning(s), "
            f"{summary['infos']} info(s) — exit {report.exit_code}",
            status_color,
            enabled=color,
        )
    )
    return "\n".join(lines) + "\n"


def render(
    report: Report,
    *,
    fmt: str = "text",
    color: bool = False,
    show_remediation: bool = True,
    quiet: bool = False,
    indent: int = 2,
) -> str:
    if fmt == "json":
        return render_json(report, indent=indent)
    if fmt == "sarif":
        return render_sarif(report, indent=indent)
    return render_text(
        report, color=color, show_remediation=show_remediation, quiet=quiet
    )
