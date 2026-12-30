"""Analysis orchestration: discover packages, run rules, build the report."""

from __future__ import annotations

import errno
import os
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import FrozenSet, List, Optional, Sequence

from . import __version__
from .errors import InputError, PackageParseError
from .models import (
    Finding,
    Location,
    PackageResult,
    Report,
    Severity,
    count_severities,
)
from .package import parse_package_file
from .rules import all_rules, load_builtin_rules
from .rules.parse_rules import PARSE_RULE_BY_REASON, PARSE_RULES
from .safe_xml import SafeXmlLimits

PACKAGE_SUFFIX = ".dtsx"
TIMESTAMP_ENV = "SSIS_VALIDATOR_TIMESTAMP"


@dataclass
class AnalysisOptions:
    fail_on: Optional[Severity] = Severity.ERROR
    min_severity: Severity = Severity.INFO
    select_rules: Optional[FrozenSet[str]] = None
    ignore_rules: FrozenSet[str] = frozenset()
    limits: SafeXmlLimits = field(default_factory=SafeXmlLimits)
    recursive: bool = True
    # When set, package paths in the report are rendered relative to this
    # directory, which keeps committed or diffed reports machine-independent.
    path_base: Optional[str] = None

    def rule_ids(self) -> List[str]:
        load_builtin_rules()
        available = {rule.meta.rule_id for rule in all_rules()} | set(PARSE_RULES)
        selected = set(self.select_rules) if self.select_rules is not None else available
        return sorted(selected & available - set(self.ignore_rules))

    def options_payload(self) -> dict:
        return {
            "fail_on": self.fail_on.value if self.fail_on else "none",
            "min_severity": self.min_severity.value,
            "select_rules": sorted(self.select_rules) if self.select_rules is not None else None,
            "ignore_rules": sorted(self.ignore_rules),
            "recursive": self.recursive,
            # Record only that relative rendering happened, never the host
            # directory: reports must be safe to attach without leaking paths.
            "path_base": "." if self.path_base is not None else None,
        }


def discover_packages(paths: Sequence[str], *, recursive: bool = True) -> List[str]:
    """Expand files/directories into a deterministic list of package paths."""

    if not paths:
        raise InputError("no input paths were provided")

    discovered: List[str] = []
    seen: set = set()
    for raw in paths:
        path = os.fspath(raw)
        if os.path.isdir(path):
            matches = _find_in_directory(path, recursive=recursive)
            if not matches:
                raise InputError(f"no {PACKAGE_SUFFIX} files found under '{path}'")
            for match in matches:
                _append(discovered, seen, match)
            continue
        if os.path.isfile(path):
            _append(discovered, seen, path)
            continue
        raise InputError(f"input path does not exist: '{path}'")

    discovered.sort(key=lambda item: (item.lower(), item))
    return discovered


def _find_in_directory(root: str, *, recursive: bool) -> List[str]:
    """Every package under *root*, matching the extension in any letter case.

    Anything that cannot be read raises: skipping it would let a run pass
    without having checked it. The directory name is literal, not a pattern.
    """

    def unreadable(error: OSError) -> None:
        where = _printable(str(error.filename))
        raise InputError(f"cannot read directory '{where}': {error.strerror}")

    matches: List[str] = []
    visited = {os.path.realpath(root)}
    for current, directories, files in os.walk(root, onerror=unreadable, followlinks=True):
        for name in files:
            candidate = os.path.join(current, name)
            is_package = name.lower().endswith(PACKAGE_SUFFIX)
            try:
                # os.walk lists a link it cannot follow as a file, whatever it points to.
                os.stat(candidate)
            except OSError as error:
                # Too many levels of links (ELOOP) may still lead to a real folder.
                if is_package or error.errno != errno.ENOENT:
                    where = _printable(candidate)
                    raise InputError(f"cannot read '{where}': {error.strerror}") from None
                continue
            if is_package:
                if not os.path.isfile(candidate):
                    raise InputError(f"cannot read package: '{_printable(candidate)}'")
                matches.append(candidate)
        if not recursive:
            break
        # Enter each real directory once so that link loops end.
        keep = []
        for name in sorted(directories, key=lambda d: (os.path.islink(os.path.join(current, d)), d)):
            real = os.path.realpath(os.path.join(current, name))
            if real not in visited:
                visited.add(real)
                keep.append(name)
        directories[:] = keep
    return sorted(matches, key=lambda item: (item.lower(), item))


def _printable(text: str) -> str:
    """A file name safe to print: control characters are shown as escapes."""

    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text
    )


def _append(discovered: List[str], seen: set, path: str) -> None:
    key = os.path.normcase(os.path.abspath(path))
    if key in seen:
        return
    seen.add(key)
    discovered.append(path)


def display_path(path: str, base: Optional[str]) -> str:
    """Render *path* relative to *base* with forward slashes, for portable reports."""

    if not base:
        return path
    try:
        relative = os.path.relpath(os.path.abspath(path), os.path.abspath(base))
    except ValueError:  # different drives on Windows
        return path
    return relative.replace(os.sep, "/")


def _timestamp() -> str:
    override = os.environ.get(TIMESTAMP_ENV)
    if override:
        return override
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _relocate_findings(result: PackageResult, raw_path: str, shown: str) -> PackageResult:
    """Point findings at the display path so reports stay machine-independent."""

    if not shown or shown == raw_path or not result.findings:
        return result
    result.findings = [
        finding
        if finding.location.package == shown
        else replace(finding, location=replace(finding.location, package=shown))
        for finding in result.findings
    ]
    return result


def _finding_from_parse_error(path: str, exc: PackageParseError) -> Finding:
    rule_id = PARSE_RULE_BY_REASON.get(exc.reason, "SSV001")
    meta = PARSE_RULES[rule_id]
    evidence_parts = [f"reason={exc.reason}"]
    if exc.line is not None:
        evidence_parts.append(f"line={exc.line}")
    return Finding(
        rule_id=meta.rule_id,
        severity=meta.severity,
        category=meta.category,
        title=meta.title,
        message=exc.message,
        location=Location(package=path, object_path="", line=exc.line),
        remediation=meta.remediation,
        evidence="; ".join(evidence_parts),
    )


def _passes_filter(finding: Finding, options: AnalysisOptions, rule_ids: set) -> bool:
    if finding.rule_id not in rule_ids:
        return False
    return finding.severity.rank >= options.min_severity.rank


def analyze_file(path: str, options: AnalysisOptions, rule_ids: Optional[set] = None) -> PackageResult:
    """Analyze one package file. Parse failures become findings, never exceptions."""

    rule_ids = rule_ids if rule_ids is not None else set(options.rule_ids())
    shown = display_path(path, options.path_base)
    try:
        package = parse_package_file(path, limits=options.limits)
    except PackageParseError as exc:
        finding = _finding_from_parse_error(shown, exc)
        result = PackageResult(path=shown, package_name=None, status="parse_error", parse_error=exc.message)
        # --select narrows what is checked, but a file that cannot be parsed was
        # not checked at all. Only an explicit --ignore silences that finding.
        if finding.rule_id not in options.ignore_rules:
            result.add(finding)
        return _relocate_findings(result, path, shown)

    result = PackageResult(
        path=shown,
        package_name=package.name,
        status="parsed",
        stats=package.stats,
    )
    load_builtin_rules()
    for rule in all_rules():
        if rule.meta.rule_id not in rule_ids:
            continue
        for finding in rule.check(package):
            if _passes_filter(finding, options, rule_ids):
                result.add(finding)
    return _relocate_findings(result, path, shown)


def analyze(paths: Sequence[str], options: Optional[AnalysisOptions] = None) -> Report:
    """Run the validator over *paths* and return a complete :class:`Report`."""

    load_builtin_rules()
    options = options or AnalysisOptions()
    rule_ids = set(options.rule_ids())
    packages = discover_packages(paths, recursive=options.recursive)

    report = Report(
        tool_version=__version__,
        generated_at=_timestamp(),
        options=options.options_payload(),
        rules_applied=sorted(rule_ids),
    )
    for path in packages:
        report.packages.append(analyze_file(path, options, rule_ids))

    counts = count_severities(list(report.all_findings()))
    if options.fail_on is None:
        report.exit_code = 0
    else:
        failing = sum(
            count
            for severity, count in counts.items()
            if Severity.parse(severity).rank >= options.fail_on.rank
        )
        report.exit_code = 1 if failing else 0
    report.status = "failed" if report.exit_code else "passed"
    return report


def render_rule_catalog() -> str:
    """Human-readable rule catalog for ``--list-rules``."""

    load_builtin_rules()
    from .rules import rule_metadata

    lines: List[str] = []
    current_category = None
    for meta in sorted(rule_metadata(), key=lambda item: item.rule_id):
        if meta.category != current_category:
            current_category = meta.category
            lines.append("")
            lines.append(f"[{current_category}]")
        lines.append(f"  {meta.rule_id:<7} {meta.severity.value:<8} {meta.title}")
    return "\n".join(lines).lstrip("\n")
