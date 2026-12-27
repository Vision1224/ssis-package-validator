"""Core data types shared by the parser, rules, and reporters."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence

REPORT_SCHEMA_VERSION = "1.0"


class Severity(str, enum.Enum):
    """Finding severity. Ordering matters for thresholds."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"

    @property
    def rank(self) -> int:
        return {"info": 1, "warning": 2, "error": 3}[self.value]

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls(str(value).strip().lower())
        except ValueError as exc:  # pragma: no cover - defensive
            raise ValueError(f"unknown severity: {value!r}") from exc

    @classmethod
    def names(cls) -> List[str]:
        return [member.value for member in cls]


@dataclass(frozen=True)
class Location:
    """Where a finding was observed inside a package."""

    package: str
    object_path: str = ""
    property: Optional[str] = None
    line: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"package": self.package, "object_path": self.object_path}
        if self.property is not None:
            payload["property"] = self.property
        if self.line is not None:
            payload["line"] = self.line
        return payload

    def __str__(self) -> str:
        parts = [self.package]
        if self.object_path:
            parts.append(self.object_path)
        if self.property:
            parts.append(f"[{self.property}]")
        if self.line:
            parts.append(f"line {self.line}")
        return " ".join(parts)


@dataclass(frozen=True)
class Finding:
    """A single diagnostic produced by a rule."""

    rule_id: str
    severity: Severity
    category: str
    title: str
    message: str
    location: Location
    remediation: str = ""
    evidence: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "category": self.category,
            "title": self.title,
            "message": self.message,
            "location": self.location.to_dict(),
            "remediation": self.remediation,
        }
        if self.evidence is not None:
            payload["evidence"] = self.evidence
        return payload

    def sort_key(self) -> tuple:
        return (
            -self.severity.rank,
            self.rule_id,
            self.location.package,
            self.location.object_path,
            self.location.property or "",
            self.location.line or 0,
        )


@dataclass
class PackageStats:
    """Counts collected while parsing a package; used in reports."""

    executables: int = 0
    connection_managers: int = 0
    variables: int = 0
    parameters: int = 0
    precedence_constraints: int = 0
    configurations: int = 0
    expressions: int = 0

    def to_dict(self) -> Dict[str, int]:
        return {
            "executables": self.executables,
            "connection_managers": self.connection_managers,
            "variables": self.variables,
            "parameters": self.parameters,
            "precedence_constraints": self.precedence_constraints,
            "configurations": self.configurations,
            "expressions": self.expressions,
        }


@dataclass
class PackageResult:
    """Per-package analysis outcome."""

    path: str
    package_name: Optional[str] = None
    status: str = "parsed"  # "parsed" | "parse_error"
    stats: PackageStats = field(default_factory=PackageStats)
    findings: List[Finding] = field(default_factory=list)
    parse_error: Optional[str] = None

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def sorted_findings(self) -> List[Finding]:
        return sorted(self.findings, key=lambda item: item.sort_key())

    def counts(self) -> Dict[str, int]:
        counts = {name: 0 for name in Severity.names()}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "path": self.path,
            "package_name": self.package_name,
            "status": self.status,
            "stats": self.stats.to_dict(),
            "findings": [finding.to_dict() for finding in self.sorted_findings()],
        }
        if self.parse_error is not None:
            payload["parse_error"] = self.parse_error
        return payload


@dataclass
class Report:
    """The complete result of one validator run."""

    packages: List[PackageResult] = field(default_factory=list)
    tool_version: str = ""
    generated_at: str = ""
    options: Dict[str, Any] = field(default_factory=dict)
    rules_applied: List[str] = field(default_factory=list)
    exit_code: int = 0
    status: str = "passed"

    def all_findings(self) -> Iterable[Finding]:
        for package in self.packages:
            yield from package.sorted_findings()

    def severity_counts(self) -> Dict[str, int]:
        counts = {name: 0 for name in Severity.names()}
        for finding in self.all_findings():
            counts[finding.severity.value] += 1
        return counts

    def summary(self) -> Dict[str, Any]:
        counts = self.severity_counts()
        parsed = sum(1 for package in self.packages if package.status == "parsed")
        failed = sum(1 for package in self.packages if package.status == "parse_error")
        with_findings = sum(1 for package in self.packages if package.findings)
        return {
            "packages_scanned": len(self.packages),
            "packages_parsed": parsed,
            "packages_failed_to_parse": failed,
            "packages_with_findings": with_findings,
            "findings_total": sum(counts.values()),
            "errors": counts[Severity.ERROR.value],
            "warnings": counts[Severity.WARNING.value],
            "infos": counts[Severity.INFO.value],
            "severity_counts": counts,
            "exit_code": self.exit_code,
            "status": self.status,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": REPORT_SCHEMA_VERSION,
            "tool": {"name": "ssis-package-validator", "version": self.tool_version},
            "generated_at": self.generated_at,
            "options": self.options,
            "rules_applied": list(self.rules_applied),
            "summary": self.summary(),
            "packages": [package.to_dict() for package in self.packages],
        }


def count_severities(findings: Sequence[Finding]) -> Dict[str, int]:
    counts = {name: 0 for name in Severity.names()}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts
