"""Package-level structure and metadata checks (SSV0xx)."""

from __future__ import annotations

from typing import Iterable, List

from ..models import Finding, Severity
from ..package import KNOWN_EXECUTABLE_TYPES, PACKAGE_EXECUTABLE_TYPES, SsisPackage
from ..redaction import redact_text
from .base import Rule, RuleMeta, register


@register
class PackageTypeRule(Rule):
    meta = RuleMeta(
        rule_id="SSV005",
        title="Package executable type is missing or not Microsoft.Package",
        severity=Severity.ERROR,
        category="structure",
        description=(
            "The root DTS:Executable must declare ExecutableType='Microsoft.Package'. "
            "A different value usually means the file is a task fragment or a "
            "project file rather than a deployable package."
        ),
        remediation=(
            "Open the file in Visual Studio/BIDS and save it as an SSIS package, or "
            "validate the correct file from the SSIS project."
        ),
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        declared = (package.root_executable_type or "").strip()
        if declared.lower() in PACKAGE_EXECUTABLE_TYPES:
            return
        if not declared:
            yield self.finding(
                package,
                "package root element does not declare an ExecutableType",
                object_path=package.name or "Package",
                evidence="ExecutableType attribute absent",
            )
            return
        yield self.finding(
            package,
            f"package root declares ExecutableType '{redact_text(declared)}' instead of 'Microsoft.Package'",
            object_path=package.name or "Package",
            evidence=f"ExecutableType={redact_text(declared)}",
        )


@register
class PackageNameRule(Rule):
    meta = RuleMeta(
        rule_id="SSV006",
        title="Package has no ObjectName",
        severity=Severity.ERROR,
        category="structure",
        description=(
            "An unnamed package cannot be referenced reliably by parent packages, "
            "SQL Agent steps, catalogs, or package configurations."
        ),
        remediation="Set the package Name property before deployment.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        if package.name_declared:
            return
        yield self.finding(
            package,
            "package has no ObjectName attribute or ObjectName property",
            object_path=package.name or "",
            evidence="ObjectName missing",
        )


@register
class PackageWithoutTasksRule(Rule):
    meta = RuleMeta(
        rule_id="SSV007",
        title="Package contains no tasks",
        severity=Severity.WARNING,
        category="structure",
        description=(
            "A package with no executable tasks does nothing at runtime and is "
            "usually the result of an interrupted save or a template placeholder."
        ),
        remediation="Add the intended control flow tasks or remove the unused package.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        if package.tasks:
            return
        yield self.finding(
            package,
            "package contains no task executables",
            object_path=package.name or "",
            evidence="0 task executables",
        )


@register
class UnknownTaskTypeRule(Rule):
    meta = RuleMeta(
        rule_id="SSV008",
        title="Unrecognised task type",
        severity=Severity.INFO,
        category="structure",
        description=(
            "The executable type is not part of the catalog of built-in SSIS tasks "
            "and containers. Third-party components are expected here; the "
            "informational note helps reviewers confirm the dependency exists on "
            "the target server."
        ),
        remediation=(
            "Confirm the referenced custom task or third-party component is "
            "installed on every server that will run the package."
        ),
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        seen: set = set()
        for executable in package.tasks:
            exec_type = (executable.executable_type or "").strip()
            if not exec_type or exec_type.lower() in KNOWN_EXECUTABLE_TYPES:
                continue
            if exec_type.lower() in seen:
                continue
            seen.add(exec_type.lower())
            yield self.finding(
                package,
                f"task '{redact_text(executable.name)}' uses unrecognised type "
                f"'{redact_text(exec_type)}'",
                object_path=executable.path,
                line=executable.line,
                evidence=redact_text(exec_type),
            )


@register
class PackageVersionRule(Rule):
    meta = RuleMeta(
        rule_id="SSV009",
        title="Package version metadata is missing or malformed",
        severity=Severity.WARNING,
        category="structure",
        description=(
            "PackageFormatVersion/VersionMajor/VersionMinor are numeric properties. "
            "Missing or non-numeric values break deployment scripts that compare "
            "versions and may indicate a hand-edited package."
        ),
        remediation="Let the designer populate the version properties and increment VersionBuild on release.",
    )

    _NUMERIC_PROPERTIES = ("PackageFormatVersion", "VersionMajor", "VersionMinor", "VersionBuild")

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        present = {
            name: package.properties[name]
            for name in self._NUMERIC_PROPERTIES
            if name in package.properties and package.properties[name] != ""
        }
        if not present:
            yield self.finding(
                package,
                "package declares no version metadata",
                object_path=package.name or "",
                evidence=", ".join(self._NUMERIC_PROPERTIES) + " all absent",
            )
            return
        bad: List[str] = [
            f"{name}={value!r}"
            for name, value in sorted(present.items())
            if not value.strip().isdigit()
        ]
        if bad:
            yield self.finding(
                package,
                "package version metadata is not numeric",
                object_path=package.name or "",
                evidence=redact_text(", ".join(bad)),
            )
