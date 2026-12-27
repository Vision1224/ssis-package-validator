"""Duplicate identifier checks (SSV3xx)."""

from __future__ import annotations

from typing import Dict, Iterable, List

from ..models import Finding, Severity
from ..package import Executable, SsisPackage
from ..redaction import redact_text
from .base import Rule, RuleMeta, register


@register
class DuplicateExecutableIdRule(Rule):
    meta = RuleMeta(
        rule_id="SSV301",
        title="Duplicate executable identifier",
        severity=Severity.ERROR,
        category="duplicates",
        description=(
            "Executables are identified by a GUID DTSID. Duplicates are created by "
            "copy-pasting XML by hand and break event handlers, logs, and "
            "id-based references, which then bind to the wrong task."
        ),
        remediation="Regenerate the DTSID for the duplicated executable in the designer.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        seen: Dict[str, Executable] = {}
        for executable in package.executables:
            if not executable.dtsid:
                continue
            key = executable.dtsid.strip().lower()
            first = seen.get(key)
            if first is None:
                seen[key] = executable
                continue
            yield self.finding(
                package,
                f"executable DTSID {redact_text(executable.dtsid)} is shared by "
                f"'{redact_text(first.path)}' and '{redact_text(executable.path)}'",
                object_path=executable.path,
                property_name="DTSID",
                line=executable.line,
                evidence=redact_text(executable.dtsid),
            )


@register
class DuplicateExecutableNameRule(Rule):
    meta = RuleMeta(
        rule_id="SSV302",
        title="Duplicate task name in the same container",
        severity=Severity.ERROR,
        category="duplicates",
        description=(
            "Sibling executables must have unique names. SSIS builds logical paths "
            "from the name chain, so duplicates make package configurations, logs, "
            "and parent-package variables resolve to the wrong object."
        ),
        remediation="Rename one of the tasks so every sibling name is unique.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        seen: Dict[tuple, Executable] = {}
        for executable in package.executables:
            if executable.is_package or not executable.name:
                continue
            key = (executable.parent_path.lower(), executable.name)
            first = seen.get(key)
            if first is None:
                seen[key] = executable
                continue
            yield self.finding(
                package,
                f"task name '{redact_text(executable.name)}' is used twice under "
                f"'{redact_text(executable.parent_path)}'",
                object_path=executable.path,
                property_name="ObjectName",
                line=executable.line,
                evidence=f"first declared at line {first.line}",
            )


@register
class CaseCollisionRule(Rule):
    meta = RuleMeta(
        rule_id="SSV306",
        title="Sibling task names differ only by letter case",
        severity=Severity.WARNING,
        category="duplicates",
        description=(
            "SSIS comparisons are frequently case-insensitive (configuration "
            "filters, parent-package variables, log names). Sibling names that "
            "differ only by case resolve unpredictably across operators."
        ),
        remediation="Rename one task so the names differ by more than letter case.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        groups: Dict[tuple, List[Executable]] = {}
        for executable in package.executables:
            if executable.is_package or not executable.name:
                continue
            groups.setdefault((executable.parent_path.lower(), executable.name.lower()), []).append(
                executable
            )
        for executables in groups.values():
            distinct = {executable.name for executable in executables}
            if len(distinct) < 2:
                continue
            names = redact_text(", ".join(sorted(distinct)))
            yield self.finding(
                package,
                f"sibling task names differ only by case: {names}",
                object_path=executables[0].path,
                evidence=names,
            )


@register
class DuplicateVariableRule(Rule):
    meta = RuleMeta(
        rule_id="SSV303",
        title="Duplicate variable in the same scope",
        severity=Severity.ERROR,
        category="duplicates",
        description=(
            "Variable names are unique per (scope, namespace). A duplicate makes "
            "`@[User::Name]` resolve to whichever definition the engine picked, "
            "which is a classic silent-wrong-result bug."
        ),
        remediation="Delete or rename the duplicate variable.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        seen: Dict[tuple, object] = {}
        for variable in package.variables:
            if not variable.name:
                continue
            key = (variable.scope_path.lower(), variable.namespace.lower(), variable.name.lower())
            first = seen.get(key)
            if first is None:
                seen[key] = variable
                continue
            yield self.finding(
                package,
                f"variable '{redact_text(variable.qualified_name)}' is declared more than once "
                f"in scope '{redact_text(variable.scope_path)}'",
                object_path=variable.scope_path,
                property_name="ObjectName",
                line=variable.line,
                evidence=f"first declared at line {getattr(first, 'line', None)}",
            )


@register
class DuplicatePrecedenceIdRule(Rule):
    meta = RuleMeta(
        rule_id="SSV304",
        title="Duplicate precedence constraint identifier",
        severity=Severity.ERROR,
        category="duplicates",
        description=(
            "Precedence constraints carry a DTSID used for annotations and logging. "
            "Duplicate identifiers inside one container make those references "
            "ambiguous."
        ),
        remediation="Delete and recreate the duplicated precedence constraint.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        seen: Dict[tuple, object] = {}
        for constraint in package.constraints:
            if not constraint.dtsid:
                continue
            key = (constraint.container_path.lower(), constraint.dtsid.strip().lower())
            first = seen.get(key)
            if first is None:
                seen[key] = constraint
                continue
            yield self.finding(
                package,
                f"precedence constraint DTSID {redact_text(constraint.dtsid)} is duplicated "
                f"in '{redact_text(constraint.container_path)}'",
                object_path=constraint.container_path,
                property_name="DTSID",
                line=constraint.line,
                evidence=redact_text(constraint.dtsid),
            )


@register
class MissingExecutableIdRule(Rule):
    meta = RuleMeta(
        rule_id="SSV305",
        title="Task has no executable identifier",
        severity=Severity.ERROR,
        category="duplicates",
        description=(
            "Every executable must carry a DTSID. Without one, event handlers, "
            "logging, and id-based references cannot address the task."
        ),
        remediation="Recreate the task in the designer so it receives a DTSID.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for executable in package.tasks:
            if executable.dtsid:
                continue
            yield self.finding(
                package,
                f"task '{redact_text(executable.path)}' has no DTSID",
                object_path=executable.path,
                property_name="DTSID",
                line=executable.line,
                evidence="DTSID absent",
            )
