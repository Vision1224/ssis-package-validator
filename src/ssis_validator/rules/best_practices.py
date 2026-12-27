"""Actionable maintainability warnings (SSV5xx)."""

from __future__ import annotations

from typing import Iterable, Set

from ..models import Finding, Severity
from ..package import SsisPackage
from ..redaction import redact_text
from .base import Rule, RuleMeta, register


@register
class TaskDescriptionRule(Rule):
    meta = RuleMeta(
        rule_id="SSV501",
        title="Task has no description",
        severity=Severity.WARNING,
        category="best-practices",
        description=(
            "The description is what SSIS shows in logs and in the package explorer. "
            "Undescribed tasks make incident triage slower and hide intent from "
            "reviewers."
        ),
        remediation="Add a one-line description that states what the task does and why.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for executable in package.tasks:
            if executable.description.strip():
                continue
            yield self.finding(
                package,
                f"task '{redact_text(executable.name)}' has no description",
                object_path=executable.path,
                property_name="Description",
                line=executable.line,
                evidence=redact_text(executable.short_type) or "task",
            )


@register
class DisabledTaskRule(Rule):
    meta = RuleMeta(
        rule_id="SSV502",
        title="Task is disabled",
        severity=Severity.WARNING,
        category="best-practices",
        description=(
            "A disabled task is skipped at runtime. Disabled tasks left in production "
            "packages hide removed functionality and confuse impact analysis."
        ),
        remediation="Re-enable the task or delete it after confirming nothing depends on it.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for executable in package.tasks:
            if not executable.disabled:
                continue
            yield self.finding(
                package,
                f"task '{redact_text(executable.name)}' is disabled",
                object_path=executable.path,
                property_name="Disabled",
                line=executable.line,
                evidence="Disabled=1",
            )


@register
class LoggingRule(Rule):
    meta = RuleMeta(
        rule_id="SSV503",
        title="Package logging is not enabled",
        severity=Severity.WARNING,
        category="best-practices",
        description=(
            "Without logging the package produces no durable record of task outcome, "
            "row counts, or errors. Operations cannot investigate a failed nightly "
            "load after the fact."
        ),
        remediation="Enable SSIS logging with at least OnError and OnTaskFailed events.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        if package.has_logging_options:
            return
        yield self.finding(
            package,
            "package has no logging options enabled",
            object_path=package.name or "",
            property_name="LoggingMode",
            evidence="LoggingMode absent or 0",
        )


@register
class ErrorPathRule(Rule):
    meta = RuleMeta(
        rule_id="SSV504",
        title="Task has no failure path",
        severity=Severity.WARNING,
        category="best-practices",
        description=(
            "A task with no outgoing Failure/Completion constraint and "
            "FailPackageOnFailure not set lets the package continue after a failure, "
            "which can commit partial results."
        ),
        remediation="Add an error-handling constraint or set FailPackageOnFailure=True.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        outgoing: Set[str] = {
            constraint.from_path.lower()
            for constraint in package.constraints
            if constraint.from_path
        }
        for executable in package.tasks:
            if executable.fail_package_on_failure:
                continue
            if executable.path.lower() in outgoing:
                continue
            yield self.finding(
                package,
                f"task '{redact_text(executable.name)}' has no failure path and does not fail the package",
                object_path=executable.path,
                property_name="FailPackageOnFailure",
                line=executable.line,
                evidence=redact_text(executable.short_type) or "task",
            )


@register
class EmptyDataFlowRule(Rule):
    meta = RuleMeta(
        rule_id="SSV505",
        title="Data Flow task has no components",
        severity=Severity.WARNING,
        category="best-practices",
        description=(
            "A Data Flow task without sources, transformations, or destinations "
            "validates but moves no data. It is usually a placeholder left behind "
            "during development."
        ),
        remediation="Add the intended source/destination components or remove the empty Data Flow.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for executable in package.tasks:
            if not executable.is_data_flow:
                continue
            count = executable.pipeline_component_count or 0
            if count > 0:
                continue
            yield self.finding(
                package,
                f"data flow task '{redact_text(executable.name)}' contains no pipeline components",
                object_path=executable.path,
                line=executable.line,
                evidence=f"components={count}",
            )


@register
class PackageDescriptionRule(Rule):
    meta = RuleMeta(
        rule_id="SSV506",
        title="Package has no description",
        severity=Severity.INFO,
        category="best-practices",
        description=(
            "The package description is surfaced by the SSIS catalog and by SQL "
            "Agent. It is the cheapest form of operational documentation."
        ),
        remediation="Add a package description describing its purpose and schedule.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for executable in package.executables:
            if not executable.is_package:
                continue
            if executable.description.strip():
                return
        yield self.finding(
            package,
            "package has no description",
            object_path=package.name or "",
            property_name="Description",
            evidence="Description absent",
        )


@register
class EventHandlerRule(Rule):
    meta = RuleMeta(
        rule_id="SSV507",
        title="Package defines no event handlers",
        severity=Severity.WARNING,
        category="best-practices",
        description=(
            "Packages with tasks but no event handlers cannot centralise error "
            "handling, auditing, or notification. Each task has to carry its own "
            "duplicated recovery logic."
        ),
        remediation="Add an OnError handler (or OnTaskFailed) that logs and notifies.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        if not package.tasks or package.event_handlers:
            return
        yield self.finding(
            package,
            "package contains tasks but no event handlers (for example OnError)",
            object_path=package.name or "",
            evidence="EventHandlers absent",
        )
