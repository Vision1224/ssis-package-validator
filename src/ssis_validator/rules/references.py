"""Reference integrity checks (SSV2xx): variables, parameters, precedence links."""

from __future__ import annotations

from typing import Dict, Iterable, List, Set, Tuple

from ..models import Finding, Severity
from ..package import SYSTEM_VARIABLES, SsisPackage, _bracket_value
from ..redaction import redact_text
from .base import Rule, RuleMeta, register


def _configuration_variable_targets(package: SsisPackage) -> Set[Tuple[str, str]]:
    """Variables written by a package configuration count as 'used'."""

    targets: Set[Tuple[str, str]] = set()
    for configuration in package.configurations:
        path = configuration.property_path or ""
        value = _bracket_value(path, "Variables")
        if value and "::" in value:
            namespace, _, name = value.partition("::")
            targets.add((namespace.lower(), name.lower()))
    return targets


def _property_corpus(package: SsisPackage) -> str:
    """All property/attribute text, used to avoid unused-variable false positives."""

    chunks: List[str] = []
    for executable in package.executables:
        chunks.extend(executable.properties.values())
        chunks.extend(executable.attributes.values())
        chunks.extend(executable.expressions.values())
    for connection in package.connections:
        chunks.extend(connection.properties.values())
        chunks.extend(connection.expressions.values())
    for variable in package.variables:
        if variable.expression:
            chunks.append(variable.expression)
    for constraint in package.constraints:
        if constraint.expression:
            chunks.append(constraint.expression)
    return "\n".join(chunk for chunk in chunks if chunk).lower()


@register
class UndefinedVariableRule(Rule):
    meta = RuleMeta(
        rule_id="SSV201",
        title="Expression references an undefined variable or parameter",
        severity=Severity.ERROR,
        category="references",
        description=(
            "Expressions are validated at package validation time. A reference to a "
            "variable, package parameter, or system variable that does not exist "
            "fails validation and, in production, aborts the package."
        ),
        remediation=(
            "Create the referenced variable/parameter, correct the spelling, or "
            "delete the stale expression."
        ),
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        reported: Set[tuple] = set()
        parameter_names = {parameter.name.lower() for parameter in package.parameters}
        for namespace, name, record in package.variable_references():
            key = (record.owner_path, record.property_name, namespace.lower(), name.lower())
            if key in reported:
                continue

            if namespace == "$Project":
                # Project parameters live in the .ispac, not in the .dtsx.
                continue
            if namespace == "$Package":
                if name.lower() in parameter_names:
                    continue
                reported.add(key)
                yield self.finding(
                    package,
                    f"expression references package parameter "
                    f"'${redact_text(namespace)}::{redact_text(name)}' which is not declared",
                    object_path=record.owner_path,
                    property_name=record.property_name,
                    line=record.line,
                    evidence=redact_text(record.expression[:160]),
                )
                continue
            if namespace.lower() == "system":
                if name in SYSTEM_VARIABLES or name.lower() in {
                    candidate.lower() for candidate in SYSTEM_VARIABLES
                }:
                    continue
                reported.add(key)
                yield self.finding(
                    package,
                    f"expression references unknown system variable 'System::{redact_text(name)}'",
                    object_path=record.owner_path,
                    property_name=record.property_name,
                    line=record.line,
                    evidence=redact_text(record.expression[:160]),
                )
                continue
            if package.resolve_variable(namespace, name, record.owner_path) is not None:
                continue
            reported.add(key)
            yield self.finding(
                package,
                f"expression references variable "
                f"'{redact_text(namespace)}::{redact_text(name)}' which is not defined in scope",
                object_path=record.owner_path,
                property_name=record.property_name,
                line=record.line,
                evidence=redact_text(record.expression[:160]),
            )


@register
class ProjectParameterRule(Rule):
    meta = RuleMeta(
        rule_id="SSV208",
        title="Project parameter reference cannot be verified from the package",
        severity=Severity.INFO,
        category="references",
        description=(
            "Project-level parameters are stored in the .ispac project, not in the "
            ".dtsx. The validator therefore cannot prove the parameter exists; the "
            "note keeps the reference visible during review."
        ),
        remediation=(
            "Confirm the project parameter exists in the SSIS project (or its "
            ".params file) before deployment."
        ),
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        reported: Set[str] = set()
        for namespace, name, record in package.variable_references():
            if namespace != "$Project" or name.lower() in reported:
                continue
            reported.add(name.lower())
            yield self.finding(
                package,
                f"project parameter '$Project::{redact_text(name)}' is declared outside "
                "the package and was not verified",
                object_path=record.owner_path,
                property_name=record.property_name,
                line=record.line,
                evidence=redact_text(f"$Project::{name}"),
            )


@register
class BrokenPrecedenceRule(Rule):
    meta = RuleMeta(
        rule_id="SSV202",
        title="Precedence constraint points at a missing executable",
        severity=Severity.ERROR,
        category="references",
        description=(
            "A precedence constraint links two executables. If either endpoint no "
            "longer resolves to a task in the package, the control flow cannot be "
            "rebuilt after deployment and the package fails validation."
        ),
        remediation="Recreate the precedence constraint between existing tasks.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for constraint in package.constraints:
            missing: List[str] = []
            if constraint.from_ref and constraint.from_path is None:
                missing.append(f"from '{redact_text(constraint.from_ref)}'")
            if constraint.to_ref and constraint.to_path is None:
                missing.append(f"to '{redact_text(constraint.to_ref)}'")
            if not missing:
                continue
            yield self.finding(
                package,
                f"precedence constraint references unknown executable ({'; '.join(missing)})",
                object_path=constraint.container_path,
                line=constraint.line,
                evidence=redact_text(constraint.name or "; ".join(missing)),
            )


@register
class PrecedenceWithoutConditionRule(Rule):
    meta = RuleMeta(
        rule_id="SSV203",
        title="Expression-based precedence constraint has no expression",
        severity=Severity.ERROR,
        category="references",
        description=(
            "When a precedence constraint uses expression evaluation "
            "(Expression, ExpressionAndConstraint, or ExpressionOrConstraint), the "
            "expression is mandatory. SSDT omits the Value attribute for the "
            "default Success constraint, so an absent Value alone is not a defect."
        ),
        remediation="Add the expression in the precedence constraint editor or switch back to a constraint value.",
    )

    _EXPRESSION_OPERATIONS = {"1", "2", "3"}

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for constraint in package.constraints:
            expression = (constraint.expression or "").strip()
            operation = (constraint.evaluation_operation or "").strip()
            if operation in self._EXPRESSION_OPERATIONS and not expression:
                yield self.finding(
                    package,
                    f"precedence constraint uses expression evaluation (operation {operation}) "
                    "but defines no expression",
                    object_path=constraint.container_path,
                    line=constraint.line,
                    evidence=redact_text(constraint.name) or "unnamed constraint",
                )


@register
class SelfReferenceRule(Rule):
    meta = RuleMeta(
        rule_id="SSV206",
        title="Precedence constraint links a task to itself",
        severity=Severity.ERROR,
        category="references",
        description=(
            "A self-referencing precedence constraint can never be satisfied: the "
            "task cannot start before it completes."
        ),
        remediation="Delete the self-referencing constraint and reconnect the intended tasks.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for constraint in package.constraints:
            if constraint.from_path and constraint.to_path:
                if constraint.from_path.lower() == constraint.to_path.lower():
                    yield self.finding(
                        package,
                        f"precedence constraint links '{redact_text(constraint.to_path)}' to itself",
                        object_path=constraint.container_path,
                        line=constraint.line,
                        evidence=redact_text(constraint.name) or "unnamed constraint",
                    )


@register
class CyclicPrecedenceRule(Rule):
    meta = RuleMeta(
        rule_id="SSV207",
        title="Precedence constraints form a cycle",
        severity=Severity.ERROR,
        category="references",
        description=(
            "Control flow must be acyclic. A cycle makes the package impossible to "
            "schedule: each task waits for another task in the loop."
        ),
        remediation="Break the cycle by removing the constraint that closes the loop.",
    )

    _MAX_CYCLES = 10

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        graph: Dict[str, Set[str]] = {}
        for constraint in package.constraints:
            if constraint.from_path and constraint.to_path:
                graph.setdefault(constraint.from_path, set()).add(constraint.to_path)
                graph.setdefault(constraint.to_path, set())

        for index, cycle in enumerate(self._find_cycles(graph)):
            if index >= self._MAX_CYCLES:
                break
            path = redact_text(" -> ".join(cycle + [cycle[0]]))
            yield self.finding(
                package,
                "control flow cycle: " + path,
                object_path=cycle[0],
                evidence=path,
            )

    @staticmethod
    def _find_cycles(graph: Dict[str, Set[str]]) -> Iterable[List[str]]:
        visited: Set[str] = set()
        stack: List[str] = []
        on_stack: Set[str] = set()
        seen_cycles: Set[frozenset] = set()
        colour: Dict[str, int] = {node: 0 for node in graph}

        def visit(node: str) -> Iterable[List[str]]:
            colour[node] = 1
            stack.append(node)
            on_stack.add(node)
            for neighbour in sorted(graph.get(node, ())):
                if neighbour == node:
                    # Self-links are reported by SSV206; do not double-report as a cycle.
                    continue
                if colour.get(neighbour, 0) == 0:
                    yield from visit(neighbour)
                elif neighbour in on_stack:
                    start = stack.index(neighbour)
                    cycle = stack[start:]
                    key = frozenset(cycle)
                    if key not in seen_cycles and len(cycle) > 0:
                        seen_cycles.add(key)
                        yield cycle
            stack.pop()
            on_stack.discard(node)
            colour[node] = 2

        for node in sorted(graph):
            if colour.get(node, 0) == 0:
                yield from visit(node)
        del visited


@register
class UnusedVariableRule(Rule):
    meta = RuleMeta(
        rule_id="SSV204",
        title="Variable is declared but never used",
        severity=Severity.WARNING,
        category="references",
        description=(
            "Variables that no expression, configuration, or property references are "
            "dead weight. They also mislead maintainers into thinking the value is "
            "consumed somewhere."
        ),
        remediation="Remove the unused variable or wire it into the task that should read it.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        referenced: Set[Tuple[str, str]] = {
            (namespace.lower(), name.lower())
            for namespace, name, _record in package.variable_references()
        }
        referenced |= _configuration_variable_targets(package)
        corpus = _property_corpus(package)

        for variable in package.variables:
            if variable.namespace.lower() == "system":
                # System variables (for example an event handler's Propagate) are
                # supplied by the runtime and are not maintainer clutter.
                continue
            key = (variable.namespace.lower(), variable.name.lower())
            if key in referenced:
                continue
            if f"{variable.namespace.lower()}::{variable.name.lower()}" in corpus:
                continue
            yield self.finding(
                package,
                f"variable '{redact_text(variable.qualified_name)}' is never referenced",
                object_path=variable.scope_path,
                property_name="ObjectName",
                line=variable.line,
                evidence=redact_text(variable.qualified_name),
            )


@register
class DisconnectedTaskRule(Rule):
    meta = RuleMeta(
        rule_id="SSV205",
        title="Top-level task is not connected to the control flow",
        severity=Severity.WARNING,
        category="references",
        description=(
            "A top-level task with no incoming or outgoing precedence constraint runs "
            "unconditionally in parallel with the rest of the flow. That is sometimes "
            "intentional, but far more often it is a leftover from a refactor."
        ),
        remediation="Connect the task with precedence constraints or remove it.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        root_path = package.executables[0].path if package.executables else (package.name or "")
        tasks = [
            executable
            for executable in package.tasks
            if executable.parent_path and executable.parent_path == root_path
        ]
        if len(tasks) < 2:
            return
        connected: Set[str] = set()
        for constraint in package.constraints:
            if constraint.from_path:
                connected.add(constraint.from_path.lower())
            if constraint.to_path:
                connected.add(constraint.to_path.lower())

        for executable in tasks:
            if executable.path.lower() in connected:
                continue
            yield self.finding(
                package,
                f"task '{redact_text(executable.name)}' has no incoming or outgoing precedence constraint",
                object_path=executable.path,
                line=executable.line,
                evidence=redact_text(executable.short_type) or "task",
            )
