"""Connection manager checks (SSV1xx)."""

from __future__ import annotations

from typing import Dict, Iterable, List

from ..models import Finding, Severity
from ..package import ConnectionManager, SsisPackage, is_guid
from ..redaction import redact_text
from .base import Rule, RuleMeta, register

#: Providers that cannot work without a connection string.
PROVIDERS_REQUIRING_CONNECTION_STRING = (
    "oledb",
    "ado",
    "odbc",
    "flatfile",
    "excel",
    "sql",
    "ftp",
    "http",
    "wmi",
    "azure",
    "dqs",
    "smo",
    "sharepoint",
)


def _requires_connection_string(connection: ConnectionManager) -> bool:
    creation = (connection.creation_name or "").lower()
    if not creation:
        return False
    return any(token in creation for token in PROVIDERS_REQUIRING_CONNECTION_STRING)


@register
class DuplicateConnectionNameRule(Rule):
    meta = RuleMeta(
        rule_id="SSV101",
        title="Duplicate connection manager name",
        severity=Severity.ERROR,
        category="connections",
        description=(
            "Two connection managers with the same name in the same scope make "
            "name-based references ambiguous: SSIS binds the first match, so a task "
            "can silently use the wrong server."
        ),
        remediation="Rename one connection manager or remove the redundant definition.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        seen: Dict[tuple, ConnectionManager] = {}
        for connection in package.connections:
            if not connection.name:
                continue
            key = (connection.scope_path.lower(), connection.name.lower())
            first = seen.get(key)
            if first is None:
                seen[key] = connection
                continue
            yield self.finding(
                package,
                f"connection manager '{redact_text(connection.name)}' is defined more than once in the same scope",
                object_path=connection.scope_path,
                property_name="ObjectName",
                line=connection.line,
                evidence=f"first declared at line {first.line}",
            )


@register
class DuplicateConnectionIdRule(Rule):
    meta = RuleMeta(
        rule_id="SSV102",
        title="Duplicate connection manager identifier",
        severity=Severity.ERROR,
        category="connections",
        description=(
            "Connection managers are referenced by DTSID in some encodings. Two "
            "managers sharing an identifier make id-based references resolve to "
            "whichever object the runtime sees first."
        ),
        remediation="Regenerate the DTSID of the duplicate (designer: delete and recreate the manager).",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        seen: Dict[str, ConnectionManager] = {}
        for connection in package.connections:
            if not connection.dtsid:
                continue
            key = connection.dtsid.strip().lower()
            first = seen.get(key)
            if first is None:
                seen[key] = connection
                continue
            yield self.finding(
                package,
                f"connection manager DTSID {redact_text(connection.dtsid)} is used by "
                f"'{redact_text(first.name)}' and '{redact_text(connection.name)}'",
                object_path=connection.scope_path,
                property_name="DTSID",
                line=connection.line,
                evidence=redact_text(connection.dtsid),
            )


@register
class IncompleteConnectionRule(Rule):
    meta = RuleMeta(
        rule_id="SSV103",
        title="Connection manager definition is incomplete",
        severity=Severity.ERROR,
        category="connections",
        description=(
            "Every connection manager needs an ObjectName (for references and "
            "configuration paths) and a CreationName (the provider/moniker the "
            "runtime must instantiate)."
        ),
        remediation="Complete the name and provider properties in the connection manager editor.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for connection in package.connections:
            missing: List[str] = []
            if not connection.name:
                missing.append("ObjectName")
            if not (connection.creation_name or "").strip():
                missing.append("CreationName")
            if not missing:
                continue
            yield self.finding(
                package,
                f"connection manager is missing {', '.join(missing)}",
                object_path=connection.scope_path,
                line=connection.line,
                evidence=redact_text(connection.name) or "unnamed connection manager",
            )


@register
class MissingConnectionStringRule(Rule):
    meta = RuleMeta(
        rule_id="SSV104",
        title="Connection manager has no connection string",
        severity=Severity.ERROR,
        category="connections",
        description=(
            "A provider-based connection manager without a connection string cannot "
            "open a connection at runtime. If the value is supplied by an "
            "expression or configuration, the expression/configuration is the "
            "source of truth and this finding should be reviewed, not blindly fixed."
        ),
        remediation=(
            "Provide the connection string, or add a ConnectionString property "
            "expression that resolves it at runtime."
        ),
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for connection in package.connections:
            if connection.has_connection_string:
                continue
            if not _requires_connection_string(connection):
                continue
            if "ConnectionString" in connection.expressions:
                continue
            yield self.finding(
                package,
                f"connection manager '{redact_text(connection.name)}' has no connection string",
                object_path=connection.scope_path,
                property_name="ConnectionString",
                line=connection.line,
                evidence=f"provider={redact_text(connection.creation_name)}",
            )


@register
class UnusedConnectionRule(Rule):
    meta = RuleMeta(
        rule_id="SSV105",
        title="Connection manager is never used",
        severity=Severity.WARNING,
        category="connections",
        description=(
            "An unreferenced connection manager is dead configuration: it still "
            "appears in the deployment, still needs credentials, and often hides a "
            "renamed or deleted task."
        ),
        remediation="Remove the unused connection manager or wire it into the task that needs it.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        if not package.connections:
            return
        for connection in package.unused_connections():
            yield self.finding(
                package,
                f"connection manager '{redact_text(connection.name)}' is not referenced by any task or configuration",
                object_path=connection.scope_path,
                property_name="ObjectName",
                line=connection.line,
                evidence=redact_text(connection.name),
            )


@register
class MissingConnectionReferenceRule(Rule):
    meta = RuleMeta(
        rule_id="SSV106",
        title="Reference to a missing connection manager",
        severity=Severity.ERROR,
        category="connections",
        description=(
            "A task points at a connection manager that does not exist in its scope. "
            "SSIS fails validation (or the task at runtime) with 'the connection "
            "manager is not found'."
        ),
        remediation=(
            "Create the missing connection manager, or repoint the task at an "
            "existing one."
        ),
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        reported: set = set()
        for ref in package.connection_references():
            if package.resolve_connection(ref) is not None:
                continue
            if package.is_project_connection(ref):
                # Project connection managers live in the .ispac, not the .dtsx.
                continue
            key = (ref.owner_path, ref.identifier.lower(), ref.property_name or "")
            if key in reported:
                continue
            reported.add(key)
            source = ref.property_name or ref.source
            yield self.finding(
                package,
                f"task references connection manager '{redact_text(ref.identifier)}' which is not defined",
                object_path=ref.owner_path,
                property_name=ref.property_name,
                line=ref.line,
                evidence=f"{source} -> {redact_text(ref.identifier)}",
            )


@register
class DuplicateConnectionStringRule(Rule):
    meta = RuleMeta(
        rule_id="SSV107",
        title="Connection managers share an identical connection string",
        severity=Severity.WARNING,
        category="connections",
        description=(
            "Duplicate connection strings usually mean copy-pasted connection "
            "managers. They drift apart over time, so one environment update "
            "silently misses half the tasks. Evidence is redacted."
        ),
        remediation="Keep a single connection manager and reference it from every task.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        groups: Dict[str, List[ConnectionManager]] = {}
        for connection in package.connections:
            normalized = " ".join(connection.connection_string.lower().split())
            if not normalized:
                continue
            groups.setdefault(normalized, []).append(connection)
        for connections in groups.values():
            if len(connections) < 2:
                continue
            names = ", ".join(sorted(connection.name or "<unnamed>" for connection in connections))
            safe_names = redact_text(names)
            yield self.finding(
                package,
                f"{len(connections)} connection managers share the same connection string: {safe_names}",
                object_path=connections[0].scope_path,
                property_name="ConnectionString",
                line=connections[0].line,
                evidence=f"managers: {safe_names}",
            )


@register
class InvalidConnectionIdRule(Rule):
    meta = RuleMeta(
        rule_id="SSV108",
        title="Connection manager identifier is missing or malformed",
        severity=Severity.WARNING,
        category="connections",
        description=(
            "Connection managers are expected to carry a unique GUID DTSID. A "
            "missing or malformed value breaks id-based references and tooling "
            "that tracks objects across versions."
        ),
        remediation="Recreate the connection manager in the designer so it receives a new DTSID.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for connection in package.connections:
            if connection.dtsid and is_guid(connection.dtsid):
                continue
            found = connection.dtsid if connection.dtsid else "absent"
            yield self.finding(
                package,
                f"connection manager '{redact_text(connection.name)}' has no valid GUID DTSID",
                object_path=connection.scope_path,
                property_name="DTSID",
                line=connection.line,
                evidence=redact_text(found),
            )
