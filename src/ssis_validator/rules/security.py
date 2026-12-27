"""Secret exposure checks (SSV6xx).

Every rule in this module reports *key names* and redacted values only. A report
must be safe to paste into a ticket or CI log.
"""

from __future__ import annotations

import re
from typing import Iterable, List

from ..models import Finding, Severity
from ..package import ConnectionManager, SsisPackage
from ..redaction import (
    MASK,
    contains_credential_literal,
    is_secret_key,
    redact_connection_string,
    redact_sql,
    redact_text,
    split_connection_string,
)
from .base import Rule, RuleMeta, register

_ENCRYPTED_VALUE_PATTERN = re.compile(r"^[A-Za-z0-9+/=\s]+$")
SQL_PROPERTY_TOKENS = ("sql", "statement", "command", "query")


def looks_encrypted(value: str) -> bool:
    """Heuristic: base64-like long runs are DPAPI-encrypted blobs, not plaintext."""

    candidate = (value or "").strip()
    if len(candidate) < 40:
        return False
    return bool(_ENCRYPTED_VALUE_PATTERN.match(candidate))


def _plaintext_secret_pairs(connection: ConnectionManager) -> List[str]:
    found: List[str] = []
    for part in split_connection_string(connection.connection_string):
        if not part.key or not is_secret_key(part.key) or not part.value:
            continue
        if part.value.strip().startswith("@["):
            continue
        if looks_encrypted(part.value):
            continue
        found.append(part.key)
    return found


@register
class PlaintextSecretRule(Rule):
    meta = RuleMeta(
        rule_id="SSV601",
        title="Connection string contains a plaintext secret",
        severity=Severity.ERROR,
        category="security",
        description=(
            "A password or token is stored in clear text inside the package. Anyone "
            "who can read the .dtsx, its source control history, or a build artifact "
            "can read the credential. The finding never repeats the value."
        ),
        remediation=(
            "Remove the credential from the connection string and supply it through a "
            "secure configuration (SQL configuration table with encryption, or a "
            "secret store) at runtime."
        ),
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for connection in package.connections:
            keys = _plaintext_secret_pairs(connection)
            if not keys:
                continue
            yield self.finding(
                package,
                f"connection manager '{redact_text(connection.name)}' stores "
                f"{len(keys)} secret value(s) in plaintext",
                object_path=connection.scope_path,
                property_name="ConnectionString",
                line=connection.line,
                evidence=f"secret keys: {redact_text(', '.join(sorted(set(keys))))}; value={MASK}",
            )


@register
class UnmarkedSensitivePropertyRule(Rule):
    meta = RuleMeta(
        rule_id="SSV602",
        title="Secret-valued property is not marked sensitive",
        severity=Severity.ERROR,
        category="security",
        description=(
            "SSIS encrypts properties marked Sensitive=1 according to the package "
            "protection level. A password-like property without that marker is saved "
            "verbatim even when the package claims to encrypt sensitive data."
        ),
        remediation="Mark the property sensitive in the designer, or move the value to a secure configuration.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for connection in package.connections:
            for key, value in connection.properties.items():
                if not is_secret_key(key) or not value.strip():
                    continue
                if value.strip().startswith("@["):
                    continue
                if self._is_marked_sensitive(connection, key):
                    continue
                yield self.finding(
                    package,
                    f"property '{redact_text(key)}' on connection manager "
                    f"'{redact_text(connection.name)}' holds a secret but is not marked Sensitive",
                    object_path=connection.scope_path,
                    property_name=key,
                    line=connection.line,
                    evidence=f"key={redact_text(key)}; value={MASK}",
                )

        for executable in package.executables:
            for key, value in executable.properties.items():
                if not is_secret_key(key) or not value.strip():
                    continue
                if value.strip().startswith("@["):
                    continue
                if self._is_marked_sensitive(executable, key):
                    continue
                yield self.finding(
                    package,
                    f"property '{redact_text(key)}' on '{redact_text(executable.path)}' holds a "
                    "secret but is not marked Sensitive",
                    object_path=executable.path,
                    property_name=key,
                    line=executable.line,
                    evidence=f"key={redact_text(key)}; value={MASK}",
                )

    @staticmethod
    def _is_marked_sensitive(owner: object, key: str) -> bool:
        element = getattr(owner, "element", None)
        if element is None:
            return False
        for node in element.iter():
            for attr_key, attr_value in node.attrib.items():
                local = attr_key.rsplit(":", 1)[-1].lower()
                if local != "sensitive":
                    continue
                if (attr_value or "").strip().lower() in {"1", "true"}:
                    node_props = {
                        prop_key.rsplit(":", 1)[-1].lower(): prop_value
                        for prop_key, prop_value in node.attrib.items()
                    }
                    if node_props.get("name", "").lower() == key.lower():
                        return True
        return False


@register
class SqlCredentialRule(Rule):
    meta = RuleMeta(
        rule_id="SSV603",
        title="SQL command embeds a credential literal",
        severity=Severity.WARNING,
        category="security",
        description=(
            "Command text that contains a password literal ends up in package logs, "
            "profiler traces, and query plans. The finding reports the redacted "
            "statement only."
        ),
        remediation="Use integrated authentication, a parameterized command, or a secret store lookup.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for executable in package.executables:
            for key, value in (
                list(executable.properties.items())
                + list(executable.attributes.items())
                + list(executable.object_data_attributes.items())
            ):
                if not value or not any(token in key.lower() for token in SQL_PROPERTY_TOKENS):
                    continue
                if not contains_credential_literal(value):
                    continue
                yield self.finding(
                    package,
                    f"command property '{redact_text(key)}' embeds a credential literal",
                    object_path=executable.path,
                    property_name=key,
                    line=executable.line,
                    evidence=redact_sql(value),
                )


@register
class RedactedConnectionUniformRule(Rule):
    meta = RuleMeta(
        rule_id="SSV605",
        title="Connection string uses SQL authentication",
        severity=Severity.INFO,
        category="security",
        description=(
            "SQL authentication sends a user id and password with the connection. It "
            "is legitimate, but integrated authentication is preferred and every "
            "credential must come from a secure source. Evidence is redacted."
        ),
        remediation="Prefer Integrated Security=SSPI where possible; otherwise supply the credential from a secure configuration.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for connection in package.connections:
            parts = {
                part.key.lower(): part.value
                for part in split_connection_string(connection.connection_string)
            }
            if "integrated security" in parts and parts["integrated security"].strip().lower() in {
                "sspi",
                "true",
            }:
                continue
            user = parts.get("user id") or parts.get("uid") or parts.get("user")
            if not user:
                continue
            yield self.finding(
                package,
                f"connection manager '{redact_text(connection.name)}' authenticates with a SQL user id",
                object_path=connection.scope_path,
                property_name="ConnectionString",
                line=connection.line,
                evidence=redact_connection_string(connection.connection_string),
            )
