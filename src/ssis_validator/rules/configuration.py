"""Package configuration and protection-level checks (SSV4xx)."""

from __future__ import annotations

import re
from typing import Iterable, NamedTuple, Optional

from ..models import Finding, Severity
from ..package import (
    PROTECTION_LEVEL_NAMES,
    PROTECTION_LEVELS_REQUIRING_PASSWORD,
    PROTECTION_LEVELS_USING_USER_KEY,
    SsisPackage,
)
from ..redaction import is_secret_key, redact_text
from .base import Rule, RuleMeta, register

PROPERTY_PATH_PATTERN = re.compile(
    r"(?:^|[\\/])Package"
    r"(?:\.?(?P<container>Variables|Connections|ConnectionManagers|Executables)"
    r"\[\s*(?P<name>[^\]]+?)\s*\])?"
    r"[.\\/]?Properties\[\s*(?P<property>[^\]]+?)\s*\]",
    re.IGNORECASE,
)

#: ``Microsoft.SqlServer.Dts.Runtime.DTSConfigurationType`` / [MS-DTSX] 2.4.2.1.1.
CONFIGURATION_TYPE_NAMES = {
    "0": "ParentVariable",
    "1": "ConfigFile",
    "2": "EnvVariable",
    "3": "RegEntry",
    "4": "IParentVariable",
    "5": "IConfigFile",
    "6": "IRegEntry",
    "7": "SqlServer",
    "8": "IniFile",
    "9": "ISqlServer",
    "10": "IIniFile",
}
KNOWN_CONFIGURATION_TYPES = set(CONFIGURATION_TYPE_NAMES)
#: Types that read their location from ConfigurationString (everything but a
#: direct parent-package variable).
SOURCE_CONFIGURATION_TYPES = {"1", "2", "3", "4", "5", "6", "7", "8", "9", "10"}
#: SQL Server table configurations select rows by ConfigurationFilter.
FILTERED_CONFIGURATION_TYPES = {"7", "9"}
#: Types whose values end up in a file, environment variable, registry, or INI
#: file and are therefore stored in plaintext.
PLAINTEXT_CONFIGURATION_TYPES = {"1", "2", "3", "5", "6", "8", "10"}

VARIABLE_PROPERTIES = {
    "value",
    "expression",
    "evaluateasexpression",
    "datatype",
    "namespace",
    "objectname",
    "description",
    "raisechangedevent",
    "includeindebugdump",
}

CONNECTION_PROPERTIES = {
    "connectionstring",
    "password",
    "username",
    "servername",
    "initialcatalog",
    "provider",
    "persistsecurityinfo",
    "retainsameconnection",
    "timeout",
    "description",
    "objectname",
    "creationname",
}


class PropertyPath(NamedTuple):
    container: Optional[str]
    name: Optional[str]
    property_name: str


CONTAINER_NAMES = {
    "variables": "Variables",
    "connections": "Connections",
    "connectionmanagers": "ConnectionManagers",
    "executables": "Executables",
}


def parse_property_path(path: Optional[str]) -> Optional[PropertyPath]:
    if not path:
        return None
    match = PROPERTY_PATH_PATTERN.search(path)
    if not match:
        return None
    container = match.group("container")
    return PropertyPath(
        container=CONTAINER_NAMES.get(container.lower()) if container else None,
        name=match.group("name"),
        property_name=match.group("property"),
    )


@register
class ConfigurationTargetRule(Rule):
    meta = RuleMeta(
        rule_id="SSV401",
        title="Package configuration targets a missing object",
        severity=Severity.ERROR,
        category="configuration",
        description=(
            "A configuration entry writes to a variable, connection, or executable "
            "that does not exist. At runtime the configuration silently does nothing "
            "(or the package fails validation), which is a classic "
            "'why is my value not applied' incident."
        ),
        remediation=(
            "Repoint the configuration at an existing object or recreate the "
            "referenced object."
        ),
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for configuration in package.configurations:
            parsed = parse_property_path(configuration.property_path)
            if parsed is None or not parsed.container or not parsed.name:
                continue
            if parsed.container == "Variables":
                namespace, _, name = parsed.name.partition("::")
                if not name:
                    namespace, name = "User", parsed.name
                if package.resolve_variable(namespace, name, configuration.scope_path) is None:
                    yield self.finding(
                        package,
                        f"configuration '{redact_text(configuration.name)}' targets missing "
                        f"variable '{redact_text(parsed.name)}'",
                        object_path=configuration.scope_path,
                        property_name="PropertyPath",
                        line=configuration.line,
                        evidence=redact_text(configuration.property_path),
                    )
                continue
            if parsed.container in {"Connections", "ConnectionManagers"}:
                if not any(
                    connection.name.lower() == parsed.name.lower()
                    for connection in package.connections
                ):
                    yield self.finding(
                        package,
                        f"configuration '{redact_text(configuration.name)}' targets missing "
                        f"connection manager '{redact_text(parsed.name)}'",
                        object_path=configuration.scope_path,
                        property_name="PropertyPath",
                        line=configuration.line,
                        evidence=redact_text(configuration.property_path),
                    )
                continue
            if parsed.container == "Executables":
                if package.resolve_executable_reference(parsed.name) is None:
                    yield self.finding(
                        package,
                        f"configuration '{redact_text(configuration.name)}' targets missing "
                        f"executable '{redact_text(parsed.name)}'",
                        object_path=configuration.scope_path,
                        property_name="PropertyPath",
                        line=configuration.line,
                        evidence=redact_text(configuration.property_path),
                    )


@register
class ConfigurationPropertyRule(Rule):
    meta = RuleMeta(
        rule_id="SSV402",
        title="Package configuration targets an unknown property",
        severity=Severity.ERROR,
        category="configuration",
        description=(
            "The configuration path names a property that the target object does not "
            "expose. The value is never applied, and the mistake is invisible until "
            "the deployed package behaves differently from the designer."
        ),
        remediation="Correct the property name in the configuration entry.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for configuration in package.configurations:
            parsed = parse_property_path(configuration.property_path)
            if parsed is None or not parsed.name:
                continue
            prop = parsed.property_name.lower()
            if parsed.container == "Variables":
                if prop in VARIABLE_PROPERTIES:
                    continue
                yield self.finding(
                    package,
                    f"configuration '{redact_text(configuration.name)}' targets unknown "
                    f"variable property '{redact_text(parsed.property_name)}'",
                    object_path=configuration.scope_path,
                    property_name="PropertyPath",
                    line=configuration.line,
                    evidence=redact_text(configuration.property_path),
                )
                continue
            if parsed.container in {"Connections", "ConnectionManagers"}:
                connection = next(
                    (
                        candidate
                        for candidate in package.connections
                        if candidate.name.lower() == parsed.name.lower()
                    ),
                    None,
                )
                if connection is None:
                    continue  # SSV401 owns the missing-target case
                if prop in CONNECTION_PROPERTIES:
                    continue
                if any(key.lower() == prop for key in connection.properties):
                    continue
                yield self.finding(
                    package,
                    f"configuration '{redact_text(configuration.name)}' targets unknown "
                    f"connection property '{redact_text(parsed.property_name)}'",
                    object_path=configuration.scope_path,
                    property_name="PropertyPath",
                    line=configuration.line,
                    evidence=redact_text(configuration.property_path),
                )


@register
class EmptyConfigurationRule(Rule):
    meta = RuleMeta(
        rule_id="SSV403",
        title="Package configuration entry is empty",
        severity=Severity.WARNING,
        category="configuration",
        description=(
            "Source-backed entries (file, environment variable, registry, INI file, "
            "SQL Server table, including the indirect variants) need a non-empty "
            "source location. SSDT stores the individual property paths in the "
            "external source, not in the .dtsx, so an absent PropertyPath alone is "
            "not a defect."
        ),
        remediation="Fill in the configuration source, or remove the entry.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for configuration in package.configurations:
            problems = []
            config_type = (configuration.config_type or "").strip()
            if (
                config_type in SOURCE_CONFIGURATION_TYPES
                and not (configuration.config_string or "").strip()
            ):
                problems.append("configuration source is empty")
            if not problems:
                continue
            yield self.finding(
                package,
                f"configuration '{redact_text(configuration.name)}' is incomplete: "
                f"{'; '.join(problems)}",
                object_path=configuration.scope_path,
                line=configuration.line,
                evidence=redact_text(configuration.name or "unnamed configuration"),
            )


@register
class ConfigurationTypeRule(Rule):
    meta = RuleMeta(
        rule_id="SSV409",
        title="Unknown package configuration type",
        severity=Severity.WARNING,
        category="configuration",
        description=(
            "ConfigurationType must be a documented DTSConfigurationType value "
            "(0-10). Unknown values are ignored by the runtime, so the configuration "
            "has no effect."
        ),
        remediation=(
            "Set ConfigurationType to a documented value: 0 parent variable, 1 file, "
            "2 environment variable, 3 registry, 4/5/6 indirect, 7 SQL Server table, "
            "8 INI file, 9/10 indirect."
        ),
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for configuration in package.configurations:
            config_type = (configuration.config_type or "").strip()
            if not config_type or config_type in KNOWN_CONFIGURATION_TYPES:
                continue
            yield self.finding(
                package,
                f"configuration '{redact_text(configuration.name)}' uses unknown "
                f"ConfigurationType '{redact_text(config_type)}'",
                object_path=configuration.scope_path,
                line=configuration.line,
                evidence=redact_text(config_type),
            )


@register
class ConfigurationPathFormatRule(Rule):
    meta = RuleMeta(
        rule_id="SSV410",
        title="Package configuration property path format is not supported",
        severity=Severity.INFO,
        category="configuration",
        description=(
            "The property path is not one of the shapes the validator understands "
            "(package property, variable, connection manager, or executable). The "
            "entry is reported but not resolved, so a broken target cannot be "
            "excluded from review."
        ),
        remediation="Use the standard \\Package.<Object>[<name>].Properties[<property>] form.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for configuration in package.configurations:
            path = (configuration.property_path or "").strip()
            if not path or "Properties[" not in path:
                continue
            if parse_property_path(path) is not None:
                continue
            yield self.finding(
                package,
                f"configuration '{redact_text(configuration.name)}' uses an unrecognised property path",
                object_path=configuration.scope_path,
                line=configuration.line,
                evidence=redact_text(path),
            )


@register
class ProtectionLevelRule(Rule):
    meta = RuleMeta(
        rule_id="SSV406",
        title="Package protection level is invalid",
        severity=Severity.ERROR,
        category="configuration",
        description=(
            "ProtectionLevel must be an integer 0-5. An unrecognised value causes "
            "the runtime to reject the package or fall back to an unintended "
            "encryption mode."
        ),
        remediation="Set ProtectionLevel to a documented value (0-5).",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        raw = (package.protection_level_raw or "").strip()
        if not raw:
            return
        if raw.isdigit() and int(raw) in PROTECTION_LEVEL_NAMES:
            return
        safe_raw = redact_text(raw)
        yield self.finding(
            package,
            f"ProtectionLevel '{safe_raw}' is not a documented value",
            object_path=package.name or "",
            property_name="ProtectionLevel",
            evidence=f"ProtectionLevel={safe_raw}",
        )


@register
class ProtectionPasswordRule(Rule):
    meta = RuleMeta(
        rule_id="SSV404",
        title="Protection level requires a password that is not set",
        severity=Severity.ERROR,
        category="configuration",
        description=(
            "EncryptSensitiveWithPassword and EncryptAllWithPassword packages need a "
            "package password. Without it the package cannot be saved/opened "
            "consistently and deployment fails."
        ),
        remediation="Set the package password, or switch to a protection level that matches the deployment process.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        if package.protection_level not in PROTECTION_LEVELS_REQUIRING_PASSWORD:
            return
        password_present = any(
            key.lower() == "packagepassword" and value.strip()
            for key, value in {**package.properties, **package.attributes}.items()
        )
        if password_present:
            return
        level = PROTECTION_LEVEL_NAMES[package.protection_level]
        yield self.finding(
            package,
            f"protection level '{level}' requires a package password, but PackagePassword is not set",
            object_path=package.name or "",
            property_name="ProtectionLevel",
            evidence=f"ProtectionLevel={package.protection_level}",
        )


@register
class UserKeyPortabilityRule(Rule):
    meta = RuleMeta(
        rule_id="SSV405",
        title="Protection level is tied to the current user profile",
        severity=Severity.WARNING,
        category="configuration",
        description=(
            "EncryptSensitiveWithUserKey and EncryptAllWithUserKey encrypt with the "
            "current Windows profile. The package cannot be decrypted by the SQL "
            "Agent service account or by another developer, which is one of the most "
            "common deployment incidents."
        ),
        remediation="Use EncryptSensitiveWithPassword or a project-level protection level that fits automated deployment.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        if package.protection_level not in PROTECTION_LEVELS_USING_USER_KEY:
            return
        level = PROTECTION_LEVEL_NAMES[package.protection_level]
        yield self.finding(
            package,
            f"protection level '{level}' encrypts with the current user key and will not open under another account",
            object_path=package.name or "",
            property_name="ProtectionLevel",
            evidence=f"ProtectionLevel={package.protection_level}",
        )


@register
class ConfigurationFilterRule(Rule):
    meta = RuleMeta(
        rule_id="SSV407",
        title="Configuration filter is required but missing",
        severity=Severity.WARNING,
        category="configuration",
        description=(
            "SQL Server table configurations (type 7, and type 9 for an indirect "
            "connection) select rows by ConfigurationFilter. Without a filter, every "
            "package sharing the table receives the same values."
        ),
        remediation="Set the package ConfigurationFilter to a unique value.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        needs_filter = [
            configuration
            for configuration in package.configurations
            if (configuration.config_type or "").strip() in FILTERED_CONFIGURATION_TYPES
        ]
        if not needs_filter or (package.configuration_filter or "").strip():
            return
        yield self.finding(
            package,
            "package uses a SQL Server table configuration but declares no ConfigurationFilter",
            object_path=package.name or "",
            property_name="ConfigurationFilter",
            evidence=f"{len(needs_filter)} configuration(s) require a filter",
        )


@register
class DontSaveSensitiveRule(Rule):
    meta = RuleMeta(
        rule_id="SSV408",
        title="Connection strings contain secrets that will not be saved",
        severity=Severity.WARNING,
        category="configuration",
        description=(
            "With ProtectionLevel=0 (DontSaveSensitive) SSIS strips sensitive values "
            "when the package is saved. Connection strings that carry passwords will "
            "be empty at runtime unless a configuration supplies them."
        ),
        remediation="Supply credentials from a configuration, or use a protection level that persists them securely.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        if package.protection_level != 0:
            return
        for connection in package.connections:
            keys = connection.secret_keys
            if not keys:
                continue
            yield self.finding(
                package,
                f"connection manager '{redact_text(connection.name)}' has secret values that "
                "DontSaveSensitive will strip",
                object_path=connection.scope_path,
                property_name="ConnectionString",
                line=connection.line,
                evidence=f"secret keys: {redact_text(', '.join(sorted(set(keys))))}",
            )


@register
class SecretConfigurationRule(Rule):
    meta = RuleMeta(
        rule_id="SSV604",
        title="Configuration writes a secret into a plaintext source",
        severity=Severity.ERROR,
        category="configuration",
        description=(
            "File, environment variable, registry, and INI configurations store values "
            "in plaintext, including the indirect variants that read the location "
            "from an environment variable. Writing a password or other secret through "
            "them exposes the credential to everyone who can read the source."
        ),
        remediation="Store credentials in a secret manager or an encrypted SQL configuration table.",
    )

    def check(self, package: SsisPackage) -> Iterable[Finding]:
        for configuration in package.configurations:
            parsed = parse_property_path(configuration.property_path)
            if parsed is None:
                continue
            if (configuration.config_type or "").strip() not in PLAINTEXT_CONFIGURATION_TYPES:
                continue
            if not is_secret_key(parsed.property_name):
                continue
            yield self.finding(
                package,
                f"configuration '{redact_text(configuration.name)}' writes secret property "
                f"'{redact_text(parsed.property_name)}' into a plaintext source",
                object_path=configuration.scope_path,
                line=configuration.line,
                evidence=redact_text(configuration.property_path),
            )
