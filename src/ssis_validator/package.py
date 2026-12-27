"""Parse ``.dtsx`` XML into a static, side-effect free package model.

Design notes
------------
* Nothing here executes, loads, or connects to anything.  It only walks a
  parsed XML tree.
* Element and attribute names are matched by *local* name, case-insensitively,
  so packages written by different Visual Studio versions (``DTS:`` prefixed or
  not) parse the same way.
* Several real-world encodings are accepted for the same concept (for example
  ``ObjectName`` as an attribute or as a ``DTS:Property`` child).  The supported
  subset is documented in ``docs/ARCHITECTURE.md``.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Dict, Iterable, Iterator, List, Optional, Set

from .errors import PackageParseError
from .models import PackageStats
from .redaction import secret_keys_in_connection_string
from .safe_xml import SafeXmlLimits, parse_file

BACKSLASH = "\\"
GUID_PATTERN = re.compile(r"^\{?[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}?$")
VARIABLE_REF_PATTERN = re.compile(r"@\[\s*([A-Za-z_$][\w$]*)\s*::\s*([^\]\s]+)\s*\]")
LEGACY_VARIABLE_REF_PATTERN = re.compile(r"@(?!\[)([A-Za-z_][\w]*)\b")
CONNECTION_REFID_PATTERN = re.compile(r"ConnectionManagers\[\s*([^\]]+?)\s*\]", re.IGNORECASE)

PROTECTION_LEVEL_NAMES: Dict[int, str] = {
    0: "DontSaveSensitive",
    1: "EncryptSensitiveWithUserKey",
    2: "EncryptSensitiveWithPassword",
    3: "EncryptAllWithPassword",
    4: "EncryptAllWithUserKey",
    5: "ServerStorage",
}

PROTECTION_LEVELS_REQUIRING_PASSWORD = {2, 3}
PROTECTION_LEVELS_USING_USER_KEY = {1, 4}

PACKAGE_EXECUTABLE_TYPES = {"microsoft.package", "package"}

CONTAINER_EXECUTABLE_TYPES = {
    "stock:sequence",
    "stock:foreachloop",
    "stock:forloop",
    "microsoft.sequence",
    "microsoft.foreachloop",
    "microsoft.forloop",
}

KNOWN_EXECUTABLE_TYPES = {
    "microsoft.package",
    "microsoft.pipeline",
    "microsoft.executesqltask",
    "microsoft.executepackagetask",
    "microsoft.scripttask",
    "microsoft.filesystemtask",
    "microsoft.sendmailtask",
    "microsoft.ftptask",
    "microsoft.bulkinserttask",
    "microsoft.xmltask",
    "microsoft.dataprofilingtask",
    "microsoft.webresourcetask",
    "microsoft.wmidatatask",
    "microsoft.wmiprocessor",
    "microsoft.expressiontask",
    "microsoft.transformxmltask",
    "microsoft.sequence",
    "microsoft.foreachloop",
    "microsoft.forloop",
    "stock:sequence",
    "stock:foreachloop",
    "stock:forloop",
}

#: Documented SSIS system variables (System namespace), used for reference checks.
SYSTEM_VARIABLES = {
    "CancelEvent",
    "ContainerStartTime",
    "CreationDate",
    "CreationName",
    "ErrorCode",
    "ErrorDescription",
    "ExecutionID",
    "ExecutionInstanceGUID",
    "ExecutionStartTime",
    "InteractiveMode",
    "LocaleID",
    "MachineName",
    "OfflineMode",
    "PackageID",
    "PackageName",
    "ParentContainerGUID",
    "ServerExecutionID",
    "SourceID",
    "SourceName",
    "StartTime",
    "TaskID",
    "TaskName",
    "TransactionID",
    "UserName",
    "VersionBuild",
    "VersionComment",
    "VersionGUID",
    "VersionMajor",
    "VersionMinor",
}

CONNECTION_PROPERTY_NAMES = {
    "connection",
    "connectionname",
    "connectionmanager",
    "connectionmanagerref",
    "oledbconnection",
    "adoconnection",
}

CAPABILITY_PROPERTY_NAMES = {"connectionstring", "sqlstatementsource", "objectname"}


# --------------------------------------------------------------------------
# XML helpers
# --------------------------------------------------------------------------
def local_name(tag: object) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit(":", 1)[-1]


def _attr_map(element: ET.Element) -> Dict[str, str]:
    return {local_name(key).lower(): (value or "") for key, value in element.attrib.items()}


def get_attr(element: ET.Element, *names: str) -> Optional[str]:
    attrs = _attr_map(element)
    for name in names:
        key = name.lower()
        if key in attrs:
            return attrs[key]
    return None


def child_elements(element: ET.Element, *names: str) -> List[ET.Element]:
    wanted = {name.lower() for name in names}
    return [child for child in element if local_name(child.tag).lower() in wanted]


def first_child(element: ET.Element, *names: str) -> Optional[ET.Element]:
    for child in child_elements(element, *names):
        return child
    return None


def iter_named(element: ET.Element, name: str) -> Iterator[ET.Element]:
    wanted = name.lower()
    for node in element.iter():
        if local_name(node.tag).lower() == wanted:
            yield node


def get_properties(element: ET.Element) -> Dict[str, str]:
    """Collect ``DTS:Property`` children of *element* (direct children only)."""

    properties: Dict[str, str] = {}
    for child in element:
        if local_name(child.tag).lower() != "property":
            continue
        name = get_attr(child, "Name")
        if not name:
            continue
        properties[name] = (child.text or "").strip()
    return properties


def get_property_expressions(element: ET.Element) -> Dict[str, str]:
    """Collect ``DTS:PropertyExpression`` entries, including container children."""

    expressions: Dict[str, str] = {}

    def consume(node: ET.Element) -> None:
        if local_name(node.tag).lower() != "propertyexpression":
            return
        name = get_attr(node, "Name")
        if name:
            expressions[name] = (node.text or "").strip()

    for child in element:
        consume(child)
        if local_name(child.tag).lower() == "propertyexpressions":
            for grandchild in child:
                consume(grandchild)
    return expressions


def get_object_data_attributes(element: ET.Element) -> Dict[str, str]:
    """Attributes carried by a task's ``DTS:ObjectData`` payload.

    SSDT stores Execute SQL task state as attributes on ``SQLTask:SqlTaskData``
    rather than as ``DTS:Property`` children.  Only task-data payloads are
    collected so unrelated pipeline attributes cannot masquerade as task
    properties.
    """

    def named_attributes(node: ET.Element) -> Dict[str, str]:
        return {
            local_name(key): (value or "")
            for key, value in node.attrib.items()
        }

    attributes: Dict[str, str] = {}
    for object_data in child_elements(element, "ObjectData"):
        for child in object_data:
            attributes.update(named_attributes(child))
            for node in child.iter():
                if local_name(node.tag).lower().endswith("taskdata"):
                    attributes.update(named_attributes(node))
    return attributes


def get_object_data_connection_string(element: ET.Element) -> str:
    """Read ``DTS:ConnectionString`` from the provider object inside ObjectData."""

    for object_data in child_elements(element, "ObjectData"):
        for node in object_data.iter():
            if local_name(node.tag).lower() not in {"connectionmanager", "connection"}:
                continue
            value = _attr_map(node).get("connectionstring")
            if value:
                return value
    return ""


def get_variable_value(element: ET.Element) -> tuple:
    """Return ``(value, data_type)`` from a real ``DTS:VariableValue`` child."""

    for child in child_elements(element, "VariableValue"):
        return (child.text or "").strip(), get_attr(child, "DataType")
    return None, None


def is_project_connection_reference(value: Optional[str]) -> bool:
    """True for refs that resolve in the .ispac project, not inside the package."""

    lowered = (value or "").lower()
    return "project.connectionmanagers[" in lowered or "project\\connectionmanagers[" in lowered


def is_guid(value: Optional[str]) -> bool:
    return bool(value and GUID_PATTERN.match(value.strip()))


def _line(element: ET.Element) -> Optional[int]:
    value = getattr(element, "sourceline", None)
    return int(value) if isinstance(value, int) else None


def _truthy(value: Optional[str]) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def _lookup(mapping: Dict[str, str], names: Iterable[str]) -> Optional[str]:
    lowered = {key.lower(): value for key, value in mapping.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value is not None:
            return value
    return None


def _normalize_path(path: str) -> str:
    cleaned = path.strip().replace("/", BACKSLASH)
    while cleaned.startswith(BACKSLASH):
        cleaned = cleaned[1:]
    while cleaned.endswith(BACKSLASH):
        cleaned = cleaned[:-1]
    return cleaned


def _bracket_value(path: str, container: str) -> Optional[str]:
    match = re.search(re.escape(container) + r"\[\s*([^\]]+?)\s*\]", path, re.IGNORECASE)
    return match.group(1) if match else None


# --------------------------------------------------------------------------
# Model
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class ConnectionRef:
    """A reference from a task (or config) to a connection manager."""

    raw: str
    name: Optional[str]
    object_id: Optional[str]
    source: str
    owner_path: str
    property_name: Optional[str] = None
    line: Optional[int] = None

    @property
    def identifier(self) -> str:
        return self.name or self.object_id or self.raw


@dataclass
class ConnectionManager:
    name: str
    dtsid: Optional[str]
    creation_name: Optional[str]
    connection_string: str
    scope_path: str
    properties: Dict[str, str]
    expressions: Dict[str, str]
    line: Optional[int]
    element: Optional[ET.Element] = None

    @property
    def has_connection_string(self) -> bool:
        return bool(self.connection_string.strip())

    @property
    def secret_keys(self) -> List[str]:
        return secret_keys_in_connection_string(self.connection_string)

    def get_property(self, *names: str) -> Optional[str]:
        return _lookup(self.properties, names)


@dataclass
class Variable:
    name: str
    namespace: str
    dtsid: Optional[str]
    value: Optional[str]
    data_type: Optional[str]
    expression: Optional[str]
    scope_path: str
    line: Optional[int]

    @property
    def qualified_name(self) -> str:
        return f"{self.namespace}::{self.name}"


@dataclass
class Parameter:
    name: str
    data_type: Optional[str]
    value: Optional[str]
    scope: str
    line: Optional[int]


@dataclass
class PrecedenceConstraint:
    name: str
    dtsid: Optional[str]
    from_ref: Optional[str]
    to_ref: Optional[str]
    value: Optional[str]
    expression: Optional[str]
    evaluation_operation: Optional[str]
    container_path: str
    line: Optional[int]
    from_path: Optional[str] = None
    to_path: Optional[str] = None


@dataclass
class PackageConfiguration:
    name: str
    config_type: Optional[str]
    config_string: Optional[str]
    property_path: Optional[str]
    scope_path: str
    line: Optional[int]
    properties: Dict[str, str] = field(default_factory=dict)


@dataclass
class Executable:
    name: str
    dtsid: Optional[str]
    executable_type: Optional[str]
    path: str
    parent_path: str
    line: Optional[int]
    attributes: Dict[str, str]
    properties: Dict[str, str]
    expressions: Dict[str, str]
    connection_refs: List[ConnectionRef]
    object_data_attributes: Dict[str, str] = field(default_factory=dict)
    is_package: bool = False
    has_object_data: bool = False
    pipeline_component_count: Optional[int] = None
    element: Optional[ET.Element] = None

    def get_property(self, *names: str) -> Optional[str]:
        value = _lookup(self.properties, names)
        if value is not None:
            return value
        return _lookup(self.attributes, names)

    @property
    def disabled(self) -> bool:
        return _truthy(self.get_property("Disabled"))

    @property
    def description(self) -> str:
        return self.get_property("Description") or ""

    @property
    def fail_package_on_failure(self) -> Optional[bool]:
        value = self.get_property("FailPackageOnFailure")
        if value is None:
            return None
        return _truthy(value)

    @property
    def is_container(self) -> bool:
        return (self.executable_type or "").lower() in CONTAINER_EXECUTABLE_TYPES

    @property
    def is_data_flow(self) -> bool:
        return (self.executable_type or "").lower() == "microsoft.pipeline"

    @property
    def short_type(self) -> str:
        return (self.executable_type or "").split(".")[-1]


@dataclass(frozen=True)
class ExpressionRecord:
    owner_path: str
    owner_kind: str
    property_name: str
    expression: str
    line: Optional[int]


@dataclass
class SsisPackage:
    path: str
    name: Optional[str]
    protection_level: Optional[int]
    protection_level_raw: Optional[str]
    attributes: Dict[str, str]
    properties: Dict[str, str]
    executables: List[Executable] = field(default_factory=list)
    connections: List[ConnectionManager] = field(default_factory=list)
    variables: List[Variable] = field(default_factory=list)
    parameters: List[Parameter] = field(default_factory=list)
    constraints: List[PrecedenceConstraint] = field(default_factory=list)
    configurations: List[PackageConfiguration] = field(default_factory=list)
    event_handlers: List[str] = field(default_factory=list)
    project_connection_names: Set[str] = field(default_factory=set)
    project_connection_ids: Set[str] = field(default_factory=set)
    has_logging_options: bool = False
    logging_mode: Optional[str] = None
    configuration_filter: Optional[str] = None
    stats: PackageStats = field(default_factory=PackageStats)
    root_executable_type: Optional[str] = None
    name_declared: bool = False

    # ---- lookups ---------------------------------------------------------
    @property
    def tasks(self) -> List[Executable]:
        return [item for item in self.executables if not item.is_package]

    def executable_by_path(self, path: Optional[str]) -> Optional[Executable]:
        if not path:
            return None
        target = _normalize_path(path)
        for executable in self.executables:
            if _normalize_path(executable.path) == target:
                return executable
        return None

    def resolve_executable_reference(self, value: Optional[str]) -> Optional[Executable]:
        if not value:
            return None
        candidate = value.strip()
        normalized = _normalize_path(candidate)
        for executable in self.executables:
            if executable.dtsid and candidate.lower() == executable.dtsid.lower():
                return executable
            if _normalize_path(executable.path) == normalized:
                return executable
        # Fall back to a unique name match for links that only carry a task name.
        matches = [
            executable
            for executable in self.executables
            if executable.name.lower() == candidate.lower()
        ]
        if len(matches) == 1:
            return matches[0]
        return None

    def scope_chain(self, path: str) -> List[str]:
        """Return *path* and its ancestors, innermost first, ending at the package."""

        chain: List[str] = []
        current = _normalize_path(path)
        while current:
            chain.append(current)
            if BACKSLASH not in current:
                break
            current = current.rsplit(BACKSLASH, 1)[0]
        return chain

    def connections_in_scope(self, owner_path: str) -> List[ConnectionManager]:
        """Connection managers visible from *owner_path*, innermost scope first."""

        order = {
            _normalize_path(scope): index
            for index, scope in enumerate(self.scope_chain(owner_path))
        }
        visible = [
            connection
            for connection in self.connections
            if _normalize_path(connection.scope_path) in order
        ]
        visible.sort(key=lambda connection: order[_normalize_path(connection.scope_path)])
        return visible

    def is_project_connection(self, ref: ConnectionRef) -> bool:
        if ref.name and ref.name.lower() in self.project_connection_names:
            return True
        if ref.object_id and ref.object_id.lower() in self.project_connection_ids:
            return True
        return False

    def resolve_connection(
        self, ref: ConnectionRef
    ) -> Optional[ConnectionManager]:
        scope_connections = self.connections_in_scope(ref.owner_path)
        if ref.object_id:
            for candidate in scope_connections:
                if candidate.dtsid and candidate.dtsid.lower() == ref.object_id.lower():
                    return candidate
            for candidate in self.connections:
                if candidate.dtsid and candidate.dtsid.lower() == ref.object_id.lower():
                    return candidate
        if ref.name:
            for candidate in scope_connections:
                if candidate.name.lower() == ref.name.lower():
                    return candidate
        return None

    def resolve_variable(self, namespace: str, name: str, owner_path: str) -> Optional[Variable]:
        scopes = {_normalize_path(scope) for scope in self.scope_chain(owner_path)}
        # Innermost scope wins, mirroring how SSIS resolves variable shadowing.
        for scope in self.scope_chain(owner_path):
            for variable in self.variables:
                if _normalize_path(variable.scope_path) != _normalize_path(scope):
                    continue
                if (
                    variable.namespace.lower() == namespace.lower()
                    and variable.name.lower() == name.lower()
                ):
                    return variable
        for variable in self.variables:
            if _normalize_path(variable.scope_path) not in scopes:
                continue
            if (
                variable.namespace.lower() == namespace.lower()
                and variable.name.lower() == name.lower()
            ):
                return variable
        return None

    def iter_expressions(self) -> Iterator[ExpressionRecord]:
        for executable in self.executables:
            for prop, expression in executable.expressions.items():
                yield ExpressionRecord(executable.path, "executable", prop, expression, executable.line)
        for connection in self.connections:
            for prop, expression in connection.expressions.items():
                yield ExpressionRecord(
                    connection.scope_path, "connection", prop, expression, connection.line
                )
        for variable in self.variables:
            if variable.expression:
                yield ExpressionRecord(
                    variable.scope_path, "variable", "Expression", variable.expression, variable.line
                )
        for constraint in self.constraints:
            if constraint.expression:
                yield ExpressionRecord(
                    constraint.container_path,
                    "precedence_constraint",
                    "Expression",
                    constraint.expression,
                    constraint.line,
                )

    def variable_references(self) -> Iterator[tuple]:
        """Yield ``(namespace, name, record)`` for every variable reference found."""

        for record in self.iter_expressions():
            for namespace, name in extract_variable_references(record.expression):
                yield namespace, name, record

    def unused_connections(self) -> List[ConnectionManager]:
        used = set()
        for ref in self.connection_references():
            resolved = self.resolve_connection(ref)
            if resolved is not None:
                used.add(id(resolved))
        for configuration in self.configurations:
            path = configuration.property_path or ""
            if "Connections[" in path or "ConnectionManagers[" in path:
                name = _bracket_value(path, "ConnectionManagers") or _bracket_value(path, "Connections")
                if name:
                    for cm in self.connections:
                        if cm.name.lower() == name.strip().lower():
                            used.add(id(cm))
        return [cm for cm in self.connections if id(cm) not in used]

    def connection_references(self) -> Iterator[ConnectionRef]:
        for executable in self.executables:
            for ref in executable.connection_refs:
                yield ref


def extract_variable_references(expression: Optional[str]) -> List[tuple]:
    """Return ``(namespace, name)`` pairs referenced by an SSIS expression."""

    if not expression:
        return []
    found: List[tuple] = []
    for match in VARIABLE_REF_PATTERN.finditer(expression):
        found.append((match.group(1), match.group(2)))
    if not found and "@[" not in expression:
        for match in LEGACY_VARIABLE_REF_PATTERN.finditer(expression):
            found.append(("User", match.group(1)))
    return found


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------
class _PackageParser:
    def __init__(self, path: str) -> None:
        self.path = path
        self.stats = PackageStats()
        self.executables: List[Executable] = []
        self.connections: List[ConnectionManager] = []
        self.variables: List[Variable] = []
        self.parameters: List[Parameter] = []
        self.constraints: List[PrecedenceConstraint] = []
        self.configurations: List[PackageConfiguration] = []
        self.event_handlers: List[str] = []
        self.project_connection_names: Set[str] = set()
        self.project_connection_ids: Set[str] = set()

    def parse(self, root: ET.Element) -> SsisPackage:
        if local_name(root.tag).lower() != "executable":
            raise PackageParseError(
                "not_a_package",
                f"root element <{local_name(root.tag)}> is not a DTS:Executable package",
                line=_line(root),
            )

        attributes = _attr_map(root)
        properties = get_properties(root)
        package = SsisPackage(
            path=self.path,
            name=None,
            protection_level=None,
            protection_level_raw=None,
            attributes=attributes,
            properties=properties,
            root_executable_type=get_attr(root, "ExecutableType") or properties.get("ExecutableType"),
        )

        self._walk_executable(root, parent_path="", is_package=True, package=package)

        package.executables = self.executables
        package.connections = self.connections
        package.variables = self.variables
        package.parameters = self.parameters
        package.constraints = self.constraints
        package.configurations = self.configurations
        package.event_handlers = self.event_handlers
        package.project_connection_names = self.project_connection_names
        package.project_connection_ids = self.project_connection_ids
        package.stats = self.stats

        package.name = (package.executables[0].name if package.executables else None) or _lookup(
            properties, ["ObjectName"]
        )
        package.name_declared = bool(
            _lookup(properties, ["ObjectName"]) or attributes.get("objectname")
        )
        raw_protection = _lookup(properties, ["ProtectionLevel"])
        if raw_protection is None:
            raw_protection = _lookup(attributes, ["ProtectionLevel"])
        package.protection_level_raw = raw_protection
        if raw_protection is not None and raw_protection.strip().isdigit():
            package.protection_level = int(raw_protection.strip())

        package.logging_mode = _lookup(properties, ["LoggingMode"])
        package.configuration_filter = _lookup(properties, ["ConfigurationFilter"])
        package.has_logging_options = bool(
            child_elements(root, "LoggingOptions", "LogProviders")
        ) or package.logging_mode not in (None, "", "0")

        self._resolve_links(package)
        return package

    def _walk_executable(
        self, element: ET.Element, *, parent_path: str, is_package: bool, package: SsisPackage
    ) -> Executable:
        attributes = _attr_map(element)
        properties = get_properties(element)
        expressions = get_property_expressions(element)

        name = _lookup(properties, ["ObjectName"]) or attributes.get("objectname") or ""
        if not name:
            name = "Package" if is_package else "Unnamed"

        declared_ref = (attributes.get("refid") or "").strip()
        if declared_ref:
            path = declared_ref
        else:
            path = name if is_package else f"{parent_path}{BACKSLASH}{name}"
        object_data = first_child(element, "ObjectData")
        executable = Executable(
            name=name,
            dtsid=_lookup(attributes, ["DTSID"]) or _lookup(properties, ["DTSID"]),
            executable_type=_lookup(attributes, ["ExecutableType"])
            or _lookup(properties, ["ExecutableType"]),
            path=path,
            parent_path=parent_path,
            line=_line(element),
            attributes=attributes,
            properties=properties,
            expressions=expressions,
            connection_refs=self._collect_connection_refs(element, path),
            object_data_attributes=get_object_data_attributes(element),
            is_package=is_package,
            has_object_data=object_data is not None,
            pipeline_component_count=(
                self._count_pipeline_components(object_data) if object_data is not None else None
            ),
            element=element,
        )
        self.executables.append(executable)
        self.stats.executables += 1
        self.stats.expressions += len(expressions)

        self._collect_connection_managers(element, path)
        self._collect_variables(element, path)
        if is_package:
            self._collect_parameters(element)
            self._collect_configurations(element, path)

        containers = child_elements(element, "Executables")
        for container in containers:
            for child in child_elements(container, "Executable"):
                self._walk_executable(
                    child, parent_path=path, is_package=False, package=package
                )

        self._collect_event_handlers(element, path)
        self._collect_constraints(element, path)
        return executable

    def _collect_connection_managers(self, element: ET.Element, scope_path: str) -> None:
        candidates: List[ET.Element] = []
        for container in child_elements(element, "ConnectionManagers"):
            candidates.extend(child_elements(container, "ConnectionManager"))
        # Some exporters place package connection managers directly under the package.
        candidates.extend(child_elements(element, "ConnectionManager"))

        for candidate in candidates:
            attributes = _attr_map(candidate)
            properties = get_properties(candidate)
            if self._is_reference_only(candidate):
                continue
            name = _lookup(properties, ["ObjectName"]) or attributes.get("objectname") or ""
            connection_string = (
                _lookup(properties, ["ConnectionString"])
                or attributes.get("connectionstring")
                or get_object_data_connection_string(candidate)
                or ""
            )
            self.connections.append(
                ConnectionManager(
                    name=name,
                    dtsid=_lookup(attributes, ["DTSID"]) or _lookup(properties, ["DTSID"]),
                    creation_name=_lookup(attributes, ["CreationName"])
                    or _lookup(properties, ["CreationName"]),
                    connection_string=connection_string,
                    scope_path=scope_path,
                    properties=properties,
                    expressions=get_property_expressions(candidate),
                    line=_line(candidate),
                    element=candidate,
                )
            )
            self.stats.connection_managers += 1
            self.stats.expressions += len(get_property_expressions(candidate))

    @staticmethod
    def _is_reference_only(element: ET.Element) -> bool:
        attributes = _attr_map(element)
        has_body = bool(get_properties(element)) or bool(
            child_elements(element, "ObjectData", "ConnectionManagers")
        )
        has_name = bool(attributes.get("objectname")) or bool(attributes.get("creationname"))
        return not has_body and not has_name and bool(attributes.get("refid"))

    def _collect_variables(self, element: ET.Element, scope_path: str) -> None:
        for container in child_elements(element, "Variables"):
            for variable in child_elements(container, "Variable"):
                attributes = _attr_map(variable)
                properties = get_properties(variable)
                expressions = get_property_expressions(variable)
                name = _lookup(properties, ["ObjectName"]) or attributes.get("objectname") or ""
                namespace = _lookup(properties, ["Namespace"]) or attributes.get("namespace") or "User"
                expression = (
                    expressions.get("Expression")
                    or _lookup(properties, ["Expression"])
                    or None
                )
                value_from_child, type_from_child = get_variable_value(variable)
                self.variables.append(
                    Variable(
                        name=name,
                        namespace=namespace or "User",
                        dtsid=_lookup(attributes, ["DTSID"]),
                        value=_lookup(properties, ["Value"]) or value_from_child,
                        data_type=_lookup(properties, ["DataType"])
                        or attributes.get("datatype")
                        or type_from_child,
                        expression=expression,
                        scope_path=scope_path,
                        line=_line(variable),
                    )
                )
                self.stats.variables += 1
                if expression:
                    self.stats.expressions += 1

    def _collect_parameters(self, element: ET.Element) -> None:
        for container in child_elements(element, "Parameters", "PackageParameters"):
            for parameter in child_elements(container, "Parameter", "PackageParameter"):
                attributes = _attr_map(parameter)
                properties = get_properties(parameter)
                self.parameters.append(
                    Parameter(
                        name=_lookup(properties, ["ObjectName"])
                        or attributes.get("objectname")
                        or "",
                        data_type=_lookup(properties, ["DataType"]) or attributes.get("datatype"),
                        value=_lookup(properties, ["Value", "ParameterValue"])
                        or attributes.get("parametervalue"),
                        scope="package",
                        line=_line(parameter),
                    )
                )
                self.stats.parameters += 1

    def _collect_configurations(self, element: ET.Element, scope_path: str) -> None:
        for container in child_elements(element, "Configurations", "PackageConfigurations"):
            entries = child_elements(container, "Configuration", "PackageConfiguration")
            for entry in entries:
                self._add_configuration(entry, scope_path)

    def _add_configuration(self, entry: ET.Element, scope_path: str) -> None:
        attributes = _attr_map(entry)
        properties = get_properties(entry)
        children = child_elements(entry, "Configuration")
        if children:
            for child in children:
                self._add_configuration(child, scope_path)

        self.configurations.append(
            PackageConfiguration(
                name=_lookup(properties, ["ObjectName"])
                or attributes.get("objectname")
                or attributes.get("name")
                or "",
                config_type=_lookup(attributes, ["ConfigurationType"])
                or _lookup(properties, ["ConfigurationType"]),
                config_string=_lookup(attributes, ["ConfigurationString"])
                or _lookup(properties, ["ConfigurationString"]),
                property_path=_lookup(attributes, ["PropertyPath"])
                or _lookup(properties, ["PropertyPath"]),
                scope_path=scope_path,
                line=_line(entry),
                properties=properties,
            )
        )
        self.stats.configurations += 1

    def _collect_event_handlers(self, element: ET.Element, scope_path: str) -> None:
        for container in child_elements(element, "EventHandlers"):
            for handler in child_elements(container, "EventHandler"):
                attributes = _attr_map(handler)
                properties = get_properties(handler)
                name = (
                    _lookup(properties, ["EventName"])
                    or attributes.get("eventname")
                    or attributes.get("objectname")
                    or ""
                )
                if name:
                    self.event_handlers.append(name)
                handler_path = (attributes.get("refid") or "").strip() or (
                    f"{scope_path}.EventHandlers[{name or 'EventHandler'}]"
                )
                self._collect_connection_managers(handler, handler_path)
                self._collect_variables(handler, handler_path)
                for executables in child_elements(handler, "Executables"):
                    for child in child_elements(executables, "Executable"):
                        self._walk_executable(
                            child,
                            parent_path=handler_path,
                            is_package=False,
                            package=None,  # type: ignore[arg-type]
                        )
                self._collect_constraints(handler, handler_path)

    def _collect_constraints(self, element: ET.Element, container_path: str) -> None:
        for container in child_elements(element, "PrecedenceConstraints"):
            container_attributes = _attr_map(container)
            for constraint in child_elements(container, "PrecedenceConstraint"):
                properties = get_properties(constraint)
                expressions = get_property_expressions(constraint)
                attributes = _attr_map(constraint)
                self.constraints.append(
                    PrecedenceConstraint(
                        name=_lookup(properties, ["ObjectName"])
                        or attributes.get("objectname")
                        or "",
                        dtsid=attributes.get("dtsid"),
                        from_ref=self._constraint_endpoint(constraint, "from", container_attributes),
                        to_ref=self._constraint_endpoint(constraint, "to", container_attributes),
                        value=_lookup(properties, ["Value"]) or attributes.get("value"),
                        expression=expressions.get("Expression")
                        or _lookup(properties, ["Expression"])
                        or attributes.get("expression"),
                        evaluation_operation=_lookup(properties, ["EvaluationOperation"])
                        or attributes.get("evaluationoperation"),
                        container_path=container_path,
                        line=_line(constraint),
                    )
                )
                self.stats.precedence_constraints += 1

    @staticmethod
    def _constraint_endpoint(
        constraint: ET.Element, kind: str, container_attributes: Dict[str, str]
    ) -> Optional[str]:
        attributes = _attr_map(constraint)
        candidates = [kind, f"{kind}executable", f"{kind}path", f"{kind}ref"]
        for candidate in candidates:
            for key in (candidate, f"dts{candidate}"):
                if key in attributes and attributes[key]:
                    return attributes[key]
        properties = {name.lower(): value for name, value in get_properties(constraint).items()}
        for candidate in candidates:
            if candidate in properties and properties[candidate]:
                return properties[candidate]
        # Some exporters put the endpoints on the container rather than the entry.
        for candidate in candidates:
            for key in (candidate, f"dts{candidate}"):
                if key in container_attributes and container_attributes[key]:
                    return container_attributes[key]
        for child in child_elements(constraint, kind, f"{kind}executable"):
            ref = get_attr(child, "refId", "RefId", "DTSID", "ObjectName")
            if ref:
                return ref
            if child.text and child.text.strip():
                return child.text.strip()
        return None

    @staticmethod
    def _count_pipeline_components(object_data: ET.Element) -> int:
        components = 0
        has_pipeline = False
        for node in object_data.iter():
            name = local_name(node.tag).lower()
            if name == "pipeline":
                has_pipeline = True
            elif name in {"component", "pipelinecomponent"}:
                components += 1
        return components if (has_pipeline or components) else 0

    def _record_project_reference(
        self, raw: Optional[str], object_id: Optional[str] = None
    ) -> None:
        match = CONNECTION_REFID_PATTERN.search(raw or "")
        if match:
            self.project_connection_names.add(match.group(1).strip().lower())
        identifier = (object_id or raw or "").strip()
        if identifier.lower().endswith(":external"):
            identifier = identifier[: -len(":external")].strip()
        if is_guid(identifier):
            self.project_connection_ids.add(identifier.lower())

    def _collect_connection_refs(self, element: ET.Element, owner_path: str) -> List[ConnectionRef]:
        refs: List[ConnectionRef] = []
        seen: set = set()

        def add(ref: ConnectionRef) -> None:
            key = (ref.name, ref.object_id, ref.source, ref.property_name)
            if key in seen:
                return
            seen.add(key)
            refs.append(ref)

        properties = get_properties(element)
        attributes = _attr_map(element)
        object_data_attributes = get_object_data_attributes(element)
        for name, value in (
            list(properties.items())
            + list(attributes.items())
            + list(object_data_attributes.items())
        ):
            if name.lower() in CAPABILITY_PROPERTY_NAMES or not value.strip():
                continue
            if name.lower() in CONNECTION_PROPERTY_NAMES:
                if is_project_connection_reference(value):
                    self._record_project_reference(value)
                    continue
                add(self._make_ref(value, "property", owner_path, name, _line(element)))

        # refId attributes anywhere in this executable's own declaration.
        for key, value in element.attrib.items():
            if local_name(key).lower() != "refid" or "ConnectionManagers[" not in value:
                continue
            if is_project_connection_reference(value):
                self._record_project_reference(value)
                continue
            match = CONNECTION_REFID_PATTERN.search(value)
            if match:
                identifier = match.group(1)
                add(self._make_ref(identifier, "refid", owner_path, None, _line(element)))

        # Nested connection manager declarations that are pure references.
        for candidate in child_elements(element, "ConnectionManager"):
            if not self._is_reference_only(candidate):
                continue
            candidate_attributes = _attr_map(candidate)
            identifier = candidate_attributes.get("refid", "")
            if is_project_connection_reference(identifier):
                self._record_project_reference(identifier, candidate_attributes.get("dtsid"))
                continue
            match = CONNECTION_REFID_PATTERN.search(identifier)
            if match:
                add(
                    self._make_ref(
                        match.group(1), "refid", owner_path, None, _line(candidate)
                    )
                )

        # Data Flow components carry their connection managers as child elements.
        object_data = first_child(element, "ObjectData")
        if object_data is not None:
            for node in object_data.iter():
                if local_name(node.tag).lower() != "connection":
                    continue
                node_attributes = _attr_map(node)
                ref_id = node_attributes.get("connectionmanagerrefid")
                manager_id = node_attributes.get("connectionmanagerid")
                if is_project_connection_reference(ref_id):
                    self._record_project_reference(ref_id, manager_id)
                    continue
                raw = ref_id or manager_id
                if not raw:
                    continue
                add(self._make_ref(raw, "pipeline", owner_path, "Connection", _line(node)))

        return refs

    @staticmethod
    def _make_ref(
        raw: str,
        source: str,
        owner_path: str,
        property_name: Optional[str],
        line: Optional[int],
    ) -> ConnectionRef:
        identifier = raw.strip()
        if identifier.lower().endswith(":external"):
            identifier = identifier[: -len(":external")].strip()
        match = CONNECTION_REFID_PATTERN.search(identifier)
        if match:
            identifier = match.group(1).strip()
        if is_guid(identifier):
            return ConnectionRef(
                raw=raw,
                name=None,
                object_id=identifier,
                source=source,
                owner_path=owner_path,
                property_name=property_name,
                line=line,
            )
        return ConnectionRef(
            raw=raw,
            name=identifier,
            object_id=None,
            source=source,
            owner_path=owner_path,
            property_name=property_name,
            line=line,
        )

    @staticmethod
    def _resolve_links(package: SsisPackage) -> None:
        for constraint in package.constraints:
            resolved_from = package.resolve_executable_reference(constraint.from_ref)
            resolved_to = package.resolve_executable_reference(constraint.to_ref)
            constraint.from_path = resolved_from.path if resolved_from else None
            constraint.to_path = resolved_to.path if resolved_to else None


def parse_package_bytes(
    data: bytes, *, path: str = "<memory>", limits: Optional[SafeXmlLimits] = None
) -> SsisPackage:
    from .safe_xml import parse_bytes

    root = parse_bytes(data, source=path, limits=limits)
    return _PackageParser(path).parse(root)


def parse_package_file(path: str, *, limits: Optional[SafeXmlLimits] = None) -> SsisPackage:
    root = parse_file(path, limits=limits)
    return _PackageParser(path).parse(root)
