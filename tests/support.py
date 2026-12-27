"""Shared test helpers: build isolated .dtsx fixtures and analyze them.

``make_package()`` returns a *clean* package (no findings).  Tests insert one
fault at a time, so an expected finding set is unambiguous.
"""

from __future__ import annotations

import itertools
import os
from typing import Iterable, List, Optional

from ssis_validator.engine import AnalysisOptions, analyze
from ssis_validator.models import Report, Severity

SAMPLES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")

_counter = itertools.count(1)

DEFAULT_CONNECTION_STRING = (
    "Data Source=localhost;Initial Catalog=Staging;Provider=SQLNCLI11.1;Integrated Security=SSPI;"
)


def guid() -> str:
    value = next(_counter)
    return "{%08x-0000-4000-8000-%012x}" % (value, value)


def task(
    name: str,
    *,
    executable_type: str = "Microsoft.ExecuteSQLTask",
    dtsid: Optional[str] = None,
    description: str = "Performs one unit of work.",
    connection: Optional[str] = None,
    extra: str = "",
    omit_dtsid: bool = False,
    fail_package_on_failure: bool = True,
) -> str:
    attributes = [f'DTS:ExecutableType="{executable_type}"', f'DTS:ObjectName="{name}"']
    if not omit_dtsid:
        attributes.append(f'DTS:DTSID="{dtsid or guid()}"')
    body: List[str] = []
    if description is not None:
        body.append(f'<DTS:Property DTS:Name="Description">{description}</DTS:Property>')
    if connection:
        body.append(f'<DTS:Property DTS:Name="Connection">{connection}</DTS:Property>')
    body.append('<DTS:Property DTS:Name="SqlStatementSource">SELECT 1</DTS:Property>')
    if fail_package_on_failure:
        body.append('<DTS:Property DTS:Name="FailPackageOnFailure">1</DTS:Property>')
    if extra:
        body.append(extra)
    return (
        f"<DTS:Executable {' '.join(attributes)}>\n      "
        + "\n      ".join(body)
        + "\n    </DTS:Executable>"
    )


def connection_manager(
    name: str,
    *,
    creation_name: Optional[str] = "OLEDB",
    connection_string: str = DEFAULT_CONNECTION_STRING,
    dtsid: Optional[str] = None,
    extra: str = "",
) -> str:
    attributes = [f'DTS:ObjectName="{name}"', f'DTS:DTSID="{dtsid or guid()}"']
    if creation_name is not None:
        attributes.append(f'DTS:CreationName="{creation_name}"')
    body = [f'<DTS:Property DTS:Name="ObjectName">{name}</DTS:Property>']
    body.append(f'<DTS:Property DTS:Name="ConnectionString">{connection_string}</DTS:Property>')
    if extra:
        body.append(extra)
    return (
        f"<DTS:ConnectionManager {' '.join(attributes)}>\n      "
        + "\n      ".join(body)
        + "\n    </DTS:ConnectionManager>"
    )


def variable(
    name: str,
    *,
    namespace: str = "User",
    value: str = "0",
    dtsid: Optional[str] = None,
    extra: str = "",
) -> str:
    body = [
        f'<DTS:Property DTS:Name="Namespace">{namespace}</DTS:Property>',
        f'<DTS:Property DTS:Name="Value">{value}</DTS:Property>',
    ]
    if extra:
        body.append(extra)
    return (
        f'<DTS:Variable DTS:DTSID="{dtsid or guid()}" DTS:ObjectName="{name}">\n      '
        + "\n      ".join(body)
        + "\n    </DTS:Variable>"
    )


def constraint(
    source: str,
    target: str,
    *,
    value: Optional[str] = "0",
    dtsid: Optional[str] = None,
    name: str = "Constraint",
    evaluation_operation: Optional[str] = "0",
    expression: Optional[str] = None,
) -> str:
    body: List[str] = []
    if value is not None:
        body.append(f'<DTS:Property DTS:Name="Value">{value}</DTS:Property>')
    if evaluation_operation is not None:
        body.append(
            f'<DTS:Property DTS:Name="EvaluationOperation">{evaluation_operation}</DTS:Property>'
        )
    if expression is not None:
        body.append(f'<DTS:PropertyExpression DTS:Name="Expression">{expression}</DTS:PropertyExpression>')
    inner = "\n      ".join(body)
    return (
        f'<DTS:PrecedenceConstraint DTS:DTSID="{dtsid or guid()}" DTS:ObjectName="{name}" '
        f'DTS:From="{source}" DTS:To="{target}">\n      {inner}\n    </DTS:PrecedenceConstraint>'
    )


def make_package(
    *,
    name: Optional[str] = "Test_Package",
    executable_type: Optional[str] = "Microsoft.Package",
    dtsid: Optional[str] = None,
    package_attributes: str = "",
    package_properties: str = "",
    versions: bool = True,
    protection_level: Optional[str] = "0",
    logging_mode: Optional[str] = "1",
    description: Optional[str] = "Package used by the automated test suite.",
    connection_managers: Iterable[str] = (),
    variables: Iterable[str] = (),
    parameters: Iterable[str] = (),
    parameters_container: str = "Parameters",
    configurations: Iterable[str] = (),
    executables: Optional[Iterable[str]] = None,
    constraints: Iterable[str] = (),
    event_handlers: Optional[Iterable[str]] = None,
) -> str:
    attributes = []
    if executable_type is not None:
        attributes.append(f'DTS:ExecutableType="{executable_type}"')
    if name is not None:
        attributes.append(f'DTS:ObjectName="{name}"')
    attributes.append(f'DTS:DTSID="{dtsid or guid()}"')
    attributes.append('DTS:PackageType="5"')
    if package_attributes:
        attributes.append(package_attributes)

    properties: List[str] = []
    if versions:
        properties.extend(
            [
                '<DTS:Property DTS:Name="PackageFormatVersion">8</DTS:Property>',
                '<DTS:Property DTS:Name="VersionMajor">1</DTS:Property>',
                '<DTS:Property DTS:Name="VersionMinor">0</DTS:Property>',
                '<DTS:Property DTS:Name="VersionBuild">1</DTS:Property>',
            ]
        )
    if protection_level is not None:
        properties.append(f'<DTS:Property DTS:Name="ProtectionLevel">{protection_level}</DTS:Property>')
    if logging_mode is not None:
        properties.append(f'<DTS:Property DTS:Name="LoggingMode">{logging_mode}</DTS:Property>')
    if description is not None:
        properties.append(f'<DTS:Property DTS:Name="Description">{description}</DTS:Property>')
    if package_properties:
        properties.append(package_properties)

    if executables is None:
        executables = [task("Task 1")]
    if event_handlers is None:
        event_handlers = [
            '<DTS:EventHandler DTS:DTSID="%s" DTS:ObjectName="OnError">'
            '<DTS:Property DTS:Name="EventName">OnError</DTS:Property>'
            "</DTS:EventHandler>" % guid()
        ]

    blocks: List[str] = ["<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
                         f"<DTS:Executable xmlns:DTS=\"www.microsoft.com/SqlServer/Dts\" "
                         f"{' '.join(attributes)}>"]
    blocks.extend(f"  {prop}" for prop in properties)
    if connection_managers:
        blocks.append("  <DTS:ConnectionManagers>\n    " + "\n    ".join(connection_managers) + "\n  </DTS:ConnectionManagers>")
    if variables:
        blocks.append("  <DTS:Variables>\n    " + "\n    ".join(variables) + "\n  </DTS:Variables>")
    if parameters:
        blocks.append(
            f"  <DTS:{parameters_container}>\n    "
            + "\n    ".join(parameters)
            + f"\n  </DTS:{parameters_container}>"
        )
    if configurations:
        blocks.append(
            "  <DTS:Configurations>\n    " + "\n    ".join(configurations) + "\n  </DTS:Configurations>"
        )
    executables = list(executables)
    if executables:
        blocks.append("  <DTS:Executables>\n    " + "\n    ".join(executables) + "\n  </DTS:Executables>")
    constraints = list(constraints)
    if constraints:
        blocks.append(
            "  <DTS:PrecedenceConstraints>\n    "
            + "\n    ".join(constraints)
            + "\n  </DTS:PrecedenceConstraints>"
        )
    event_handlers = list(event_handlers)
    if event_handlers:
        blocks.append(
            "  <DTS:EventHandlers>\n    " + "\n    ".join(event_handlers) + "\n  </DTS:EventHandlers>"
        )
    blocks.append("</DTS:Executable>")
    return "\n".join(blocks) + "\n"


def analyze_xml(xml: str, tmp_path, **option_kwargs) -> Report:
    path = os.path.join(str(tmp_path), "package.dtsx")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(xml)
    options = AnalysisOptions(**option_kwargs)
    return analyze([path], options)


def rule_ids(report: Report) -> List[str]:
    return sorted(finding.rule_id for finding in report.all_findings())


def rule_id_set(report: Report) -> set:
    return set(rule_ids(report))


def findings_named(report: Report, rule_id: str):
    return [finding for finding in report.all_findings() if finding.rule_id == rule_id]


def severities(report: Report) -> List[str]:
    return [finding.severity.value for finding in report.all_findings()]


def option(**kwargs) -> AnalysisOptions:
    return AnalysisOptions(**kwargs)


def severity(value: str) -> Severity:
    return Severity.parse(value)
