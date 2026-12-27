"""Regression tests for the XML shape Visual Studio / SSDT actually saves.

The fixtures here model ``PackageFormatVersion`` 8 packages: connection
strings live inside ``DTS:ObjectData``, Execute SQL tasks keep their state in
``SQLTask:SqlTaskData`` attributes, and Data Flow components declare their
connection managers through nested ``<connection>`` elements.
"""

from __future__ import annotations

import json
from xml.sax.saxutils import quoteattr

import pytest

from ssis_validator.package import parse_package_bytes
from support import (
    analyze_xml,
    findings_named,
    guid,
    make_package,
    rule_id_set,
    task,
)

INTEGRATED = (
    "Data Source=.;Initial Catalog=DW;Provider=SQLNCLI11.1;"
    "Integrated Security=SSPI;Auto Translate=False;"
)
SQL_AUTH = (
    "Data Source=.;Initial Catalog=DW;Provider=SQLNCLI11.1;"
    "User ID=sa;Password=FakePass1!;"
)
SECRET = "FakePass1!"


def parse(xml: str):
    return parse_package_bytes(xml.encode("utf-8"))


def real_connection_manager(
    name: str,
    *,
    connection_string: str = INTEGRATED,
    creation_name: str = "OLEDB",
    dtsid: str | None = None,
    extra: str = "",
) -> str:
    return (
        f"<DTS:ConnectionManager DTS:ObjectName={quoteattr(name)} "
        f"DTS:CreationName={quoteattr(creation_name)} "
        f"DTS:DTSID={quoteattr(dtsid or guid())}>"
        "<DTS:ObjectData>"
        f"<DTS:ConnectionManager DTS:ConnectionString={quoteattr(connection_string)} />"
        "</DTS:ObjectData>"
        f"{extra}"
        "</DTS:ConnectionManager>"
    )


def real_sql_task(
    name: str,
    *,
    connection: str | None = None,
    sql: str = "SELECT 1",
    dtsid: str | None = None,
    description: str = "Performs one unit of work.",
    fail_package_on_failure: bool = True,
) -> str:
    attributes = [
        'DTS:ExecutableType="Microsoft.ExecuteSQLTask"',
        f"DTS:ObjectName={quoteattr(name)}",
        f"DTS:DTSID={quoteattr(dtsid or guid())}",
    ]
    properties = [f'<DTS:Property DTS:Name="Description">{description}</DTS:Property>']
    if fail_package_on_failure:
        properties.append('<DTS:Property DTS:Name="FailPackageOnFailure">1</DTS:Property>')
    connection_attribute = (
        f" SQLTask:Connection={quoteattr(connection)}" if connection else ""
    )
    return (
        f"<DTS:Executable {' '.join(attributes)}>"
        + "".join(properties)
        + "<DTS:ObjectData>"
        + '<SQLTask:SqlTaskData xmlns:SQLTask="www.microsoft.com/sqlserver/dts/tasks/sqltask"'
        + connection_attribute
        + f" SQLTask:SqlStatementSource={quoteattr(sql)} />"
        + "</DTS:ObjectData>"
        + "</DTS:Executable>"
    )


def real_pipeline_task(name: str, *refs: str, dtsid: str | None = None) -> str:
    components = []
    for index, ref in enumerate(refs or ("",), start=1):
        connections = ""
        if ref:
            connections = (
                "<connections><connection "
                f"connectionManagerID={quoteattr(ref)} "
                f"connectionManagerRefId={quoteattr(ref)} "
                'name="OleDbConnection" /></connections>'
            )
        components.append(
            f'<component name="Component {index}" componentClassID="Microsoft.OLEDBSource">'
            f"{connections}</component>"
        )
    return (
        "<DTS:Executable "
        'DTS:ExecutableType="Microsoft.Pipeline" '
        f"DTS:ObjectName={quoteattr(name)} DTS:DTSID={quoteattr(dtsid or guid())}>"
        '<DTS:Property DTS:Name="Description">Loads data.</DTS:Property>'
        '<DTS:Property DTS:Name="FailPackageOnFailure">1</DTS:Property>'
        "<DTS:ObjectData><pipeline><components>"
        + "".join(components)
        + "</components></pipeline></DTS:ObjectData>"
        "</DTS:Executable>"
    )


def real_event_handler(name: str, *executables: str) -> str:
    return (
        f"<DTS:EventHandler DTS:EventName={quoteattr(name)} "
        f"DTS:ObjectName={quoteattr(name)} DTS:DTSID={quoteattr(guid())}>"
        "<DTS:Executables>"
        + "".join(executables)
        + "</DTS:Executables>"
        "</DTS:EventHandler>"
    )


# ---------------------------------------------------------------------------
# The four reproduced defects
# ---------------------------------------------------------------------------
def test_real_connection_string_and_sql_task_connection_are_understood(tmp_path):
    connection_id = guid()
    xml = make_package(
        protection_level=None,
        connection_managers=[
            real_connection_manager("DW", dtsid=connection_id),
        ],
        executables=[real_sql_task("Load DW", connection=connection_id)],
    )

    package = parse(xml)
    assert package.connections[0].connection_string == INTEGRATED
    assert rule_id_set(analyze_xml(xml, tmp_path)) == set()


def test_real_plaintext_password_is_reported_and_never_printed(tmp_path):
    connection_id = guid()
    xml = make_package(
        protection_level=None,
        connection_managers=[
            real_connection_manager("DW", connection_string=SQL_AUTH, dtsid=connection_id),
        ],
        executables=[real_sql_task("Load DW", connection=connection_id)],
    )

    report = analyze_xml(xml, tmp_path)
    ids = rule_id_set(report)
    assert "SSV601" in ids
    assert "SSV605" in ids
    assert SECRET not in json.dumps(report.to_dict())


def test_data_flow_component_reference_to_missing_connection_is_reported(tmp_path):
    connection_id = guid()
    xml = make_package(
        protection_level=None,
        connection_managers=[
            real_connection_manager("DW", dtsid=connection_id),
        ],
        executables=[
            real_pipeline_task(
                "Load Orders",
                "Package.ConnectionManagers[DW]",
                "Package.ConnectionManagers[CM_Ghost]",
            )
        ],
    )

    report = analyze_xml(xml, tmp_path)
    ids = rule_id_set(report)
    assert "SSV106" in ids
    assert "SSV105" not in ids
    (finding,) = findings_named(report, "SSV106")
    assert "CM_Ghost" in finding.message


def test_real_sql_task_statement_is_scanned_for_credentials(tmp_path):
    xml = make_package(
        protection_level=None,
        executables=[
            real_sql_task(
                "Create Login",
                sql="CREATE LOGIN bob WITH PASSWORD = 'FakePass1!'",
            )
        ],
    )

    report = analyze_xml(xml, tmp_path)
    assert "SSV603" in rule_id_set(report)
    assert SECRET not in json.dumps(report.to_dict())


# ---------------------------------------------------------------------------
# The same mistake in other parts of the format
# ---------------------------------------------------------------------------
def test_real_variable_value_and_data_type_are_extracted():
    declaration = (
        f'<DTS:Variable DTS:ObjectName="BatchId" DTS:Namespace="User" '
        f'DTS:DTSID={quoteattr(guid())}>'
        '<DTS:VariableValue DTS:DataType="8">42</DTS:VariableValue>'
        "</DTS:Variable>"
    )
    package = parse(make_package(variables=[declaration]))
    (variable,) = package.variables
    assert variable.value == "42"
    assert variable.data_type == "8"


def test_real_package_parameters_are_extracted_and_resolve(tmp_path):
    parameter = (
        f'<DTS:PackageParameter DTS:ObjectName="ProcessName" DTS:DataType="8" '
        f'DTS:DTSID={quoteattr(guid())}>'
        '<DTS:Property DTS:Name="ParameterValue">CustomerETL</DTS:Property>'
        "</DTS:PackageParameter>"
    )
    expression = (
        '<DTS:PropertyExpression DTS:Name="SqlStatementSource">'
        "@[$Package::ProcessName]</DTS:PropertyExpression>"
    )
    xml = make_package(
        parameters=[parameter],
        parameters_container="PackageParameters",
        executables=[task("Task 1", extra=expression)],
    )

    package = parse(xml)
    (parsed,) = package.parameters
    assert parsed.name == "ProcessName"
    assert parsed.data_type == "8"
    assert parsed.value == "CustomerETL"
    assert rule_id_set(analyze_xml(xml, tmp_path)) == set()


def test_event_handler_executables_are_scanned_for_connection_use(tmp_path):
    used_id = guid()
    missing_id = guid()
    xml = make_package(
        protection_level=None,
        connection_managers=[real_connection_manager("DW", dtsid=used_id)],
        executables=[task("Task 1")],
        event_handlers=[
            real_event_handler(
                "OnError",
                real_sql_task("Log Error", connection=used_id),
                real_sql_task("Notify Missing", connection=missing_id),
            )
        ],
    )

    report = analyze_xml(xml, tmp_path)
    ids = rule_id_set(report)
    assert "SSV105" not in ids
    assert "SSV106" in ids


def test_project_connection_manager_reference_is_not_treated_as_missing(tmp_path):
    xml = make_package(
        protection_level=None,
        executables=[
            real_pipeline_task(
                "Load Orders", "Project.ConnectionManagers[Project Wide Connection]"
            )
        ],
    )
    assert rule_id_set(analyze_xml(xml, tmp_path)) == set()


def test_sql_task_referencing_project_connection_guid_is_not_missing(tmp_path):
    project_id = guid()
    pipeline = (
        '<DTS:Executable DTS:ExecutableType="Microsoft.Pipeline" '
        f'DTS:ObjectName="Flow" DTS:DTSID={quoteattr(guid())}>'
        '<DTS:Property DTS:Name="Description">Flow.</DTS:Property>'
        '<DTS:Property DTS:Name="FailPackageOnFailure">1</DTS:Property>'
        "<DTS:ObjectData><pipeline><components>"
        '<component name="Source" componentClassID="Microsoft.OLEDBSource">'
        "<connections><connection "
        f"connectionManagerID={quoteattr(project_id + ':external')} "
        'connectionManagerRefId="Project.ConnectionManagers[Project Wide]" '
        'name="OleDbConnection" /></connections>'
        "</component></components></pipeline></DTS:ObjectData>"
        "</DTS:Executable>"
    )
    xml = make_package(
        protection_level=None,
        executables=[pipeline, real_sql_task("Load", connection=project_id)],
    )

    assert "SSV106" not in rule_id_set(analyze_xml(xml, tmp_path))


@pytest.mark.parametrize(
    "creation_name,connection_string",
    [
        ("FLATFILE", r"C:\inbound\orders.csv"),
        ("ADO.NET", SQL_AUTH),
    ],
)
def test_real_connection_strings_for_other_providers(tmp_path, creation_name, connection_string):
    connection_id = guid()
    xml = make_package(
        protection_level=None,
        connection_managers=[
            real_connection_manager(
                "Source",
                creation_name=creation_name,
                connection_string=connection_string,
                dtsid=connection_id,
            )
        ],
        executables=[real_sql_task("Load", connection=connection_id)],
    )

    package = parse(xml)
    assert package.connections[0].connection_string == connection_string
    ids = rule_id_set(analyze_xml(xml, tmp_path))
    assert "SSV104" not in ids
    if "Password=" in connection_string:
        assert "SSV601" in ids


def test_execute_package_task_is_a_known_builtin_type(tmp_path):
    xml = make_package(
        protection_level=None,
        executables=[
            task("Child package", executable_type="Microsoft.ExecutePackageTask")
        ],
    )
    assert "SSV008" not in rule_id_set(analyze_xml(xml, tmp_path))


def test_real_precedence_constraint_attributes_default_to_success(tmp_path):
    constraint = (
        f'<DTS:PrecedenceConstraint DTS:DTSID={quoteattr(guid())} '
        'DTS:ObjectName="Task 1 -> Task 2" '
        'DTS:From="Test_Package\\Task 1" DTS:To="Test_Package\\Task 2" />'
    )
    xml = make_package(
        executables=[task("Task 1"), task("Task 2")],
        constraints=[constraint],
    )
    assert rule_id_set(analyze_xml(xml, tmp_path)) == set()


def test_real_refids_resolve_precedence_constraints_and_task_paths(tmp_path):
    package_id = guid()
    task_one_id = guid()
    task_two_id = guid()
    xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<DTS:Executable xmlns:DTS="www.microsoft.com/SqlServer/Dts" '
        'DTS:refId="Package" DTS:ExecutableType="Microsoft.Package" '
        f'DTS:ObjectName="LoadCustomerData" DTS:DTSID={quoteattr(package_id)} '
        'DTS:PackageType="5">'
        '<DTS:Property DTS:Name="PackageFormatVersion">8</DTS:Property>'
        '<DTS:Property DTS:Name="ProtectionLevel">0</DTS:Property>'
        '<DTS:Property DTS:Name="LoggingMode">1</DTS:Property>'
        '<DTS:Property DTS:Name="Description">Real package.</DTS:Property>'
        "<DTS:Executables>"
        '<DTS:Executable DTS:refId="Package\\Task 1" '
        'DTS:ExecutableType="Microsoft.ExecuteSQLTask" '
        f'DTS:ObjectName="Task 1" DTS:DTSID={quoteattr(task_one_id)}>'
        '<DTS:Property DTS:Name="Description">One.</DTS:Property>'
        '<DTS:Property DTS:Name="FailPackageOnFailure">1</DTS:Property>'
        "</DTS:Executable>"
        '<DTS:Executable DTS:refId="Package\\Task 2" '
        'DTS:ExecutableType="Microsoft.ExecuteSQLTask" '
        f'DTS:ObjectName="Task 2" DTS:DTSID={quoteattr(task_two_id)}>'
        '<DTS:Property DTS:Name="Description">Two.</DTS:Property>'
        '<DTS:Property DTS:Name="FailPackageOnFailure">1</DTS:Property>'
        "</DTS:Executable>"
        "</DTS:Executables>"
        "<DTS:PrecedenceConstraints>"
        f'<DTS:PrecedenceConstraint DTS:DTSID={quoteattr(guid())} '
        'DTS:ObjectName="Task 1 -> Task 2" '
        'DTS:From="Package\\Task 1" DTS:To="Package\\Task 2" />'
        "</DTS:PrecedenceConstraints>"
        "<DTS:EventHandlers>"
        '<DTS:EventHandler DTS:EventName="OnError" DTS:ObjectName="OnError" '
        f'DTS:DTSID={quoteattr(guid())} />'
        "</DTS:EventHandlers>"
        "</DTS:Executable>"
    )

    package = parse(xml)
    assert [executable.path for executable in package.executables] == [
        "Package",
        "Package\\Task 1",
        "Package\\Task 2",
    ]
    assert rule_id_set(analyze_xml(xml, tmp_path)) == set()
