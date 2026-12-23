"""Tests for the package model and the tolerant .dtsx parser."""

from __future__ import annotations

from ssis_validator.package import (
    SYSTEM_VARIABLES,
    extract_variable_references,
    is_guid,
    parse_package_bytes,
)
from support import (
    DEFAULT_CONNECTION_STRING,
    connection_manager,
    constraint,
    make_package,
    task,
    variable,
)


def parse(xml: str):
    return parse_package_bytes(xml.encode("utf-8"))


def test_package_metadata_is_extracted():
    package = parse(make_package(name="Meta_Package", protection_level="2"))
    assert package.name == "Meta_Package"
    assert package.name_declared is True
    assert package.root_executable_type == "Microsoft.Package"
    assert package.protection_level == 2
    assert package.protection_level_raw == "2"
    assert package.has_logging_options is True


def test_package_without_name_is_detected():
    package = parse(make_package(name=None))
    assert package.name_declared is False


def test_protection_level_non_numeric_is_kept_raw():
    package = parse(make_package(protection_level="encrypted"))
    assert package.protection_level is None
    assert package.protection_level_raw == "encrypted"


def test_stats_count_structures():
    xml = make_package(
        connection_managers=[connection_manager("CM_A")],
        variables=[variable("V1"), variable("V2")],
        executables=[
            task("Task 1", connection="CM_A"),
            task("Task 2", connection="CM_A"),
        ],
        constraints=[constraint("Test_Package\\Task 1", "Test_Package\\Task 2")],
    )
    package = parse(xml)
    assert package.stats.executables == 3  # package + 2 tasks
    assert package.stats.connection_managers == 1
    assert package.stats.variables == 2
    assert package.stats.precedence_constraints == 1
    assert len(package.tasks) == 2


def test_connection_manager_fields_and_properties():
    xml = make_package(connection_managers=[connection_manager(
        "CM_Staging",
        connection_string="Data Source=srv;Initial Catalog=db;Password=secret;",
    )])
    package = parse(xml)
    (cm,) = package.connections
    assert cm.name == "CM_Staging"
    assert cm.creation_name == "OLEDB"
    assert "Initial Catalog=db" in cm.connection_string
    assert is_guid(cm.dtsid)
    assert cm.secret_keys == ["Password"]
    assert cm.scope_path == "Test_Package"


def test_variables_and_parameters_are_extracted():
    parameters = [
        '<DTS:Parameter DTS:ObjectName="BatchSize"><DTS:Property DTS:Name="Value">500</DTS:Property>'
        "</DTS:Parameter>"
    ]
    package = parse(
        make_package(
            variables=[variable("BatchId", value="42"), variable("Sys", namespace="System")],
            parameters=parameters,
        )
    )
    assert {(v.namespace, v.name) for v in package.variables} == {("User", "BatchId"), ("System", "Sys")}
    assert package.parameters[0].name == "BatchSize"
    assert package.stats.parameters == 1


def test_configurations_are_extracted_from_both_containers():
    entries = [
        '<DTS:Configuration DTS:ObjectName="Cfg1" DTS:ConfigurationType="1" '
        'DTS:ConfigurationString="file.dtsconfig" '
        'DTS:PropertyPath="\\Package.Variables[User::BatchId].Properties[Value]" />'
    ]
    package = parse(make_package(configurations=entries))
    (configuration,) = package.configurations
    assert configuration.name == "Cfg1"
    assert configuration.property_path.endswith("Properties[Value]")
    assert configuration.config_type == "1"


def test_precedence_endpoints_from_attributes():
    package = parse(
        make_package(
            executables=[task("Task 1"), task("Task 2")],
            constraints=[constraint("Test_Package\\Task 1", "Test_Package\\Task 2")],
        )
    )
    (link,) = package.constraints
    assert link.from_path == "Test_Package\\Task 1"
    assert link.to_path == "Test_Package\\Task 2"


def test_precedence_endpoints_from_child_elements():
    xml = make_package(
        executables=[task("Task 1"), task("Task 2")],
        constraints=[
            '<DTS:PrecedenceConstraint DTS:DTSID="{22222222-0000-4000-8000-000000000001}">'
            '<DTS:From DTS:refId="Test_Package\\Task 1"/>'
            '<DTS:To DTS:refId="Test_Package\\Task 2"/>'
            '<DTS:Property DTS:Name="Value">0</DTS:Property>'
            "</DTS:PrecedenceConstraint>"
        ],
    )
    package = parse(xml)
    (link,) = package.constraints
    assert link.from_path == "Test_Package\\Task 1"
    assert link.to_path == "Test_Package\\Task 2"


def test_precedence_endpoints_from_properties():
    xml = make_package(
        executables=[task("Task 1"), task("Task 2")],
        constraints=[
            '<DTS:PrecedenceConstraint DTS:DTSID="{33333333-0000-4000-8000-000000000001}">'
            '<DTS:Property DTS:Name="From">Test_Package\\Task 1</DTS:Property>'
            '<DTS:Property DTS:Name="To">Test_Package\\Task 2</DTS:Property>'
            '<DTS:Property DTS:Name="Value">0</DTS:Property>'
            "</DTS:PrecedenceConstraint>"
        ],
    )
    package = parse(xml)
    (link,) = package.constraints
    assert link.from_path == "Test_Package\\Task 1"
    assert link.to_path == "Test_Package\\Task 2"


def test_nested_container_builds_logical_paths():
    container = (
        '<DTS:Executable DTS:ExecutableType="STOCK:SEQUENCE" DTS:ObjectName="Seq" '
        'DTS:DTSID="{44444444-0000-4000-8000-000000000001}">'
        '<DTS:Property DTS:Name="Description">Container.</DTS:Property>'
        "<DTS:Executables>"
        '<DTS:Executable DTS:ExecutableType="Microsoft.ExecuteSQLTask" DTS:ObjectName="Inner" '
        'DTS:DTSID="{44444444-0000-4000-8000-000000000002}">'
        '<DTS:Property DTS:Name="Description">Inner task.</DTS:Property>'
        "</DTS:Executable>"
        "</DTS:Executables>"
        "</DTS:Executable>"
    )
    package = parse(make_package(executables=[container]))
    paths = [executable.path for executable in package.executables]
    assert "Test_Package\\Seq" in paths
    assert "Test_Package\\Seq\\Inner" in paths
    inner = package.executable_by_path("Test_Package\\Seq\\Inner")
    assert inner is not None
    assert inner.parent_path == "Test_Package\\Seq"


def test_connection_reference_from_property():
    package = parse(
        make_package(
            connection_managers=[connection_manager("CM_A")],
            executables=[task("Task 1", connection="CM_A")],
        )
    )
    (ref,) = list(package.connection_references())
    assert ref.name == "CM_A"
    assert ref.property_name == "Connection"
    assert package.resolve_connection(ref) is not None


def test_connection_reference_by_guid():
    target_id = "{55555555-0000-4000-8000-000000000001}"
    package = parse(
        make_package(
            connection_managers=[connection_manager("CM_A", dtsid=target_id)],
            executables=[task("Task 1", connection=target_id)],
        )
    )
    (ref,) = list(package.connection_references())
    assert ref.object_id == target_id
    resolved = package.resolve_connection(ref)
    assert resolved is not None and resolved.name == "CM_A"


def test_connection_reference_from_refid_element():
    xml = make_package(
        connection_managers=[connection_manager("CM_A")],
        executables=[
            '<DTS:Executable DTS:ExecutableType="Microsoft.Pipeline" DTS:ObjectName="Flow" '
            'DTS:DTSID="{66666666-0000-4000-8000-000000000001}">'
            '<DTS:Property DTS:Name="Description">Flow.</DTS:Property>'
            '<DTS:Property DTS:Name="FailPackageOnFailure">1</DTS:Property>'
            '<DTS:ConnectionManager DTS:refId="Package.ConnectionManagers[CM_A]" />'
            "</DTS:Executable>"
        ],
    )
    package = parse(xml)
    refs = [ref for ref in package.connection_references() if ref.name == "CM_A"]
    assert refs and refs[0].source == "refid"


def test_task_local_connection_shadows_package_connection():
    local = connection_manager(
        "CM_A",
        connection_string="Data Source=archive;Initial Catalog=archive;Provider=SQLNCLI11.1;Integrated Security=SSPI;",
    )
    xml = make_package(
        connection_managers=[connection_manager("CM_A")],
        executables=[
            '<DTS:Executable DTS:ExecutableType="Microsoft.ExecuteSQLTask" DTS:ObjectName="Task 1" '
            'DTS:DTSID="{77777777-0000-4000-8000-000000000001}">'
            '<DTS:Property DTS:Name="Description">Uses a local connection.</DTS:Property>'
            '<DTS:Property DTS:Name="FailPackageOnFailure">1</DTS:Property>'
            '<DTS:Property DTS:Name="Connection">CM_A</DTS:Property>'
            f"<DTS:ConnectionManagers>{local}</DTS:ConnectionManagers>"
            "</DTS:Executable>"
        ],
    )
    package = parse(xml)
    (ref,) = list(package.connection_references())
    resolved = package.resolve_connection(ref)
    assert resolved is not None
    assert "archive" in resolved.connection_string
    assert resolved.scope_path == "Test_Package\\Task 1"


def test_unused_connections_are_reported():
    package = parse(
        make_package(
            connection_managers=[connection_manager("CM_Used"), connection_manager("CM_Unused")],
            executables=[task("Task 1", connection="CM_Used")],
        )
    )
    unused = [cm.name for cm in package.unused_connections()]
    assert unused == ["CM_Unused"]


def test_variable_resolution_respects_scope_chain():
    package = parse(
        make_package(
            variables=[variable("PackageVar")],
            executables=[
                '<DTS:Executable DTS:ExecutableType="STOCK:SEQUENCE" DTS:ObjectName="Seq" '
                'DTS:DTSID="{88888888-0000-4000-8000-000000000001}">'
                '<DTS:Property DTS:Name="Description">Container.</DTS:Property>'
                "<DTS:Variables>"
                + variable("InnerVar")
                + "</DTS:Variables>"
                "<DTS:Executables>"
                '<DTS:Executable DTS:ExecutableType="Microsoft.ExecuteSQLTask" DTS:ObjectName="Inner" '
                'DTS:DTSID="{88888888-0000-4000-8000-000000000002}">'
                '<DTS:Property DTS:Name="Description">Inner.</DTS:Property>'
                '<DTS:Property DTS:Name="FailPackageOnFailure">1</DTS:Property>'
                "</DTS:Executable>"
                "</DTS:Executables>"
                "</DTS:Executable>"
            ],
        )
    )
    inner_path = "Test_Package\\Seq\\Inner"
    assert package.resolve_variable("User", "InnerVar", inner_path) is not None
    assert package.resolve_variable("User", "PackageVar", inner_path) is not None
    assert package.resolve_variable("User", "Missing", inner_path) is None


def test_scope_chain_is_innermost_first():
    package = parse(make_package())
    assert package.scope_chain("Test_Package\\A\\B") == [
        "Test_Package\\A\\B",
        "Test_Package\\A",
        "Test_Package",
    ]


def test_pipeline_component_count():
    empty_flow = (
        '<DTS:Executable DTS:ExecutableType="Microsoft.Pipeline" DTS:ObjectName="Empty" '
        'DTS:DTSID="{99999999-0000-4000-8000-000000000001}">'
        '<DTS:Property DTS:Name="Description">Empty flow.</DTS:Property>'
        "<DTS:ObjectData><pipeline><components></components></pipeline></DTS:ObjectData>"
        "</DTS:Executable>"
    )
    full_flow = (
        '<DTS:Executable DTS:ExecutableType="Microsoft.Pipeline" DTS:ObjectName="Full" '
        'DTS:DTSID="{99999999-0000-4000-8000-000000000002}">'
        '<DTS:Property DTS:Name="Description">Full flow.</DTS:Property>'
        "<DTS:ObjectData><pipeline><components>"
        '<component name="A"/><component name="B"/>'
        "</components></pipeline></DTS:ObjectData>"
        "</DTS:Executable>"
    )
    package = parse(make_package(executables=[empty_flow, full_flow]))
    assert package.executable_by_path("Test_Package\\Empty").pipeline_component_count == 0
    assert package.executable_by_path("Test_Package\\Full").pipeline_component_count == 2


def test_expressions_are_collected_across_owners():
    xml = make_package(
        connection_managers=[
            connection_manager(
                "CM_A",
                extra='<DTS:PropertyExpression DTS:Name="ConnectionString">@[User::Cs]</DTS:PropertyExpression>',
            )
        ],
        variables=[
            variable(
                "V",
                extra='<DTS:PropertyExpression DTS:Name="Expression">@[User::Other]</DTS:PropertyExpression>',
            )
        ],
        executables=[task("Task 1", connection="CM_A")],
    )
    package = parse(xml)
    kinds = {record.owner_kind for record in package.iter_expressions()}
    assert {"connection", "variable"} <= kinds


def test_parse_is_tolerant_of_unprefixed_elements():
    xml = """<?xml version="1.0" encoding="utf-8"?>
<Executable ExecutableType="Microsoft.Package" ObjectName="Plain">
  <Property Name="ProtectionLevel">0</Property>
  <Property Name="Description">Plain package.</Property>
  <ConnectionManagers>
    <ConnectionManager ObjectName="CM_A" CreationName="OLEDB" DTSID="{aaaaaaaa-1111-4000-8000-000000000001}">
      <Property Name="ConnectionString">Data Source=srv;Initial Catalog=db;Provider=SQLNCLI11.1;Integrated Security=SSPI;</Property>
    </ConnectionManager>
  </ConnectionManagers>
  <Executables>
    <Executable ExecutableType="Microsoft.ExecuteSQLTask" ObjectName="Task 1" DTSID="{aaaaaaaa-1111-4000-8000-000000000002}">
      <Property Name="Description">Task.</Property>
      <Property Name="Connection">CM_A</Property>
    </Executable>
  </Executables>
</Executable>
"""
    package = parse(xml)
    assert package.name == "Plain"
    assert package.connections[0].name == "CM_A"
    assert package.tasks[0].name == "Task 1"
    (ref,) = list(package.connection_references())
    assert package.resolve_connection(ref).name == "CM_A"


def test_attribute_lookup_is_case_insensitive():
    xml = (
        '<DTS:Executable xmlns:DTS="x" dts:executabletype="Microsoft.Package" '
        'dts:objectname="Casey">'
        '<DTS:Property DTS:Name="PROTECTIONLEVEL">0</DTS:Property>'
        "</DTS:Executable>"
    )
    package = parse(xml)
    assert package.name == "Casey"
    assert package.protection_level == 0


def test_resolve_executable_reference_by_guid_and_name():
    package = parse(make_package(executables=[task("Task 1", dtsid="{bbbbbbbb-0000-4000-8000-000000000001}")]))
    assert package.resolve_executable_reference("Task 1").path == "Test_Package\\Task 1"
    assert (
        package.resolve_executable_reference("{BBBBBBBB-0000-4000-8000-000000000001}").path
        == "Test_Package\\Task 1"
    )
    assert package.resolve_executable_reference("Ghost") is None


def test_guid_detection():
    assert is_guid("{12345678-1234-1234-1234-1234567890ab}")
    assert is_guid("12345678-1234-1234-1234-1234567890ab")
    assert not is_guid("not-a-guid")
    assert not is_guid("")


def test_extract_variable_references_qualified_and_legacy():
    assert extract_variable_references('@[User::BatchId] + @[System::TaskName]') == [
        ("User", "BatchId"),
        ("System", "TaskName"),
    ]
    assert extract_variable_references("@LegacyVar") == [("User", "LegacyVar")]
    assert extract_variable_references("") == []
    assert extract_variable_references(None) == []


def test_system_variable_catalog_is_non_empty_and_documented():
    for name in ("TaskName", "PackageName", "ErrorCode", "ExecutionInstanceGUID"):
        assert name in SYSTEM_VARIABLES


def test_root_element_that_is_not_executable_is_rejected():
    import pytest

    from ssis_validator.errors import PackageParseError

    with pytest.raises(PackageParseError) as excinfo:
        parse('<?xml version="1.0"?><Project/>')
    assert excinfo.value.reason == "not_a_package"


def test_connection_string_from_attribute_is_supported():
    xml = make_package(
        connection_managers=[
            '<DTS:ConnectionManager DTS:CreationName="OLEDB" DTS:ObjectName="CM_Attr" '
            'DTS:DTSID="{cccccccc-0000-4000-8000-000000000001}" '
            f'DTS:ConnectionString="{DEFAULT_CONNECTION_STRING}" />'
        ]
    )
    package = parse(xml)
    assert package.connections[0].connection_string == DEFAULT_CONNECTION_STRING
