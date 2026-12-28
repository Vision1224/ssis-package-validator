"""Rule tests: package configuration and protection levels (SSV4xx)."""

from __future__ import annotations

import json

import pytest

from ssis_validator.rules.configuration import parse_property_path
from support import (
    analyze_xml,
    connection_manager,
    findings_named,
    make_package,
    rule_id_set,
    task,
    variable,
)


def config(name: str, path: str, *, config_type: str = "1", source: str = "C:\\ssis\\pkg.dtsconfig") -> str:
    return (
        f'<DTS:Configuration DTS:ObjectName="{name}" DTS:ConfigurationType="{config_type}" '
        f'DTS:ConfigurationString="{source}" DTS:PropertyPath="{path}" />'
    )


def test_valid_configuration_is_clean(tmp_path):
    report = analyze_xml(
        make_package(
            variables=[variable("BatchId")],
            configurations=[
                config("Cfg", "\\Package.Variables[User::BatchId].Properties[Value]")
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == set()


def test_missing_variable_target(tmp_path):
    report = analyze_xml(
        make_package(
            configurations=[config("Cfg", "\\Package.Variables[User::Ghost].Properties[Value]")]
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV401"}
    (finding,) = findings_named(report, "SSV401")
    assert "Ghost" in finding.message


def test_missing_connection_target(tmp_path):
    report = analyze_xml(
        make_package(
            configurations=[
                config("Cfg", "\\Package.Connections[CM_Ghost].Properties[ConnectionString]")
            ]
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV401"}


def test_missing_executable_target(tmp_path):
    report = analyze_xml(
        make_package(
            configurations=[
                config("Cfg", "\\Package.Executables[Ghost Task].Properties[SqlStatementSource]")
            ]
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV401"}


def test_existing_connection_target_is_clean(tmp_path):
    report = analyze_xml(
        make_package(
            connection_managers=[connection_manager("CM_A")],
            executables=[task("Task 1", connection="CM_A")],
            configurations=[
                config("Cfg", "\\Package.Connections[CM_A].Properties[ConnectionString]")
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == set()


def test_unknown_variable_property(tmp_path):
    report = analyze_xml(
        make_package(
            variables=[variable("BatchId")],
            configurations=[config("Cfg", "\\Package.Variables[User::BatchId].Properties[Bogus]")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV402"}


def test_unknown_connection_property(tmp_path):
    report = analyze_xml(
        make_package(
            connection_managers=[connection_manager("CM_A")],
            executables=[task("Task 1", connection="CM_A")],
            configurations=[config("Cfg", "\\Package.Connections[CM_A].Properties[Bogus]")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV402"}


def test_known_connection_property_is_clean(tmp_path):
    report = analyze_xml(
        make_package(
            connection_managers=[connection_manager("CM_A")],
            executables=[task("Task 1", connection="CM_A")],
            configurations=[config("Cfg", "\\Package.Connections[CM_A].Properties[Password]")],
        ),
        tmp_path,
    )
    # Password is a known property, but writing it through a plaintext XML file
    # configuration is still a security finding (SSV604).
    assert rule_id_set(report) == {"SSV604"}


def test_configuration_without_property_path_is_valid(tmp_path):
    # SSDT keeps the property paths inside the external configuration source.
    entry = (
        '<DTS:Configuration DTS:ObjectName="Cfg" DTS:ConfigurationType="1" '
        'DTS:ConfigurationString="C:\\ssis\\pkg.dtsconfig" />'
    )
    report = analyze_xml(make_package(configurations=[entry]), tmp_path)
    assert rule_id_set(report) == set()


def test_configuration_path_evidence_masks_quoted_literals(tmp_path):
    report = analyze_xml(
        make_package(
            configurations=[
                config("Cfg", "\\Package.Custom['LEAKCFG'].Properties[Value]")
            ]
        ),
        tmp_path,
    )
    assert "SSV410" in rule_id_set(report)
    assert "LEAKCFG" not in json.dumps(report.to_dict())


def test_configuration_name_and_type_with_credentials_are_redacted(tmp_path):
    report = analyze_xml(
        make_package(
            configurations=[
                config(
                    "Password=LEAKNAME",
                    "",
                    config_type="Password=LEAKTYPE",
                    source="configured",
                )
            ]
        ),
        tmp_path,
    )
    assert "SSV409" in rule_id_set(report)
    payload = json.dumps(report.to_dict())
    assert "LEAKNAME" not in payload
    assert "LEAKTYPE" not in payload


def test_empty_configuration_source(tmp_path):
    report = analyze_xml(
        make_package(
            variables=[variable("BatchId")],
            configurations=[
                config(
                    "Cfg",
                    "\\Package.Variables[User::BatchId].Properties[Value]",
                    config_type="2",
                    source="",
                )
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV403"}


def test_unknown_configuration_type(tmp_path):
    report = analyze_xml(
        make_package(
            variables=[variable("BatchId")],
            configurations=[
                config(
                    "Cfg",
                    "\\Package.Variables[User::BatchId].Properties[Value]",
                    config_type="11",
                )
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV409"}


@pytest.mark.parametrize("config_type", ["6", "7", "8", "9", "10"])
def test_documented_configuration_types_are_known(tmp_path, config_type):
    # DTSConfigurationType continues past 5: 6=registry (indirect), 7=database
    # table, 8=INI file, 9=SQL Server (indirect), 10=INI file (indirect).
    report = analyze_xml(
        make_package(
            variables=[variable("BatchId")],
            package_properties='<DTS:Property DTS:Name="ConfigurationFilter">NightlyLoad</DTS:Property>',
            configurations=[
                config(
                    "Cfg",
                    "\\Package.Variables[User::BatchId].Properties[Value]",
                    config_type=config_type,
                    source="C:\\ssis\\pkg.dtsconfig",
                )
            ],
        ),
        tmp_path,
    )
    assert "SSV409" not in rule_id_set(report)


def test_unsupported_property_path(tmp_path):
    report = analyze_xml(
        make_package(configurations=[config("Cfg", "\\Package\\Sequence\\Properties[Disabled]")]),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV410"}


def test_protection_level_requires_password(tmp_path):
    report = analyze_xml(make_package(protection_level="2"), tmp_path)
    assert rule_id_set(report) == {"SSV404"}


def test_protection_level_password_present(tmp_path):
    report = analyze_xml(
        make_package(
            protection_level="2",
            package_properties='<DTS:Property sensitive="1" DTS:Name="PackagePassword">AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA</DTS:Property>',
        ),
        tmp_path,
    )
    assert rule_id_set(report) == set()


def test_user_key_protection_is_not_portable(tmp_path):
    report = analyze_xml(make_package(protection_level="4"), tmp_path)
    assert rule_id_set(report) == {"SSV405"}


def test_user_key_sensitive_protection(tmp_path):
    report = analyze_xml(make_package(protection_level="1"), tmp_path)
    assert rule_id_set(report) == {"SSV405"}


def test_invalid_protection_level(tmp_path):
    report = analyze_xml(make_package(protection_level="9"), tmp_path)
    assert rule_id_set(report) == {"SSV406"}


def test_configuration_filter_required_for_table_configuration(tmp_path):
    # ConfigurationType 7 is the SQL Server table configuration. It selects rows
    # by ConfigurationFilter, so a missing filter must be reported and the type
    # must not be treated as unknown.
    report = analyze_xml(
        make_package(
            variables=[variable("BatchId")],
            configurations=[
                config(
                    "Cfg",
                    "\\Package.Variables[User::BatchId].Properties[Value]",
                    config_type="7",
                    source="ConfigDb.dbo.SSISConfigurations",
                )
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV407"}


def test_configuration_filter_present_is_clean(tmp_path):
    report = analyze_xml(
        make_package(
            variables=[variable("BatchId")],
            package_properties='<DTS:Property DTS:Name="ConfigurationFilter">NightlyLoad</DTS:Property>',
            configurations=[
                config(
                    "Cfg",
                    "\\Package.Variables[User::BatchId].Properties[Value]",
                    config_type="7",
                    source="ConfigDb.dbo.SSISConfigurations",
                )
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == set()


def test_dont_save_sensitive_with_secret_connection(tmp_path):
    report = analyze_xml(
        make_package(
            protection_level="0",
            connection_managers=[
                connection_manager(
                    "CM_A", connection_string="Data Source=srv;Initial Catalog=db;Password=TopSecret;"
                )
            ],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV408", "SSV601"}


def test_secret_written_by_plaintext_configuration(tmp_path):
    report = analyze_xml(
        make_package(
            connection_managers=[connection_manager("CM_A")],
            executables=[task("Task 1", connection="CM_A")],
            configurations=[config("Cfg", "\\Package.Connections[CM_A].Properties[Password]")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV604"}


def test_secret_written_by_indirect_plaintext_configuration(tmp_path):
    # Type 5 is a configuration file whose path comes from an environment
    # variable. The value still ends up in a plaintext file.
    report = analyze_xml(
        make_package(
            connection_managers=[connection_manager("CM_A")],
            executables=[task("Task 1", connection="CM_A")],
            configurations=[
                config(
                    "Cfg",
                    "\\Package.Connections[CM_A].Properties[Password]",
                    config_type="5",
                    source="SSIS_CONFIG_PATH",
                )
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV604"}


def test_secret_written_to_sql_server_table_configuration_is_not_plaintext(tmp_path):
    # A SQL Server table configuration is not a local plaintext source; SSV604
    # must stay silent. No filter makes SSV407 the only finding.
    report = analyze_xml(
        make_package(
            connection_managers=[connection_manager("CM_A")],
            executables=[task("Task 1", connection="CM_A")],
            configurations=[
                config(
                    "Cfg",
                    "\\Package.Connections[CM_A].Properties[Password]",
                    config_type="7",
                    source="ConfigDb.dbo.SSISConfigurations",
                )
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV407"}


@pytest.mark.parametrize(
    "path,expected",
    [
        (
            "\\Package.Variables[User::BatchId].Properties[Value]",
            ("Variables", "User::BatchId", "Value"),
        ),
        (
            "\\Package.Connections[CM_A].Properties[ConnectionString]",
            ("Connections", "CM_A", "ConnectionString"),
        ),
        (
            "\\Package.ConnectionManagers[CM_A].Properties[ConnectionString]",
            ("ConnectionManagers", "CM_A", "ConnectionString"),
        ),
        (
            "\\Package.Executables[Task 1].Properties[SqlStatementSource]",
            ("Executables", "Task 1", "SqlStatementSource"),
        ),
        ("\\Package.Properties[LocaleID]", (None, None, "LocaleID")),
        ("not a property path", None),
        ("", None),
        (None, None),
    ],
)
def test_parse_property_path(path, expected):
    parsed = parse_property_path(path)
    if expected is None:
        assert parsed is None
    else:
        assert (parsed.container, parsed.name, parsed.property_name) == expected
