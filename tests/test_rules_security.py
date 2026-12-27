"""Rule tests: secret exposure (SSV6xx)."""

from __future__ import annotations

import json
from xml.sax.saxutils import quoteattr

import pytest

from ssis_validator.report import render_text
from ssis_validator.rules.security import looks_encrypted
from support import (
    analyze_xml,
    connection_manager,
    findings_named,
    guid,
    make_package,
    rule_id_set,
    task,
    variable,
)


def sql_task(statement: str) -> str:
    return (
        f'<DTS:Executable DTS:ExecutableType="Microsoft.ExecuteSQLTask" '
        f'DTS:ObjectName="Run SQL" DTS:DTSID={quoteattr(guid())}>'
        '<DTS:Property DTS:Name="Description">Runs SQL.</DTS:Property>'
        '<DTS:Property DTS:Name="FailPackageOnFailure">1</DTS:Property>'
        "<DTS:ObjectData>"
        '<SQLTask:SqlTaskData xmlns:SQLTask="www.microsoft.com/sqlserver/dts/tasks/sqltask" '
        f"SQLTask:SqlStatementSource={quoteattr(statement)} />"
        "</DTS:ObjectData>"
        "</DTS:Executable>"
    )


def test_plaintext_password_in_connection_string(tmp_path):
    report = analyze_xml(
        make_package(
            protection_level=None,
            connection_managers=[
                connection_manager(
                    "CM_A",
                    connection_string="Data Source=srv;Initial Catalog=db;Password=TopSecret;",
                )
            ],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV601"}


def test_plaintext_finding_never_contains_the_secret(tmp_path):
    secret = "TopSecret!Value#42"
    report = analyze_xml(
        make_package(
            protection_level=None,
            connection_managers=[
                connection_manager(
                    "CM_A",
                    connection_string=f"Data Source=srv;Initial Catalog=db;Password={secret};",
                )
            ],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    payload = json.dumps(report.to_dict())
    assert secret not in payload
    assert "***" in payload
    (finding,) = findings_named(report, "SSV601")
    assert finding.evidence is not None and secret not in finding.evidence


def test_expression_based_connection_string_is_not_plaintext(tmp_path):
    report = analyze_xml(
        make_package(
            protection_level=None,
            connection_managers=[
                connection_manager(
                    "CM_A",
                    connection_string="Data Source=srv;Initial Catalog=db;Password=@[User::Pwd];",
                )
            ],
            variables=[
                '<DTS:Variable DTS:DTSID="{33333333-3333-4000-8000-000000000001}" DTS:ObjectName="Pwd">'
                '<DTS:Property DTS:Name="Namespace">User</DTS:Property>'
                '<DTS:Property sensitive="1" DTS:Name="Value">x</DTS:Property>'
                "</DTS:Variable>"
            ],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert "SSV601" not in rule_id_set(report)


def test_encrypted_blob_is_not_treated_as_plaintext(tmp_path):
    blob = "AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA" + "A" * 40
    assert looks_encrypted(blob)
    report = analyze_xml(
        make_package(
            protection_level=None,
            connection_managers=[
                connection_manager(
                    "CM_A",
                    connection_string=f"Data Source=srv;Initial Catalog=db;Password={blob};",
                )
            ],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert "SSV601" not in rule_id_set(report)


def test_looks_encrypted_heuristic():
    assert looks_encrypted("AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA" + "b" * 30)
    assert not looks_encrypted("TopSecret")
    assert not looks_encrypted("pass word with spaces and ; separators and more text here")
    assert not looks_encrypted("")


def test_unmarked_secret_property(tmp_path):
    report = analyze_xml(
        make_package(
            protection_level=None,
            connection_managers=[
                connection_manager(
                    "CM_A",
                    extra='<DTS:Property DTS:Name="Password">PlainText</DTS:Property>',
                )
            ],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV602"}


def test_marked_secret_property_is_accepted(tmp_path):
    report = analyze_xml(
        make_package(
            protection_level=None,
            connection_managers=[
                connection_manager(
                    "CM_A",
                    extra='<DTS:Property sensitive="1" DTS:Name="Password">PlainText</DTS:Property>',
                )
            ],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == set()


def test_unmarked_secret_property_evidence_is_masked(tmp_path):
    report = analyze_xml(
        make_package(
            protection_level=None,
            connection_managers=[
                connection_manager(
                    "CM_A",
                    extra='<DTS:Property DTS:Name="Password">PlainTextSecret</DTS:Property>',
                )
            ],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert "PlainTextSecret" not in json.dumps(report.to_dict())


def test_sql_command_with_credential_literal(tmp_path):
    report = analyze_xml(
        make_package(
            executables=[
                task(
                    "Task 1",
                    extra='<DTS:Property DTS:Name="SqlStatementSource">'
                    "CREATE LOGIN etl WITH PASSWORD='Hunter2'</DTS:Property>",
                )
            ]
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV603"}
    assert "Hunter2" not in json.dumps(report.to_dict())


@pytest.mark.parametrize(
    "statement",
    [
        "EXEC sp_addlogin 'x', 'LEAKME1xyz'",
        "EXEC sp_addlogin 'x', 'LEAKME2xyz'; SELECT 1 WHERE pwd = 'other'",
        "ALTER LOGIN b WITH PASSWORD = N'LEAKME4xyz' OLD_PASSWORD = N'LEAKME5xyz'",
        "EXEC sp_password 'LEAKME6xyz', 'LEAKME7xyz'",
        "EXEC sp_addlinkedsrvlogin @rmtsrvname='s', @rmtuser='u', "
        "@rmtpassword='LEAKME8xyz'; SELECT 1 WHERE password='z'",
        "CREATE CREDENTIAL cred WITH IDENTITY = 'sa', SECRET = 'LEAKME9xyz'",
        "EXEC sp_setapprole 'r', 'LEAKME10xyz'",
        "EXEC xp_cmdshell 'sqlcmd -U sa -P LEAKME11xyz'",
    ],
)
def test_sql_task_credential_forms_are_flagged_without_leaking(tmp_path, statement):
    report = analyze_xml(
        make_package(protection_level=None, executables=[sql_task(statement)]),
        tmp_path,
    )
    assert "SSV603" in rule_id_set(report)
    payload = json.dumps(report.to_dict())
    text = render_text(report, color=False)
    assert "LEAKME" not in payload
    assert "LEAKME" not in text


def test_xp_cmdshell_without_credentials_is_not_flagged(tmp_path):
    report = analyze_xml(
        make_package(protection_level=None, executables=[sql_task("EXEC xp_cmdshell 'dir'")]),
        tmp_path,
    )
    assert "SSV603" not in rule_id_set(report)


def test_sql_comment_text_is_not_printed_in_evidence(tmp_path):
    statement = "-- password is LEAKC\nCREATE LOGIN b WITH PASSWORD = 'x'"
    report = analyze_xml(
        make_package(protection_level=None, executables=[sql_task(statement)]),
        tmp_path,
    )
    assert "SSV603" in rule_id_set(report)
    payload = json.dumps(report.to_dict())
    text = render_text(report, color=False)
    assert "LEAKC" not in payload
    assert "LEAKC" not in text
    (finding,) = findings_named(report, "SSV603")
    assert "password is" not in (finding.evidence or "").lower()
    assert "--" not in (finding.evidence or "")


def test_variable_values_and_configuration_sources_are_not_emitted(tmp_path):
    report = analyze_xml(
        make_package(
            variables=[variable("Pwd", value="LEAKVAR")],
            configurations=[
                '<DTS:Configuration DTS:ObjectName="Cfg" DTS:ConfigurationType="1" '
                'DTS:ConfigurationString="LEAKCFG" />'
            ],
        ),
        tmp_path,
    )
    payload = json.dumps(report.to_dict())
    text = render_text(report, color=False)
    assert "LEAKVAR" not in payload
    assert "LEAKCFG" not in payload
    assert "LEAKVAR" not in text
    assert "LEAKCFG" not in text


def test_sql_command_without_credentials_is_clean(tmp_path):
    report = analyze_xml(make_package(), tmp_path)
    assert "SSV603" not in rule_id_set(report)


def test_sql_authentication_is_informational(tmp_path):
    report = analyze_xml(
        make_package(
            protection_level=None,
            connection_managers=[
                connection_manager(
                    "CM_A",
                    connection_string="Data Source=srv;Initial Catalog=db;User ID=etl;",
                )
            ],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV605"}


def test_integrated_security_is_not_flagged(tmp_path):
    report = analyze_xml(
        make_package(
            connection_managers=[connection_manager("CM_A")],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert "SSV605" not in rule_id_set(report)


def test_no_secret_material_leaks_from_a_dirty_package(tmp_path):
    report = analyze_xml(
        make_package(
            executables=[
                task(
                    "Task 1",
                    extra='<DTS:Property DTS:Name="SqlStatementSource">'
                    "CREATE LOGIN etl WITH PASSWORD='LeakMe123'</DTS:Property>",
                )
            ],
        ),
        tmp_path,
    )
    assert "LeakMe123" not in json.dumps(report.to_dict())
