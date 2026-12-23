"""Rule tests: connection managers (SSV1xx)."""

from __future__ import annotations

import pytest

from support import (
    analyze_xml,
    connection_manager,
    findings_named,
    make_package,
    rule_id_set,
    task,
)

ID_A = "{11111111-1111-4000-8000-000000000001}"
ID_B = "{11111111-1111-4000-8000-000000000002}"


def test_valid_connection_manager_is_clean(tmp_path):
    report = analyze_xml(
        make_package(
            connection_managers=[connection_manager("CM_A")],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == set()


def test_duplicate_connection_name(tmp_path):
    report = analyze_xml(
        make_package(
            connection_managers=[
                connection_manager("CM_A", dtsid=ID_A, connection_string="Data Source=one;Initial Catalog=db;Provider=SQLNCLI11.1;Integrated Security=SSPI;"),
                connection_manager("CM_A", dtsid=ID_B, connection_string="Data Source=two;Initial Catalog=db;Provider=SQLNCLI11.1;Integrated Security=SSPI;"),
            ],
            executables=[
                task(
                    "Task 1",
                    connection="CM_A",
                    extra=f'<DTS:Property DTS:Name="ConnectionManager">{ID_B}</DTS:Property>',
                )
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV101"}


def test_duplicate_connection_identifier(tmp_path):
    report = analyze_xml(
        make_package(
            connection_managers=[
                connection_manager("CM_A", dtsid=ID_A, connection_string="Data Source=one;Initial Catalog=db;Provider=SQLNCLI11.1;Integrated Security=SSPI;"),
                connection_manager("CM_B", dtsid=ID_A, connection_string="Data Source=two;Initial Catalog=db;Provider=SQLNCLI11.1;Integrated Security=SSPI;"),
            ],
            executables=[
                task(
                    "Task 1",
                    connection="CM_A",
                    extra='<DTS:Property DTS:Name="ConnectionManager">CM_B</DTS:Property>',
                )
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV102"}


def test_incomplete_connection_manager(tmp_path):
    report = analyze_xml(
        make_package(
            connection_managers=[connection_manager("CM_A", creation_name=None)],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV103"}


def test_connection_without_name(tmp_path):
    xml = make_package(
        connection_managers=[
            '<DTS:ConnectionManager DTS:CreationName="OLEDB" DTS:DTSID="{11111111-1111-4000-8000-000000000003}">'
            '<DTS:Property DTS:Name="ConnectionString">Data Source=srv;</DTS:Property>'
            "</DTS:ConnectionManager>"
        ]
    )
    report = analyze_xml(xml, tmp_path)
    assert "SSV103" in rule_id_set(report)


def test_missing_connection_string(tmp_path):
    report = analyze_xml(
        make_package(
            connection_managers=[connection_manager("CM_A", connection_string="")],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV104"}


def test_missing_connection_string_is_excused_by_expression(tmp_path):
    report = analyze_xml(
        make_package(
            connection_managers=[
                connection_manager(
                    "CM_A",
                    connection_string="",
                    extra=(
                        '<DTS:PropertyExpression DTS:Name="ConnectionString">'
                        "@[User::ConnStr]</DTS:PropertyExpression>"
                    ),
                )
            ],
            variables=[
                '<DTS:Variable DTS:DTSID="{11111111-1111-4000-8000-000000000004}" '
                'DTS:ObjectName="ConnStr">'
                '<DTS:Property DTS:Name="Namespace">User</DTS:Property>'
                '<DTS:Property DTS:Name="Value">Data Source=srv;</DTS:Property>'
                "</DTS:Variable>"
            ],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert "SSV104" not in rule_id_set(report)


def test_unused_connection_manager(tmp_path):
    report = analyze_xml(
        make_package(
            connection_managers=[connection_manager("CM_Unused")],
            executables=[task("Task 1")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV105"}


def test_missing_connection_reference(tmp_path):
    report = analyze_xml(
        make_package(executables=[task("Task 1", connection="CM_Missing")]), tmp_path
    )
    assert rule_id_set(report) == {"SSV106"}
    (finding,) = findings_named(report, "SSV106")
    assert "CM_Missing" in finding.message


def test_connection_reference_by_guid_missing(tmp_path):
    report = analyze_xml(
        make_package(executables=[task("Task 1", connection="{99999999-9999-4000-8000-000000000000}")]),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV106"}


def test_duplicate_connection_strings(tmp_path):
    shared = (
        "Data Source=shared;Initial Catalog=db;Provider=SQLNCLI11.1;Integrated Security=SSPI;"
    )
    report = analyze_xml(
        make_package(
            connection_managers=[
                connection_manager("CM_A", connection_string=shared),
                connection_manager("CM_B", connection_string=shared),
            ],
            executables=[
                task(
                    "Task 1",
                    connection="CM_A",
                    extra='<DTS:Property DTS:Name="ConnectionManager">CM_B</DTS:Property>',
                )
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV107"}


def test_duplicate_connection_string_evidence_is_redacted(tmp_path):
    shared = "Data Source=srv;Initial Catalog=db;User ID=etl;Password=TopSecret;"
    report = analyze_xml(
        make_package(
            connection_managers=[
                connection_manager("CM_A", connection_string=shared),
                connection_manager("CM_B", connection_string=shared),
            ],
            executables=[
                task(
                    "Task 1",
                    connection="CM_A",
                    extra='<DTS:Property DTS:Name="ConnectionManager">CM_B</DTS:Property>',
                )
            ],
        ),
        tmp_path,
    )
    payload = str(report.to_dict())
    assert "TopSecret" not in payload


def test_invalid_connection_identifier(tmp_path):
    report = analyze_xml(
        make_package(
            connection_managers=[connection_manager("CM_A", dtsid="not-a-guid")],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV108"}


@pytest.mark.parametrize(
    "creation_name",
    ["OLEDB", "ADO", "ODBC", "FLATFILE", "EXCEL", "SQL", "FTP", "WMI", "AzureBlobStorage"],
)
def test_providers_requiring_connection_strings(tmp_path, creation_name):
    report = analyze_xml(
        make_package(
            connection_managers=[connection_manager("CM_A", creation_name=creation_name, connection_string="")],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert "SSV104" in rule_id_set(report)


def test_all_connection_findings_are_reported_together(tmp_path):
    report = analyze_xml(
        make_package(
            connection_managers=[
                connection_manager("CM_Dup", dtsid=ID_A),
                connection_manager("CM_Dup", dtsid=ID_B),
                connection_manager("CM_BadId", dtsid="nope"),
                connection_manager("CM_Empty", connection_string=""),
            ],
            executables=[task("Task 1", connection="CM_Dup")],
        ),
        tmp_path,
    )
    ids = rule_id_set(report)
    assert {"SSV101", "SSV104", "SSV105", "SSV108"} <= ids
