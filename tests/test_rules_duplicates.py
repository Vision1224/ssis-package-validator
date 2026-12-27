"""Rule tests: duplicate identifiers (SSV3xx)."""

from __future__ import annotations

from support import (
    analyze_xml,
    constraint,
    findings_named,
    make_package,
    rule_id_set,
    task,
    variable,
)

PACKAGE = "Test_Package"
ID_A = "{22222222-2222-4000-8000-000000000001}"


def test_duplicate_executable_id(tmp_path):
    report = analyze_xml(
        make_package(
            executables=[task("A", dtsid=ID_A), task("B", dtsid=ID_A)],
            constraints=[constraint(f"{PACKAGE}\\A", f"{PACKAGE}\\B")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV301"}


def test_duplicate_executable_name(tmp_path):
    report = analyze_xml(
        make_package(
            executables=[task("Step"), task("Step"), task("Tail")],
            constraints=[
                constraint(f"{PACKAGE}\\Step", f"{PACKAGE}\\Tail", name="One"),
                constraint(f"{PACKAGE}\\Step", f"{PACKAGE}\\Tail", name="Two"),
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV302"}


def test_sibling_names_differing_only_by_case(tmp_path):
    report = analyze_xml(
        make_package(
            executables=[task("Step"), task("STEP"), task("Tail")],
            constraints=[
                constraint(f"{PACKAGE}\\Step", f"{PACKAGE}\\Tail", name="One"),
                constraint(f"{PACKAGE}\\STEP", f"{PACKAGE}\\Tail", name="Two"),
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV306"}


def test_same_name_in_different_containers_is_allowed(tmp_path):
    container_a = (
        '<DTS:Executable DTS:ExecutableType="STOCK:SEQUENCE" DTS:ObjectName="SeqA" '
        'DTS:DTSID="{22222222-2222-4000-8000-000000000010}">'
        '<DTS:Property DTS:Name="Description">Container A.</DTS:Property>'
        "<DTS:Executables>" + task("Inner") + "</DTS:Executables>"
        "</DTS:Executable>"
    )
    container_b = (
        '<DTS:Executable DTS:ExecutableType="STOCK:SEQUENCE" DTS:ObjectName="SeqB" '
        'DTS:DTSID="{22222222-2222-4000-8000-000000000011}">'
        '<DTS:Property DTS:Name="Description">Container B.</DTS:Property>'
        "<DTS:Executables>" + task("Inner") + "</DTS:Executables>"
        "</DTS:Executable>"
    )
    report = analyze_xml(make_package(executables=[container_a, container_b]), tmp_path)
    assert "SSV302" not in rule_id_set(report)


def test_duplicate_variable(tmp_path):
    report = analyze_xml(
        make_package(
            variables=[variable("BatchId"), variable("BatchId")],
            executables=[
                task(
                    "Task 1",
                    extra='<DTS:PropertyExpression DTS:Name="SqlStatementSource">'
                    "@[User::BatchId]</DTS:PropertyExpression>",
                )
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV303"}


def test_same_variable_name_in_different_namespaces_is_allowed(tmp_path):
    report = analyze_xml(
        make_package(
            variables=[variable("Shared", namespace="User"), variable("Shared", namespace="Custom")],
            executables=[
                task(
                    "Task 1",
                    extra='<DTS:PropertyExpression DTS:Name="SqlStatementSource">'
                    "@[User::Shared] + (DT_WSTR,10)@[Custom::Shared]</DTS:PropertyExpression>",
                )
            ],
        ),
        tmp_path,
    )
    assert "SSV303" not in rule_id_set(report)


def test_duplicate_precedence_identifier(tmp_path):
    shared = "{22222222-2222-4000-8000-000000000020}"
    report = analyze_xml(
        make_package(
            executables=[task("A"), task("B"), task("C")],
            constraints=[
                constraint(f"{PACKAGE}\\A", f"{PACKAGE}\\B", dtsid=shared),
                constraint(f"{PACKAGE}\\B", f"{PACKAGE}\\C", dtsid=shared),
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV304"}


def test_missing_executable_identifier(tmp_path):
    report = analyze_xml(
        make_package(executables=[task("NoId", omit_dtsid=True)]), tmp_path
    )
    assert rule_id_set(report) == {"SSV305"}
    (finding,) = findings_named(report, "SSV305")
    assert "DTSID" in finding.message
