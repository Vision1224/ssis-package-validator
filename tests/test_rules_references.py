"""Rule tests: reference integrity (SSV2xx)."""

from __future__ import annotations

import json

from support import (
    analyze_xml,
    connection_manager,
    constraint,
    findings_named,
    make_package,
    rule_id_set,
    rule_ids,
    task,
    variable,
)

PACKAGE = "Test_Package"


def expression(property_name: str, value: str) -> str:
    return f'<DTS:PropertyExpression DTS:Name="{property_name}">{value}</DTS:PropertyExpression>'


def test_defined_variable_is_clean(tmp_path):
    report = analyze_xml(
        make_package(
            variables=[variable("BatchId")],
            executables=[task("Task 1", extra=expression("SqlStatementSource", "@[User::BatchId]"))],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == set()


def test_expression_evidence_masks_quoted_literals(tmp_path):
    report = analyze_xml(
        make_package(
            variables=[
                variable(
                    "Calc",
                    extra=expression("Expression", '@[User::Missing] + "LEAKEXPR"'),
                )
            ]
        ),
        tmp_path,
    )
    assert "SSV201" in rule_id_set(report)
    assert "LEAKEXPR" not in json.dumps(report.to_dict())


def test_undefined_user_variable(tmp_path):
    report = analyze_xml(
        make_package(executables=[task("Task 1", extra=expression("SqlStatementSource", "@[User::Nope]"))]),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV201"}


def test_unknown_system_variable(tmp_path):
    report = analyze_xml(
        make_package(
            executables=[task("Task 1", extra=expression("SqlStatementSource", "@[System::Nope]"))]
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV201"}


def test_known_system_variable_is_accepted(tmp_path):
    report = analyze_xml(
        make_package(
            executables=[
                task("Task 1", extra=expression("SqlStatementSource", "@[System::TaskName]"))
            ]
        ),
        tmp_path,
    )
    assert rule_id_set(report) == set()


def test_missing_package_parameter(tmp_path):
    report = analyze_xml(
        make_package(
            executables=[task("Task 1", extra=expression("SqlStatementSource", "@[$Package::Missing]"))]
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV201"}


def test_declared_package_parameter_is_accepted(tmp_path):
    parameters = [
        '<DTS:Parameter DTS:ObjectName="BatchSize">'
        '<DTS:Property DTS:Name="Value">100</DTS:Property></DTS:Parameter>'
    ]
    report = analyze_xml(
        make_package(
            parameters=parameters,
            executables=[task("Task 1", extra=expression("SqlStatementSource", "@[$Package::BatchSize]"))],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == set()


def test_project_parameter_is_informational(tmp_path):
    report = analyze_xml(
        make_package(
            executables=[task("Task 1", extra=expression("SqlStatementSource", "@[$Project::Env]"))]
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV208"}
    (finding,) = report.all_findings()
    assert finding.severity.value == "info"


def test_broken_precedence_reference(tmp_path):
    report = analyze_xml(
        make_package(
            executables=[task("Task 1")],
            constraints=[constraint(f"{PACKAGE}\\Task 1", f"{PACKAGE}\\Ghost")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV202"}


def test_precedence_without_explicit_value_defaults_to_success(tmp_path):
    # SSDT omits DTS:Value for the default Success constraint, so the absence of
    # a value is not by itself a defect.
    report = analyze_xml(
        make_package(
            executables=[task("Task 1"), task("Task 2")],
            constraints=[
                constraint(
                    f"{PACKAGE}\\Task 1",
                    f"{PACKAGE}\\Task 2",
                    value=None,
                    evaluation_operation=None,
                )
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == set()


def test_expression_operation_requires_expression(tmp_path):
    report = analyze_xml(
        make_package(
            executables=[task("Task 1"), task("Task 2")],
            constraints=[
                constraint(
                    f"{PACKAGE}\\Task 1",
                    f"{PACKAGE}\\Task 2",
                    value="0",
                    evaluation_operation="2",
                )
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV203"}


def test_expression_operation_with_expression_is_clean(tmp_path):
    report = analyze_xml(
        make_package(
            variables=[variable("Flag")],
            executables=[task("Task 1"), task("Task 2")],
            constraints=[
                constraint(
                    f"{PACKAGE}\\Task 1",
                    f"{PACKAGE}\\Task 2",
                    value="0",
                    evaluation_operation="2",
                    expression="@[User::Flag] == 1",
                )
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == set()


def test_self_referencing_precedence(tmp_path):
    report = analyze_xml(
        make_package(
            executables=[task("Task 1")],
            constraints=[constraint(f"{PACKAGE}\\Task 1", f"{PACKAGE}\\Task 1")],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV206"}


def test_cyclic_precedence(tmp_path):
    report = analyze_xml(
        make_package(
            executables=[task("A"), task("B")],
            constraints=[
                constraint(f"{PACKAGE}\\A", f"{PACKAGE}\\B", name="A to B"),
                constraint(f"{PACKAGE}\\B", f"{PACKAGE}\\A", name="B to A"),
            ],
        ),
        tmp_path,
    )
    ids = rule_id_set(report)
    assert ids == {"SSV207"}
    (finding,) = findings_named(report, "SSV207")
    assert "cycle" in finding.message.lower()


def test_acyclic_chain_is_clean(tmp_path):
    report = analyze_xml(
        make_package(
            executables=[task("A"), task("B"), task("C")],
            constraints=[
                constraint(f"{PACKAGE}\\A", f"{PACKAGE}\\B"),
                constraint(f"{PACKAGE}\\B", f"{PACKAGE}\\C"),
            ],
        ),
        tmp_path,
    )
    assert rule_id_set(report) == set()


def test_unused_variable(tmp_path):
    report = analyze_xml(make_package(variables=[variable("Orphan")]), tmp_path)
    assert rule_id_set(report) == {"SSV204"}


def test_variable_written_by_configuration_counts_as_used(tmp_path):
    entries = [
        '<DTS:Configuration DTS:ObjectName="Cfg" DTS:ConfigurationType="1" '
        'DTS:ConfigurationString="file.dtsconfig" '
        'DTS:PropertyPath="\\Package.Variables[User::Orphan].Properties[Value]" />'
    ]
    report = analyze_xml(
        make_package(variables=[variable("Orphan")], configurations=entries), tmp_path
    )
    assert "SSV204" not in rule_id_set(report)


def test_disconnected_tasks(tmp_path):
    report = analyze_xml(
        make_package(executables=[task("A"), task("B")]), tmp_path
    )
    ids = rule_id_set(report)
    assert ids == {"SSV205"}
    assert len(findings_named(report, "SSV205")) == 2


def test_single_task_is_not_reported_as_disconnected(tmp_path):
    report = analyze_xml(make_package(executables=[task("Only")]), tmp_path)
    assert "SSV205" not in rule_id_set(report)


def test_broken_expression_reports_each_distinct_reference(tmp_path):
    extra = expression("SqlStatementSource", "@[User::One] + @[User::Two]")
    report = analyze_xml(
        make_package(
            variables=[variable("Two")],
            executables=[task("Task 1", extra=extra)],
        ),
        tmp_path,
    )
    assert rule_ids(report) == ["SSV201"]


def test_variable_used_only_in_connection_expression_is_not_unused(tmp_path):
    report = analyze_xml(
        make_package(
            variables=[variable("ConnStr")],
            connection_managers=[
                connection_manager(
                    "CM_A",
                    extra=expression("ConnectionString", "@[User::ConnStr]"),
                )
            ],
            executables=[task("Task 1", connection="CM_A")],
        ),
        tmp_path,
    )
    assert "SSV204" not in rule_id_set(report)
