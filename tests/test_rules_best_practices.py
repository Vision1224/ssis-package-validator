"""Rule tests: maintainability warnings (SSV5xx)."""

from __future__ import annotations

from support import (
    analyze_xml,
    findings_named,
    make_package,
    rule_id_set,
    task,
)

PACKAGE = "Test_Package"


def test_task_without_description(tmp_path):
    report = analyze_xml(
        make_package(executables=[task("Task 1", description="")]), tmp_path
    )
    assert rule_id_set(report) == {"SSV501"}


def test_disabled_task(tmp_path):
    report = analyze_xml(
        make_package(
            executables=[
                task("Task 1", extra='<DTS:Property DTS:Name="Disabled">1</DTS:Property>')
            ]
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV502"}


def test_logging_disabled(tmp_path):
    report = analyze_xml(make_package(logging_mode=None), tmp_path)
    assert rule_id_set(report) == {"SSV503"}


def test_logging_mode_zero_is_disabled(tmp_path):
    report = analyze_xml(make_package(logging_mode="0"), tmp_path)
    assert rule_id_set(report) == {"SSV503"}


def test_task_without_failure_path(tmp_path):
    report = analyze_xml(
        make_package(executables=[task("Task 1", fail_package_on_failure=False)]), tmp_path
    )
    assert rule_id_set(report) == {"SSV504"}


def test_task_with_outgoing_constraint_is_not_reported(tmp_path):
    from support import constraint

    report = analyze_xml(
        make_package(
            executables=[task("A", fail_package_on_failure=False), task("B")],
            constraints=[constraint(f"{PACKAGE}\\A", f"{PACKAGE}\\B")],
        ),
        tmp_path,
    )
    assert "SSV504" not in rule_id_set(report)


def test_empty_data_flow(tmp_path):
    flow = (
        '<DTS:Executable DTS:ExecutableType="Microsoft.Pipeline" DTS:ObjectName="Flow" '
        'DTS:DTSID="{44444444-4444-4000-8000-000000000001}">'
        '<DTS:Property DTS:Name="Description">Empty flow.</DTS:Property>'
        '<DTS:Property DTS:Name="FailPackageOnFailure">1</DTS:Property>'
        "<DTS:ObjectData><pipeline><components></components></pipeline></DTS:ObjectData>"
        "</DTS:Executable>"
    )
    report = analyze_xml(make_package(executables=[flow]), tmp_path)
    assert rule_id_set(report) == {"SSV505"}


def test_data_flow_with_components_is_clean(tmp_path):
    flow = (
        '<DTS:Executable DTS:ExecutableType="Microsoft.Pipeline" DTS:ObjectName="Flow" '
        'DTS:DTSID="{44444444-4444-4000-8000-000000000002}">'
        '<DTS:Property DTS:Name="Description">Flow with components.</DTS:Property>'
        '<DTS:Property DTS:Name="FailPackageOnFailure">1</DTS:Property>'
        "<DTS:ObjectData><pipeline><components>"
        '<component name="Source"/><component name="Destination"/>'
        "</components></pipeline></DTS:ObjectData>"
        "</DTS:Executable>"
    )
    report = analyze_xml(make_package(executables=[flow]), tmp_path)
    assert rule_id_set(report) == set()


def test_package_without_description(tmp_path):
    report = analyze_xml(make_package(description=None), tmp_path)
    assert rule_id_set(report) == {"SSV506"}


def test_package_without_event_handlers(tmp_path):
    report = analyze_xml(make_package(event_handlers=[]), tmp_path)
    assert rule_id_set(report) == {"SSV507"}


def test_package_without_tasks_does_not_require_event_handlers(tmp_path):
    report = analyze_xml(make_package(executables=[], event_handlers=[]), tmp_path)
    assert rule_id_set(report) == {"SSV007"}


def test_package_with_dbms_event_handler_is_accepted(tmp_path):
    handlers = [
        '<DTS:EventHandler DTS:DTSID="{44444444-4444-4000-8000-000000000010}" '
        'DTS:ObjectName="OnTaskFailed">'
        '<DTS:Property DTS:Name="EventName">OnTaskFailed</DTS:Property>'
        "</DTS:EventHandler>"
    ]
    report = analyze_xml(make_package(event_handlers=handlers), tmp_path)
    assert rule_id_set(report) == set()


def test_many_warnings_can_coexist(tmp_path):
    report = analyze_xml(
        make_package(
            description=None,
            logging_mode=None,
            event_handlers=[],
            executables=[task("Task 1", description="", fail_package_on_failure=False)],
        ),
        tmp_path,
    )
    ids = rule_id_set(report)
    assert {"SSV501", "SSV503", "SSV504", "SSV506", "SSV507"} == ids
    assert len(findings_named(report, "SSV501")) == 1
