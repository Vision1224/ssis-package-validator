"""Rule tests: package structure and metadata (SSV0xx)."""

from __future__ import annotations

import pytest

from support import analyze_xml, make_package, rule_id_set, task


def test_clean_package_has_no_findings(tmp_path):
    assert rule_id_set(analyze_xml(make_package(), tmp_path)) == set()


def test_missing_package_name(tmp_path):
    report = analyze_xml(make_package(name=None), tmp_path)
    assert rule_id_set(report) == {"SSV006"}


def test_missing_executable_type(tmp_path):
    report = analyze_xml(make_package(executable_type=None), tmp_path)
    assert rule_id_set(report) == {"SSV005"}


def test_wrong_executable_type(tmp_path):
    report = analyze_xml(make_package(executable_type="Microsoft.Pipeline"), tmp_path)
    assert rule_id_set(report) == {"SSV005"}


def test_package_without_tasks(tmp_path):
    report = analyze_xml(make_package(executables=[]), tmp_path)
    assert rule_id_set(report) == {"SSV007"}


def test_missing_version_metadata(tmp_path):
    report = analyze_xml(make_package(versions=False), tmp_path)
    assert rule_id_set(report) == {"SSV009"}


def test_non_numeric_version_metadata(tmp_path):
    report = analyze_xml(
        make_package(
            versions=False,
            package_properties='<DTS:Property DTS:Name="VersionMajor">one</DTS:Property>',
        ),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV009"}


def test_unknown_task_type_is_informational(tmp_path):
    report = analyze_xml(
        make_package(executables=[task("Custom", executable_type="Vendor.CustomTask")]),
        tmp_path,
    )
    assert rule_id_set(report) == {"SSV008"}
    (finding,) = report.all_findings()
    assert finding.severity.value == "info"


@pytest.mark.parametrize(
    "executable_type",
    [
        "Microsoft.ExecuteSQLTask",
        "Microsoft.Pipeline",
        "Microsoft.ScriptTask",
        "STOCK:SEQUENCE",
        "Microsoft.Sequence",
    ],
)
def test_known_task_types_are_not_flagged(tmp_path, executable_type):
    report = analyze_xml(
        make_package(executables=[task("Known", executable_type=executable_type)]), tmp_path
    )
    assert "SSV008" not in rule_id_set(report)


def test_unknown_task_type_reported_once_per_type(tmp_path):
    tasks = [
        task(f"Custom {index}", executable_type="Vendor.CustomTask") for index in range(3)
    ]
    report = analyze_xml(make_package(executables=tasks), tmp_path)
    matching = [finding for finding in report.all_findings() if finding.rule_id == "SSV008"]
    assert len(matching) == 1
