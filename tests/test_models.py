"""Tests for the shared data types."""

from __future__ import annotations

import pytest

from ssis_validator.models import (
    REPORT_SCHEMA_VERSION,
    Finding,
    Location,
    PackageResult,
    PackageStats,
    Report,
    Severity,
    count_severities,
)


def finding(rule_id="SSV101", severity=Severity.ERROR, path="pkg.dtsx", object_path="Pkg", line=None):
    return Finding(
        rule_id=rule_id,
        severity=severity,
        category="connections",
        title="t",
        message="m",
        location=Location(package=path, object_path=object_path, line=line),
        remediation="r",
    )


def test_severity_parse_rejects_unknown_value():
    with pytest.raises(ValueError):
        Severity.parse("fatal")


def test_location_string_formatting():
    location = Location(package="pkg.dtsx", object_path="Pkg\\Task", property="Connection", line=12)
    assert str(location) == "pkg.dtsx Pkg\\Task [Connection] line 12"
    assert location.to_dict() == {
        "package": "pkg.dtsx",
        "object_path": "Pkg\\Task",
        "property": "Connection",
        "line": 12,
    }


def test_location_to_dict_omits_empty_optional_fields():
    assert Location(package="pkg.dtsx").to_dict() == {"package": "pkg.dtsx", "object_path": ""}


def test_findings_sort_errors_first_then_rule_id():
    package = PackageResult(path="pkg.dtsx")
    package.add(finding("SSV201", Severity.INFO))
    package.add(finding("SSV101", Severity.ERROR))
    package.add(finding("SSV001", Severity.WARNING))
    assert [item.rule_id for item in package.sorted_findings()] == ["SSV101", "SSV001", "SSV201"]


def test_package_result_counts():
    package = PackageResult(path="pkg.dtsx")
    package.add(finding(severity=Severity.ERROR))
    package.add(finding(severity=Severity.WARNING))
    package.add(finding(severity=Severity.WARNING))
    assert package.counts() == {"info": 0, "warning": 2, "error": 1}


def test_package_result_serialises_parse_errors():
    package = PackageResult(
        path="bad.dtsx",
        status="parse_error",
        parse_error="malformed_xml at line 2",
        stats=PackageStats(executables=0),
    )
    payload = package.to_dict()
    assert payload["status"] == "parse_error"
    assert payload["parse_error"].startswith("malformed_xml")
    assert payload["findings"] == []


def test_report_summary_and_schema_version():
    report = Report(packages=[PackageResult(path="a.dtsx")], tool_version="1.0.0")
    payload = report.to_dict()
    assert payload["schema_version"] == REPORT_SCHEMA_VERSION
    assert payload["summary"]["packages_scanned"] == 1
    assert payload["summary"]["packages_parsed"] == 1
    assert payload["summary"]["exit_code"] == 0
    assert payload["summary"]["status"] == "passed"


def test_count_severities_helper():
    assert count_severities([finding(severity=Severity.INFO)]) == {
        "info": 1,
        "warning": 0,
        "error": 0,
    }
    assert count_severities([]) == {"info": 0, "warning": 0, "error": 0}


def test_finding_to_dict_includes_evidence_only_when_present():
    plain = finding()
    assert "evidence" not in plain.to_dict()
    with_evidence = Finding(
        rule_id="SSV101",
        severity=Severity.ERROR,
        category="connections",
        title="t",
        message="m",
        location=Location(package="pkg.dtsx"),
        remediation="r",
        evidence="connection=CM_A",
    )
    assert with_evidence.to_dict()["evidence"] == "connection=CM_A"
