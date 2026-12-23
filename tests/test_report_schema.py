"""Validate the JSON report against the published JSON Schema."""

from __future__ import annotations

import json
import os

import pytest

jsonschema = pytest.importorskip("jsonschema")

from ssis_validator.engine import AnalysisOptions, analyze
from ssis_validator.report import render_json, render_text
from support import make_package, task, variable

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCHEMA_PATH = os.path.join(REPO_ROOT, "schemas", "report.schema.json")


@pytest.fixture(scope="module")
def schema():
    with open(SCHEMA_PATH, encoding="utf-8") as handle:
        return json.load(handle)


def write(tmp_path, name, xml):
    path = os.path.join(str(tmp_path), name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(xml)
    return path


def test_schema_is_valid_draft_2020_12(schema):
    jsonschema.Draft202012Validator.check_schema(schema)


def test_clean_report_matches_schema(tmp_path, schema):
    write(tmp_path, "clean.dtsx", make_package())
    report = analyze([str(tmp_path)])
    jsonschema.validate(report.to_dict(), schema)


def test_dirty_report_matches_schema(tmp_path, schema):
    write(
        tmp_path,
        "dirty.dtsx",
        make_package(
            variables=[variable("Orphan")],
            executables=[task("Task 1", connection="CM_Missing")],
        ),
    )
    report = analyze([str(tmp_path)])
    jsonschema.validate(report.to_dict(), schema)


def test_parse_error_report_matches_schema(tmp_path, schema):
    write(tmp_path, "broken.dtsx", "<DTS:Executable>")
    report = analyze([str(tmp_path)])
    payload = report.to_dict()
    assert "parse_error" in payload["packages"][0]
    jsonschema.validate(payload, schema)


def test_full_samples_report_matches_schema(samples_dir, schema):
    report = analyze([samples_dir], AnalysisOptions(fail_on=None))
    jsonschema.validate(report.to_dict(), schema)


def test_schema_rejects_unknown_top_level_key(tmp_path, schema):
    write(tmp_path, "clean.dtsx", make_package())
    payload = analyze([str(tmp_path)]).to_dict()
    payload["surprise"] = True
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(payload, schema)


def test_schema_rejects_invalid_severity(tmp_path, schema):
    write(tmp_path, "clean.dtsx", make_package(variables=[variable("Orphan")]))
    payload = analyze([str(tmp_path)]).to_dict()
    payload["packages"][0]["findings"][0]["severity"] = "critical"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(payload, schema)


def test_schema_rejects_invalid_rule_id(tmp_path, schema):
    write(tmp_path, "clean.dtsx", make_package(variables=[variable("Orphan")]))
    payload = analyze([str(tmp_path)]).to_dict()
    payload["packages"][0]["findings"][0]["rule_id"] = "RULE-1"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(payload, schema)


def test_summary_counts_are_internally_consistent(samples_dir):
    payload = analyze([samples_dir], AnalysisOptions(fail_on=None)).to_dict()
    summary = payload["summary"]
    findings = [finding for package in payload["packages"] for finding in package["findings"]]
    assert summary["findings_total"] == len(findings)
    assert summary["errors"] == sum(1 for item in findings if item["severity"] == "error")
    assert summary["warnings"] == sum(1 for item in findings if item["severity"] == "warning")
    assert summary["infos"] == sum(1 for item in findings if item["severity"] == "info")
    assert summary["packages_parsed"] + summary["packages_failed_to_parse"] == summary["packages_scanned"]
    assert (summary["exit_code"] == 1) == (summary["status"] == "failed")


def test_json_rendering_is_pretty_and_parseable(tmp_path):
    write(tmp_path, "clean.dtsx", make_package())
    report = analyze([str(tmp_path)])
    text = render_json(report)
    assert text.endswith("\n")
    assert "\n  " in text
    assert json.loads(text)["tool"]["name"] == "ssis-package-validator"


def test_text_rendering_mentions_each_package(samples_dir):
    report = analyze([samples_dir], AnalysisOptions(fail_on=None))
    text = render_text(report, color=False)
    for package in report.packages:
        assert package.path in text
    assert "PASSED" in text or "FAILED" in text


def test_text_rendering_supports_colour():
    from ssis_validator.models import Finding, Location, PackageResult, Report, Severity

    finding = Finding(
        rule_id="SSV001",
        severity=Severity.ERROR,
        category="structure",
        title="Broken",
        message="broken",
        location=Location(package="pkg.dtsx", object_path=""),
        remediation="fix it",
    )
    package = PackageResult(path="pkg.dtsx", package_name="pkg", findings=[finding])
    report = Report(packages=[package], tool_version="1.0.0", exit_code=1, status="failed")
    coloured = render_text(report, color=True)
    assert "\033[" in coloured
    plain = render_text(report, color=False)
    assert "\033[" not in plain


def test_text_rendering_quiet_mode(samples_dir):
    report = analyze([samples_dir], AnalysisOptions(fail_on=None))
    text = render_text(report, quiet=True)
    assert "fix:" not in text
