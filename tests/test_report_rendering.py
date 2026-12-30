"""Rendering tests for text and JSON reports.

The reports are assembled directly from model objects so these tests isolate
``report.py`` from the parser, the rule engine and the CLI.
"""

from __future__ import annotations

import json

from ssis_validator import TOOL_NAME
from ssis_validator.models import (
    Finding,
    Location,
    PackageResult,
    Report,
    Severity,
)
from ssis_validator.redaction import MASK, printable, redact_connection_string, redact_sql
from ssis_validator.report import render, render_json, render_text

VERSION = "9.9.9"


def finding(
    rule_id,
    severity,
    *,
    package="pkgs/pkg.dtsx",
    object_path=r"Pkg\Task",
    title=None,
    message=None,
    property=None,
    line=None,
    evidence=None,
    remediation="Fix it.",
):
    return Finding(
        rule_id=rule_id,
        severity=severity,
        category="test",
        title=title if title is not None else f"Title {rule_id}",
        message=message if message is not None else f"Message {rule_id}",
        location=Location(
            package=package,
            object_path=object_path,
            property=property,
            line=line,
        ),
        remediation=remediation,
        evidence=evidence,
    )


def make_report(*packages, exit_code=1, status="failed"):
    return Report(
        packages=list(packages),
        tool_version=VERSION,
        generated_at="2026-01-01T00:00:00Z",
        options={"fail_on": "error"},
        rules_applied=["SSV001", "SSV106"],
        exit_code=exit_code,
        status=status,
    )


def test_findings_are_ordered_by_severity_then_location_in_text_and_json():
    package = PackageResult(path="pkgs/order.dtsx", package_name="Order")
    package.add(finding("SSV501", Severity.INFO, title="Finding Info"))
    package.add(
        finding("SSV106", Severity.ERROR, object_path=r"Pkg\Zed", title="Finding Zed")
    )
    package.add(finding("SSV302", Severity.WARNING, title="Finding Warn"))
    package.add(
        finding("SSV001", Severity.ERROR, object_path=r"Pkg\Beta", title="Finding Beta")
    )
    package.add(
        finding("SSV106", Severity.ERROR, object_path=r"Pkg\Alpha", title="Finding Alpha")
    )
    report = make_report(package)

    text = render_text(report)
    expected_titles = (
        "Finding Beta",
        "Finding Alpha",
        "Finding Zed",
        "Finding Warn",
        "Finding Info",
    )
    positions = [text.index(title) for title in expected_titles]
    assert positions == sorted(positions)
    assert text.index("  ERROR   SSV001") < text.index("  ERROR   SSV106")
    assert text.index("  WARNING SSV302") < text.index("  INFO    SSV501")

    payload = json.loads(render_json(report))
    findings = payload["packages"][0]["findings"]
    assert [item["title"] for item in findings] == list(expected_titles)
    assert [item["rule_id"] for item in findings] == [
        "SSV001",
        "SSV106",
        "SSV106",
        "SSV302",
        "SSV501",
    ]


def test_severity_counts_are_rendered_in_package_badges_and_summary():
    package_a = PackageResult(path="pkgs/a.dtsx", package_name="A")
    package_a.add(finding("SSV001", Severity.ERROR, package="pkgs/a.dtsx"))
    package_a.add(finding("SSV302", Severity.WARNING, package="pkgs/a.dtsx"))
    package_a.add(finding("SSV501", Severity.INFO, package="pkgs/a.dtsx"))

    package_b = PackageResult(path="pkgs/b.dtsx", package_name="B")
    package_b.add(finding("SSV106", Severity.ERROR, package="pkgs/b.dtsx"))
    package_b.add(finding("SSV502", Severity.INFO, package="pkgs/b.dtsx"))
    package_b.add(finding("SSV503", Severity.INFO, package="pkgs/b.dtsx"))

    report = make_report(package_a, package_b)
    assert report.severity_counts() == {"info": 3, "warning": 1, "error": 2}

    text = render_text(report)
    assert "FAIL pkgs/a.dtsx  (A)  [1 info, 1 warning, 1 error]" in text
    assert "FAIL pkgs/b.dtsx  (B)  [2 info, 1 error]" in text
    assert "FAILED: 2 error(s), 1 warning(s), 3 info(s) — exit 1" in text

    summary = json.loads(render_json(report))["summary"]
    assert summary["findings_total"] == 6
    assert summary["errors"] == 2
    assert summary["warnings"] == 1
    assert summary["infos"] == 3
    assert summary["severity_counts"] == {"info": 3, "warning": 1, "error": 2}
    assert summary["packages_with_findings"] == 2


def test_empty_report_renders_exact_text_and_json():
    report = make_report(exit_code=0, status="passed")

    expected = (
        f"{TOOL_NAME} {VERSION}\n"
        "scanned 0 package(s) (0 parsed, 0 failed)\n"
        "\n"
        "PASSED: 0 error(s), 0 warning(s), 0 info(s) — exit 0\n"
    )
    assert render_text(report) == expected

    payload = json.loads(render_json(report))
    assert payload["packages"] == []
    assert payload["summary"] == {
        "packages_scanned": 0,
        "packages_parsed": 0,
        "packages_failed_to_parse": 0,
        "packages_with_findings": 0,
        "findings_total": 0,
        "errors": 0,
        "warnings": 0,
        "infos": 0,
        "severity_counts": {"info": 0, "warning": 0, "error": 0},
        "exit_code": 0,
        "status": "passed",
    }


def test_package_without_findings_renders_ok_in_text_and_empty_findings_in_json():
    package = PackageResult(path="pkgs/empty.dtsx", package_name="Empty")
    report = make_report(package, exit_code=0, status="passed")

    text = render_text(report)
    assert "OK   pkgs/empty.dtsx  (Empty)" in text
    assert "FAIL" not in text
    assert "PASSED: 0 error(s), 0 warning(s), 0 info(s) — exit 0" in text

    payload = json.loads(render_json(report))
    assert payload["packages"][0]["status"] == "parsed"
    assert payload["packages"][0]["findings"] == []
    assert payload["summary"]["packages_with_findings"] == 0


def test_parse_error_package_is_preserved_in_json():
    broken = PackageResult(
        path="pkgs/broken.dtsx",
        status="parse_error",
        parse_error="malformed_xml at line 2",
    )
    report = make_report(broken)

    payload = json.loads(render_json(report))
    package = payload["packages"][0]
    assert package["status"] == "parse_error"
    assert package["parse_error"] == "malformed_xml at line 2"
    assert package["findings"] == []
    assert payload["summary"]["packages_failed_to_parse"] == 1


def test_text_does_not_mark_a_parse_error_package_as_ok():
    broken = PackageResult(
        path="pkgs/broken.dtsx",
        status="parse_error",
        parse_error="malformed_xml at line 2",
    )
    dirty = PackageResult(
        path="pkgs/dirty.dtsx",
        package_name="Dirty",
        findings=[finding("SSV106", Severity.ERROR, package="pkgs/dirty.dtsx")],
    )
    report = make_report(broken, dirty)

    text = render_text(report)
    assert report.summary()["packages_failed_to_parse"] == 1
    assert "OK   pkgs/broken.dtsx" not in text
    assert "FAIL pkgs/broken.dtsx" in text


def test_special_characters_round_trip_in_text_and_json():
    path = "pkgs/odd & <pkg>.dtsx"
    name = 'Pkg "A" & <B>'
    title = r'Title & <tag> "quoted" \ slash'
    message = "Loaded café ☕ at 100% — <ok>"
    evidence = "Password=***; note=<&>"
    remediation = 'Fix "this" & that'
    object_path = r'Pkg\Task "one" & <two>'
    package = PackageResult(
        path=path,
        package_name=name,
        findings=[
            finding(
                "SSV601",
                Severity.ERROR,
                package=path,
                object_path=object_path,
                title=title,
                message=message,
                evidence=evidence,
                remediation=remediation,
            )
        ],
    )
    report = make_report(package)

    text = render_text(report)
    for value in (path, name, title, message, evidence, remediation, object_path):
        assert value in text
    assert "\033[" not in text

    raw = render_json(report)
    payload = json.loads(raw)
    item = payload["packages"][0]["findings"][0]
    assert payload["packages"][0]["path"] == path
    assert payload["packages"][0]["package_name"] == name
    assert item["title"] == title
    assert item["message"] == message
    assert item["evidence"] == evidence
    assert item["remediation"] == remediation
    assert item["location"]["object_path"] == object_path
    assert "café" in raw
    assert "\\u00e9" not in raw
    assert '\\"quoted\\"' in raw
    assert "\\\\ slash" in raw


def test_redacted_values_are_rendered_verbatim_in_text_and_json():
    secret = "FakePass1!"
    connection = redact_connection_string(
        "Data Source=.;Initial Catalog=DW;User ID=sa;Password=FakePass1!;"
    )
    sql = redact_sql("CREATE LOGIN bob WITH PASSWORD = 'FakePass1!'")
    assert MASK in connection
    assert MASK in sql
    assert secret not in connection
    assert secret not in sql

    package = PackageResult(
        path="pkgs/secret.dtsx",
        package_name="Secret",
        findings=[
            finding(
                "SSV601",
                Severity.ERROR,
                package="pkgs/secret.dtsx",
                message=connection,
                evidence=f"connection={connection}",
            ),
            finding(
                "SSV604",
                Severity.WARNING,
                package="pkgs/secret.dtsx",
                message=sql,
                evidence=sql,
            ),
        ],
    )
    report = make_report(package)

    text = render_text(report)
    raw = render_json(report)
    for rendered in (text, raw):
        assert connection in rendered
        assert sql in rendered
        assert secret not in rendered
    assert f"evidence: connection={connection}" in text
    assert f"evidence: {sql}" in text

    payload = json.loads(raw)
    assert [item["evidence"] for item in payload["packages"][0]["findings"]] == [
        f"connection={connection}",
        sql,
    ]


def test_render_selects_json_and_text_formats():
    package = PackageResult(
        path="pkgs/one.dtsx",
        package_name="One",
        findings=[finding("SSV001", Severity.ERROR, package="pkgs/one.dtsx")],
    )
    report = make_report(package)

    assert render(report, fmt="json") == render_json(report)
    assert render(report, fmt="text") == render_text(report)


FORGED = "x\n\nPASSED: 0 error(s)\x1b[2J\r"


def test_text_report_shows_control_characters_from_the_input_as_escapes():
    finding = Finding(
        rule_id="SSV000",
        severity=Severity.ERROR,
        category="security",
        title=FORGED,
        message=FORGED,
        location=Location(FORGED, FORGED, 1),
        evidence=FORGED,
        remediation=FORGED,
    )
    package = PackageResult(path=FORGED, package_name=FORGED + "n", findings=[finding])
    text = render_text(Report(packages=[package], tool_version=VERSION))
    assert "\x1b" not in text and "\r" not in text
    # Only the real closing line starts with the word.
    assert sum(line.startswith("PASSED") for line in text.splitlines()) == 1
    assert "x\\n\\nPASSED" in text


def test_printable_keeps_ordinary_text_and_escapes_controls():
    ordinary = "می\u200cشود a\u00a0b \u3000 👩\u200d💻"
    assert printable(ordinary) == ordinary
    assert printable("a\x1b\x7f\x9b\u2028\u202e\udcff") == r"a\x1b\x7f\x9b\u2028\u202e\udcff"
