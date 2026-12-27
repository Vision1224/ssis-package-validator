"""Golden tests over the committed synthetic SSIS packages.

Each sample isolates one concern, so the expected rule set is exact.  Together
the samples exercise every rule except SSV003 (safety limits), which is covered
by ``test_engine.py`` because it needs an option override rather than a file.
"""

from __future__ import annotations

import json
import os

from ssis_validator.engine import AnalysisOptions, analyze
from ssis_validator.report import render_text
from ssis_validator.rules import rule_metadata

EXPECTED = {
    "valid_package.dtsx": set(),
    "duplicate_identifiers.dtsx": {"SSV301", "SSV302", "SSV303", "SSV304", "SSV306"},
    "missing_connection_reference.dtsx": {"SSV101", "SSV104", "SSV105", "SSV106", "SSV107", "SSV108"},
    "broken_references.dtsx": {
        "SSV201",
        "SSV202",
        "SSV203",
        "SSV204",
        "SSV205",
        "SSV206",
        "SSV207",
        "SSV208",
    },
    "configuration_errors.dtsx": {
        "SSV401",
        "SSV402",
        "SSV403",
        "SSV404",
        "SSV407",
        "SSV409",
        "SSV410",
        "SSV604",
    },
    "security_issues.dtsx": {"SSV408", "SSV601", "SSV602", "SSV603", "SSV605"},
    "best_practices.dtsx": {
        "SSV501",
        "SSV502",
        "SSV503",
        "SSV504",
        "SSV505",
        "SSV506",
        "SSV507",
    },
    "empty_package.dtsx": {"SSV007"},
    "structural_issues.dtsx": {"SSV005", "SSV006", "SSV008", "SSV009", "SSV102", "SSV103", "SSV305"},
    "userkey_protection.dtsx": {"SSV405"},
    "invalid_protection.dtsx": {"SSV406"},
    "malformed.dtsx": {"SSV001"},
    "unsafe_doctype.dtsx": {"SSV002"},
    "not_a_package.dtsx": {"SSV004"},
}

PARSE_FAILURES = {"malformed.dtsx", "unsafe_doctype.dtsx", "not_a_package.dtsx"}


def sample(samples_dir: str, name: str) -> str:
    return os.path.join(samples_dir, name)


def test_every_sample_is_covered_by_expectations(samples_dir):
    files = sorted(name for name in os.listdir(samples_dir) if name.endswith(".dtsx"))
    assert files == sorted(EXPECTED)


def test_each_sample_produces_exactly_the_expected_rules(samples_dir):
    mismatches = {}
    for name, expected in EXPECTED.items():
        report = analyze([sample(samples_dir, name)])
        actual = {finding.rule_id for finding in report.all_findings()}
        if actual != expected:
            mismatches[name] = {"expected": sorted(expected), "actual": sorted(actual)}
    assert mismatches == {}


def test_parse_failures_are_classified(samples_dir):
    for name in EXPECTED:
        report = analyze([sample(samples_dir, name)])
        status = report.packages[0].status
        assert status == ("parse_error" if name in PARSE_FAILURES else "parsed"), name


def test_clean_sample_exits_zero(samples_dir):
    report = analyze([sample(samples_dir, "valid_package.dtsx")])
    assert report.exit_code == 0
    assert list(report.all_findings()) == []


def test_whole_directory_scan_summary(samples_dir):
    report = analyze([samples_dir], AnalysisOptions(fail_on=None))
    summary = report.summary()
    assert summary["packages_scanned"] == len(EXPECTED)
    assert summary["packages_failed_to_parse"] == len(PARSE_FAILURES)
    assert summary["packages_with_findings"] == len(EXPECTED) - 1  # only the clean sample is clean
    assert summary["errors"] > 0 and summary["warnings"] > 0
    assert summary["infos"] > 0


def test_samples_exercise_every_rule_except_ssv003(samples_dir):
    exercised = set()
    for name in EXPECTED:
        report = analyze([sample(samples_dir, name)])
        exercised |= {finding.rule_id for finding in report.all_findings()}
    catalog = {meta.rule_id for meta in rule_metadata()}
    assert catalog - exercised == {"SSV003"}
    assert exercised <= catalog


def test_samples_never_leak_secret_values(samples_dir):
    forbidden = ["SuperSecret!2024", "Hunter2!", "TopSecret"]
    report = analyze([samples_dir], AnalysisOptions(fail_on=None))
    payload = json.dumps(report.to_dict(), ensure_ascii=False)
    text = render_text(report, color=False)
    for needle in forbidden:
        assert needle not in payload, needle
        assert needle not in text, needle


def test_findings_carry_locations_and_remediation(samples_dir):
    report = analyze([sample(samples_dir, "duplicate_identifiers.dtsx")])
    for finding in report.all_findings():
        assert finding.location.package.endswith("duplicate_identifiers.dtsx")
        assert finding.remediation
        assert finding.title
        assert finding.message


def test_report_for_samples_is_deterministic(samples_dir):
    first = analyze([samples_dir], AnalysisOptions(fail_on=None)).to_dict()
    second = analyze([samples_dir], AnalysisOptions(fail_on=None)).to_dict()
    first.pop("generated_at")
    second.pop("generated_at")
    assert first == second
