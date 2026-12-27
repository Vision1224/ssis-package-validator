"""Release-readiness contracts: versions, artifacts, privacy, reproducibility.

These are fast and run on every interpreter in the matrix. The heavier
installed-artifact proof lives in ``scripts/verify_release.py`` because building
a wheel and a venv does not belong in the unit suite.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest

from ssis_validator.engine import AnalysisOptions, analyze
from ssis_validator.report import render_json, render_text

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = REPO_ROOT / "samples"
FORBIDDEN_SECRETS = ("SuperSecret!2024", "Hunter2!", "TopSecret", "P@ssw0rd!")
ABSOLUTE_PATH_RE = re.compile(
    r"(?<![\w.-])/(?:home|Users|workspace|tmp|root|opt|var|usr|private|mnt)/"
)


def read(*parts: str) -> str:
    return (REPO_ROOT.joinpath(*parts)).read_text(encoding="utf-8")


def pyproject() -> str:
    return read("pyproject.toml")


def privacy_problems(text: str) -> list:
    problems = [f"fake secret leaked: {needle}" for needle in FORBIDDEN_SECRETS
                if needle in text]
    problems.extend(f"absolute path leaked: {match.group(0)}"
                    for match in ABSOLUTE_PATH_RE.finditer(text))
    for path in (str(REPO_ROOT), str(Path.home())):
        if path in text:
            problems.append(f"checkout path leaked: {path}")
    return problems


def test_pyproject_and_package_version_agree():
    match = re.search(r'(?m)^version = "([^"]+)"', pyproject())
    assert match, "pyproject.toml has no project version"
    from ssis_validator import __version__

    assert match.group(1) == __version__


def test_supported_python_range_is_declared():
    text = pyproject()
    assert 'requires-python = ">=3.9"' in text
    for minor in range(9, 14):
        assert f"Programming Language :: Python :: 3.{minor}" in text
    assert 'target-version = "py39"' in text


def test_ci_matrix_covers_every_supported_version():
    workflow = read(".github", "workflows", "ci.yml")
    for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
        assert f'"{version}"' in workflow, version


def test_zero_runtime_dependencies():
    assert re.search(r"(?m)^dependencies = \[\]$", pyproject())


def test_console_script_entry_point_is_declared():
    assert 'ssis-validate = "ssis_validator.cli:main"' in pyproject()


def test_sdist_manifest_includes_acceptance_inputs():
    text = read("MANIFEST.in")
    for piece in ("tests", "samples", "schemas", "docs", "scripts"):
        assert piece in text, piece


def test_release_doc_records_versions_and_limitations():
    text = read("docs", "RELEASE.md")
    assert text.startswith("# ")
    assert "Known limitations" in text
    for needle in ("3.9", "3.13", "verify_release.py", "Reproducible", "Privacy"):
        assert needle in text, needle


def test_readme_links_the_release_doc():
    text = read("README.md")
    assert "docs/RELEASE.md" in text
    assert (REPO_ROOT / "docs" / "RELEASE.md").exists()


def _portable_report(monkeypatch):
    monkeypatch.setenv("SSIS_VALIDATOR_TIMESTAMP", "2000-01-01T00:00:00Z")
    options = AnalysisOptions(fail_on=None, path_base=str(REPO_ROOT))
    return analyze([str(SAMPLES)], options)


def test_reports_are_privacy_safe(monkeypatch):
    report = _portable_report(monkeypatch)
    payload = render_json(report)
    text = render_text(report, color=False)

    assert privacy_problems(payload) == []
    assert privacy_problems(text) == []
    assert "***" in payload, "expected redaction markers in the corpus report"
    for package in report.packages:
        assert not os.path.isabs(package.path)
        assert package.path.startswith("samples/")


def test_reports_are_byte_reproducible(monkeypatch):
    first = render_json(_portable_report(monkeypatch))
    second = render_json(_portable_report(monkeypatch))
    assert first == second
    assert json.loads(first)["generated_at"] == "2000-01-01T00:00:00Z"


@pytest.mark.parametrize(
    "name",
    ["samples-report.json", "samples-report.txt"],
)
def test_committed_evidence_is_privacy_safe(name):
    text = read("evidence", name)
    assert privacy_problems(text) == []


def test_report_schema_version_is_stable(monkeypatch):
    payload = json.loads(render_json(_portable_report(monkeypatch)))
    assert payload["schema_version"] == "1.0"
    assert payload["tool"]["name"] == "ssis-package-validator"
    assert len(payload["rules_applied"]) == 53
    assert payload["summary"]["findings_total"] == 60
