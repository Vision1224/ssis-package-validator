"""Keep documentation honest: it must match the live catalog and existing files."""

from __future__ import annotations

import importlib.util
import os
import re

import pytest

from ssis_validator.rules import rule_metadata

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(REPO_ROOT, "docs")


def read(*parts: str) -> str:
    with open(os.path.join(REPO_ROOT, *parts), encoding="utf-8") as handle:
        return handle.read()


def load_renderer():
    path = os.path.join(REPO_ROOT, "scripts", "render_rules_doc.py")
    spec = importlib.util.spec_from_file_location("render_rules_doc", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_rules_doc_matches_generator_output():
    rendered = load_renderer().render()
    committed = read("docs", "RULES.md")
    assert committed.strip() == rendered.strip(), (
        "docs/RULES.md is stale; run python3 scripts/render_rules_doc.py"
    )


def test_rules_doc_lists_every_rule_and_title():
    text = read("docs", "RULES.md")
    for meta in rule_metadata():
        assert f"`{meta.rule_id}`" in text, meta.rule_id
        assert meta.title in text, meta.rule_id


@pytest.mark.parametrize(
    "name",
    ["RULES.md", "ARCHITECTURE.md", "SECURITY.md", "CI.md", "BEFORE_AFTER.md",
     "ACCEPTANCE.md", "RELEASE.md"],
)
def test_documentation_files_exist_and_are_substantial(name):
    text = read("docs", name)
    assert len(text.splitlines()) > 30, name
    assert text.startswith("# "), name


def test_readme_documents_the_contract():
    text = read("README.md")
    for needle in (
        "ssis-validate",
        "--fail-on",
        "--format json",
        "--list-rules",
        "Exit code",
        "docs/RULES.md",
        "docs/SECURITY.md",
        "schemas/report.schema.json",
        "evidence/SUMMARY.md",
    ):
        assert needle in text, needle


def test_readme_links_work_on_pypi_and_resolve():
    # README.md is also the PyPI project page, where relative links are broken.
    links = re.findall(r"\]\(([^)]+)\)", read("README.md"))
    assert [link for link in links if not link.startswith(("https://", "#"))] == []
    repo = "https://github.com/Vision1224/ssis-package-validator/"
    local = [link for link in links if link.startswith((repo + "blob/", repo + "tree/"))]
    assert local
    for link in local:
        target = link[len(repo) :].split("#")[0].split("/", 2)[2]
        assert os.path.exists(os.path.join(REPO_ROOT, target)), link


def test_acceptance_doc_covers_every_requirement_area():
    text = read("docs", "ACCEPTANCE.md")
    for needle in (
        "Static analysis",
        "Configuration validation",
        "Missing references",
        "Duplicate identifiers",
        "Connection-manager references",
        "Actionable warnings",
        "CLI",
        "JSON reports",
        "Synthetic SSIS packages",
        "Safe XML parsing",
        "Comprehensive tests",
        "Working documentation",
    ):
        assert needle in text, needle


def test_cli_contract_documented_in_module_docstring():
    from ssis_validator import cli

    docstring = cli.__doc__ or ""
    for code in ("0", "1", "2", "3"):
        assert f"{code} " in docstring, code


def test_evidence_artifacts_are_committed():
    for name in (
        "SUMMARY.md",
        "samples-report.json",
        "samples-report.txt",
        "rule-catalog.txt",
        "SHA256SUMS",
    ):
        assert os.path.exists(os.path.join(REPO_ROOT, "evidence", name)), name
