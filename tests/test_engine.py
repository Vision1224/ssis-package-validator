"""Tests for package discovery, rule selection, thresholds and exit codes."""

from __future__ import annotations

import json
import os

import pytest

from ssis_validator.engine import AnalysisOptions, analyze, discover_packages, render_rule_catalog
from ssis_validator.errors import InputError
from ssis_validator.models import Severity
from ssis_validator.safe_xml import SafeXmlLimits
from support import make_package, task, variable


def write(tmp_path, name: str, xml: str) -> str:
    path = os.path.join(str(tmp_path), name)
    os.makedirs(os.path.dirname(path), exist_ok=True) if os.path.dirname(path) else None
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(xml)
    return path


def symlink(target, link):
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links are not available")


def test_discover_directory_is_recursive_and_sorted(tmp_path):
    write(tmp_path, "b.dtsx", make_package())
    write(tmp_path, "a.dtsx", make_package())
    write(tmp_path, "nested/c.dtsx", make_package())
    write(tmp_path, "ignored.txt", "not a package")
    found = discover_packages([str(tmp_path)])
    assert [os.path.basename(path) for path in found] == ["a.dtsx", "b.dtsx", "c.dtsx"]


def test_discover_directory_non_recursive(tmp_path):
    write(tmp_path, "a.dtsx", make_package())
    write(tmp_path, "nested/c.dtsx", make_package())
    found = discover_packages([str(tmp_path)], recursive=False)
    assert [os.path.basename(path) for path in found] == ["a.dtsx"]


def test_discover_deduplicates_inputs(tmp_path):
    path = write(tmp_path, "a.dtsx", make_package())
    assert discover_packages([path, path, str(tmp_path)]) == [path]


def test_discover_missing_path_raises(tmp_path):
    with pytest.raises(InputError):
        discover_packages([str(tmp_path / "missing.dtsx")])


def test_discover_empty_directory_raises(tmp_path):
    with pytest.raises(InputError):
        discover_packages([str(tmp_path)])


def test_discover_requires_paths():
    with pytest.raises(InputError):
        discover_packages([])


def test_report_structure_and_summary(tmp_path):
    write(tmp_path, "clean.dtsx", make_package())
    write(
        tmp_path,
        "dirty.dtsx",
        make_package(
            variables=[variable("Orphan")],
            executables=[task("Task 1", connection="CM_Missing")],
        ),
    )
    report = analyze([str(tmp_path)])
    payload = report.to_dict()
    assert payload["summary"]["packages_scanned"] == 2
    assert payload["summary"]["packages_with_findings"] == 1
    assert payload["summary"]["warnings"] == payload["summary"]["severity_counts"]["warning"]
    assert payload["summary"]["exit_code"] == 1
    assert payload["summary"]["status"] == "failed"
    assert sorted(payload["packages"][0].keys()) == [
        "findings",
        "package_name",
        "path",
        "stats",
        "status",
    ]


def test_exit_code_is_zero_when_only_warnings_and_fail_on_error(tmp_path):
    write(tmp_path, "warn.dtsx", make_package(variables=[variable("Orphan")]))
    report = analyze([str(tmp_path)], AnalysisOptions(fail_on=Severity.ERROR))
    assert report.severity_counts()["warning"] == 1
    assert report.exit_code == 0
    assert report.status == "passed"


def test_fail_on_warning(tmp_path):
    write(tmp_path, "warn.dtsx", make_package(variables=[variable("Orphan")]))
    report = analyze([str(tmp_path)], AnalysisOptions(fail_on=Severity.WARNING))
    assert report.exit_code == 1


def test_fail_on_none_never_fails(tmp_path):
    write(tmp_path, "err.dtsx", make_package(executables=[task("Task 1", connection="CM_Missing")]))
    report = analyze([str(tmp_path)], AnalysisOptions(fail_on=None))
    assert report.severity_counts()["error"] == 1
    assert report.exit_code == 0
    assert report.status == "passed"


def test_min_severity_filters_reported_findings(tmp_path):
    write(
        tmp_path,
        "mix.dtsx",
        make_package(
            variables=[variable("Orphan")],
            executables=[task("Task 1", connection="CM_Missing")],
        ),
    )
    report = analyze([str(tmp_path)], AnalysisOptions(min_severity=Severity.ERROR))
    assert report.severity_counts()["warning"] == 0
    assert report.severity_counts()["error"] == 1


def test_select_limits_rules(tmp_path):
    write(
        tmp_path,
        "mix.dtsx",
        make_package(
            variables=[variable("Orphan")],
            executables=[task("Task 1", connection="CM_Missing")],
        ),
    )
    report = analyze([str(tmp_path)], AnalysisOptions(select_rules=frozenset({"SSV204"})))
    assert report.rules_applied == ["SSV204"]
    assert {finding.rule_id for finding in report.all_findings()} == {"SSV204"}


def test_ignore_removes_rules(tmp_path):
    write(
        tmp_path,
        "mix.dtsx",
        make_package(
            variables=[variable("Orphan")],
            executables=[task("Task 1", connection="CM_Missing")],
        ),
    )
    report = analyze([str(tmp_path)], AnalysisOptions(ignore_rules=frozenset({"SSV204"})))
    assert "SSV204" not in report.rules_applied
    assert "SSV204" not in {finding.rule_id for finding in report.all_findings()}


def test_parse_error_becomes_a_finding(tmp_path):
    write(tmp_path, "broken.dtsx", "<DTS:Executable><unclosed></DTS:Executable>")
    report = analyze([str(tmp_path)])
    (package,) = report.packages
    assert package.status == "parse_error"
    assert package.parse_error
    assert [finding.rule_id for finding in package.findings] == ["SSV001"]


def test_parse_error_respects_ignore_list(tmp_path):
    write(tmp_path, "broken.dtsx", "<DTS:Executable>")
    report = analyze([str(tmp_path)], AnalysisOptions(ignore_rules=frozenset({"SSV001"})))
    assert report.packages[0].status == "parse_error"
    assert report.packages[0].findings == []
    assert report.exit_code == 0


def test_security_limit_violation_maps_to_ssv003(tmp_path):
    write(tmp_path, "big.dtsx", make_package())
    report = analyze(
        [str(tmp_path)],
        AnalysisOptions(limits=SafeXmlLimits(max_elements=1)),
    )
    assert [finding.rule_id for finding in report.all_findings()] == ["SSV003"]


def test_unsafe_xml_maps_to_ssv002(tmp_path):
    write(
        tmp_path,
        "xxe.dtsx",
        '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>',
    )
    report = analyze([str(tmp_path)])
    assert [finding.rule_id for finding in report.all_findings()] == ["SSV002"]


def test_non_package_maps_to_ssv004(tmp_path):
    write(tmp_path, "project.dtsx", '<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003"/>')
    report = analyze([str(tmp_path)])
    assert [finding.rule_id for finding in report.all_findings()] == ["SSV004"]


def test_generated_at_override_for_reproducible_reports(tmp_path, monkeypatch):
    write(tmp_path, "a.dtsx", make_package())
    monkeypatch.setenv("SSIS_VALIDATOR_TIMESTAMP", "2026-01-01T00:00:00Z")
    report = analyze([str(tmp_path)])
    assert report.generated_at == "2026-01-01T00:00:00Z"


def test_report_options_are_recorded(tmp_path):
    write(tmp_path, "a.dtsx", make_package())
    report = analyze(
        [str(tmp_path)],
        AnalysisOptions(
            fail_on=Severity.WARNING,
            min_severity=Severity.INFO,
            select_rules=frozenset({"SSV101"}),
            ignore_rules=frozenset({"SSV102"}),
            recursive=False,
        ),
    )
    payload = report.options
    assert payload["fail_on"] == "warning"
    assert payload["select_rules"] == ["SSV101"]
    assert payload["ignore_rules"] == ["SSV102"]
    assert payload["recursive"] is False


def test_rules_applied_is_sorted_and_excludes_ignored(tmp_path):
    write(tmp_path, "a.dtsx", make_package())
    report = analyze([str(tmp_path)], AnalysisOptions(ignore_rules=frozenset({"SSV101", "SSV001"})))
    assert report.rules_applied == sorted(report.rules_applied)
    assert "SSV101" not in report.rules_applied
    assert "SSV001" not in report.rules_applied


def test_report_is_json_serialisable(tmp_path):
    write(tmp_path, "a.dtsx", make_package(variables=[variable("Orphan")]))
    report = analyze([str(tmp_path)])
    text = json.dumps(report.to_dict(), ensure_ascii=False)
    assert json.loads(text)["schema_version"] == "1.0"


def test_rule_catalog_rendering():
    text = render_rule_catalog()
    assert "SSV001" in text
    assert "SSV601" in text
    assert "[security]" in text


def test_relative_paths_make_reports_machine_independent(tmp_path):
    package_dir = tmp_path / "pkgs"
    package_dir.mkdir()
    write(package_dir, "a.dtsx", make_package())
    report = analyze([str(package_dir)], AnalysisOptions(path_base=str(tmp_path)))
    assert [item.path for item in report.packages] == ["pkgs/a.dtsx"]
    assert report.packages[0].status == "parsed"
    payload = json.loads(json.dumps(report.to_dict()))
    # The base is recorded symbolically so the report never leaks the host path.
    assert payload["options"]["path_base"] == "."
    assert str(tmp_path) not in json.dumps(payload["packages"])


def test_same_corpus_moved_between_directories_reports_identically(tmp_path, monkeypatch):
    first = tmp_path / "one"
    second = tmp_path / "deeper" / "two"
    first.mkdir()
    second.mkdir(parents=True)
    for directory in (first, second):
        payload = make_package(executables=[task("Bad", connection="CM_Ghost")])
        write(directory, "a.dtsx", payload)
    monkeypatch.setenv("SSIS_VALIDATOR_TIMESTAMP", "2000-01-01T00:00:00Z")

    def packages_of(directory):
        report = analyze([str(directory)], AnalysisOptions(path_base=str(directory)))
        assert str(directory) not in json.dumps(report.to_dict()["packages"])
        return report.to_dict()["packages"]

    # Same relative layout under two different absolute roots: the package
    # results, findings included, must be byte-identical.
    assert packages_of(first) == packages_of(second)


def test_display_path_handles_missing_base_and_odd_input():
    from ssis_validator.engine import display_path

    assert display_path("/a/b/c.dtsx", None) == "/a/b/c.dtsx"
    assert display_path("/a/b/c.dtsx", "") == "/a/b/c.dtsx"
    assert display_path("/a/b/c.dtsx", "/a") == "b/c.dtsx"


def test_discover_finds_the_extension_in_any_case(tmp_path):
    write(tmp_path, "a.dtsx", make_package())
    write(tmp_path, "B.DTSX", make_package())
    write(tmp_path, "nested/c.Dtsx", make_package())
    write(tmp_path, "old.dtsx.bak", "not a package")
    found = discover_packages([str(tmp_path)])
    assert sorted(os.path.basename(path) for path in found) == ["B.DTSX", "a.dtsx", "c.Dtsx"]


@pytest.mark.parametrize("recursive", [True, False])
def test_discover_treats_a_directory_name_literally(tmp_path, recursive):
    # "proj[1]" read as a pattern means "proj1", a different folder.
    write(tmp_path, "proj[1]/mine.dtsx", make_package())
    write(tmp_path, "proj1/other.dtsx", make_package())
    found = discover_packages([str(tmp_path / "proj[1]")], recursive=recursive)
    assert [os.path.basename(path) for path in found] == ["mine.dtsx"]


def test_discover_directory_with_no_package_files_raises(tmp_path):
    (tmp_path / "not-a-file.dtsx").mkdir()
    with pytest.raises(InputError):
        discover_packages([str(tmp_path)])


def test_discover_reads_hidden_files_and_folders(tmp_path):
    write(tmp_path, ".hidden.dtsx", make_package())
    write(tmp_path, ".ssis/inside.dtsx", make_package())
    found = discover_packages([str(tmp_path)])
    assert sorted(os.path.basename(path) for path in found) == [".hidden.dtsx", "inside.dtsx"]


def test_discover_refuses_a_broken_package_link(tmp_path):
    write(tmp_path, "ok.dtsx", make_package())
    symlink(tmp_path / "gone", tmp_path / "gone.dtsx")
    with pytest.raises(InputError, match="gone.dtsx"):
        discover_packages([str(tmp_path)])


def test_discover_refuses_a_folder_it_cannot_list(tmp_path, monkeypatch):
    write(tmp_path, "ok.dtsx", make_package())
    write(tmp_path, "locked/inside.dtsx", make_package())
    real_scandir = os.scandir

    def scandir(path="."):
        if os.path.basename(os.fspath(path)) == "locked":
            raise PermissionError(13, "Permission denied", os.fspath(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)
    with pytest.raises(InputError, match="locked"):
        discover_packages([str(tmp_path)])


def test_discover_stops_at_link_loops(tmp_path):
    write(tmp_path, "a.dtsx", make_package())
    symlink(tmp_path, tmp_path / "x")
    symlink(tmp_path, tmp_path / "y")
    assert discover_packages([str(tmp_path)]) == [os.path.join(str(tmp_path), "a.dtsx")]


def test_discover_follows_a_linked_folder(tmp_path):
    write(tmp_path, "elsewhere/b.dtsx", make_package())
    (tmp_path / "root").mkdir()
    symlink(tmp_path / "elsewhere", tmp_path / "root" / "link")
    found = discover_packages([str(tmp_path / "root")])
    assert [os.path.basename(path) for path in found] == ["b.dtsx"]


def test_discover_refuses_a_link_it_cannot_follow(tmp_path, monkeypatch):
    # A linked folder behind a locked parent looks like a file to os.walk.
    write(tmp_path, "ok.dtsx", make_package())
    symlink(tmp_path / "gone", tmp_path / "linked")
    real_stat = os.stat

    def stat(path, *args, **kwargs):
        if os.path.basename(os.fspath(path)) == "linked":
            raise PermissionError(13, "Permission denied", os.fspath(path))
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat)
    with pytest.raises(InputError, match="linked"):
        discover_packages([str(tmp_path)])


def test_discover_passes_over_a_link_to_nothing(tmp_path):
    write(tmp_path, "ok.dtsx", make_package())
    symlink(tmp_path / "gone", tmp_path / "other")
    assert [os.path.basename(p) for p in discover_packages([str(tmp_path)])] == ["ok.dtsx"]


def test_discover_errors_escape_control_characters(tmp_path):
    write(tmp_path, "ok.dtsx", make_package())
    try:
        (tmp_path / "bad\nPASSED").mkdir()
    except OSError:
        pytest.skip("this file system refuses the name")
    symlink(tmp_path / "gone", tmp_path / "bad\nPASSED" / "z.dtsx")
    with pytest.raises(InputError) as caught:
        discover_packages([str(tmp_path)])
    assert "\n" not in str(caught.value)
    assert "bad\\nPASSED" in str(caught.value)


def test_discover_refuses_a_link_that_loops_on_itself(tmp_path):
    write(tmp_path, "ok.dtsx", make_package())
    symlink(tmp_path / "self", tmp_path / "self")
    with pytest.raises(InputError, match="self"):
        discover_packages([str(tmp_path)])
