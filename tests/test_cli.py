"""End-to-end tests for the ``ssis-validate`` command line interface."""

from __future__ import annotations

import json
import os

import pytest

from ssis_validator import __version__
from ssis_validator.cli import main
from support import make_package, task, variable


def write(tmp_path, name: str, xml: str) -> str:
    path = os.path.join(str(tmp_path), name)
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(xml)
    return path


def dirty_xml() -> str:
    return make_package(
        variables=[variable("Orphan")],
        executables=[task("Task 1", connection="CM_Missing")],
    )


def test_list_rules(tmp_path, capsys):
    assert main(["--list-rules"]) == 0
    out = capsys.readouterr().out
    assert "SSV001" in out
    assert "SSV601" in out
    assert "[security]" in out


def test_no_paths_is_usage_error(capsys):
    assert main([]) == 2
    assert "at least one path is required" in capsys.readouterr().err


def test_missing_path_is_usage_error(tmp_path, capsys):
    assert main([str(tmp_path / "nope.dtsx")]) == 2
    assert "does not exist" in capsys.readouterr().err


def test_clean_package_exits_zero(tmp_path, capsys):
    path = write(tmp_path, "clean.dtsx", make_package())
    assert main([path]) == 0
    out = capsys.readouterr().out
    assert "PASSED" in out
    assert "OK" in out


def test_dirty_package_exits_one(tmp_path, capsys):
    path = write(tmp_path, "dirty.dtsx", dirty_xml())
    assert main([path]) == 1
    out = capsys.readouterr().out
    assert "FAILED" in out
    assert "SSV106" in out


def test_json_to_stdout(tmp_path, capsys):
    path = write(tmp_path, "dirty.dtsx", dirty_xml())
    assert main([path, "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == "1.0"
    assert payload["summary"]["errors"] >= 1


def test_json_output_file(tmp_path, capsys):
    path = write(tmp_path, "dirty.dtsx", dirty_xml())
    target = tmp_path / "reports" / "report.json"
    assert main([path, "--format", "json", "--output", str(target)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "wrote" in captured.err
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["summary"]["findings_total"] >= 1


def test_output_file_cannot_overwrite_input_package(tmp_path, capsys):
    path = write(tmp_path, "clean.dtsx", make_package())
    with open(path, "rb") as handle:
        original = handle.read()
    assert main([path, "--format", "json", "--output", path]) == 2
    captured = capsys.readouterr()
    assert "refusing" in captured.err
    with open(path, "rb") as handle:
        assert handle.read() == original


def test_output_symlink_to_input_package_is_refused(tmp_path, capsys):
    path = write(tmp_path, "clean.dtsx", make_package())
    with open(path, "rb") as handle:
        original = handle.read()
    link = tmp_path / "report.json"
    try:
        os.symlink(path, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this platform")
    assert main([path, "--format", "json", "--output", str(link)]) == 2
    captured = capsys.readouterr()
    assert "refusing" in captured.err
    with open(path, "rb") as handle:
        assert handle.read() == original


def test_fail_on_none_exits_zero(tmp_path, capsys):
    path = write(tmp_path, "dirty.dtsx", dirty_xml())
    assert main([path, "--fail-on", "none"]) == 0
    assert "PASSED" in capsys.readouterr().out


def test_fail_on_warning_exits_one(tmp_path, capsys):
    path = write(tmp_path, "warn.dtsx", make_package(variables=[variable("Orphan")]))
    assert main([path, "--fail-on", "warning"]) == 1


def test_fail_on_info_exits_one_for_info_findings(tmp_path, capsys):
    path = write(
        tmp_path,
        "info.dtsx",
        make_package(
            executables=[
                task(
                    "Task 1",
                    extra='<DTS:PropertyExpression DTS:Name="SqlStatementSource">'
                    "@[$Project::Env]</DTS:PropertyExpression>",
                )
            ]
        ),
    )
    assert main([path, "--fail-on", "info"]) == 1
    capsys.readouterr()


def test_min_severity_hides_warnings(tmp_path, capsys):
    path = write(tmp_path, "dirty.dtsx", dirty_xml())
    assert main([path, "--min-severity", "error"]) == 1
    out = capsys.readouterr().out
    assert "SSV204" not in out
    assert "0 warning(s)" in out


def test_select_single_rule(tmp_path, capsys):
    path = write(tmp_path, "dirty.dtsx", dirty_xml())
    assert main([path, "--select", "SSV204"]) == 0
    out = capsys.readouterr().out
    assert "SSV204" in out
    assert "SSV106" not in out


def test_ignore_glob(tmp_path, capsys):
    path = write(tmp_path, "dirty.dtsx", dirty_xml())
    assert main([path, "--ignore", "SSV1*"]) == 0
    out = capsys.readouterr().out
    assert "SSV106" not in out


def test_unknown_rule_id_is_usage_error(tmp_path, capsys):
    path = write(tmp_path, "clean.dtsx", make_package())
    assert main([path, "--select", "SSV999"]) == 2
    assert "unknown rule" in capsys.readouterr().err


def test_invalid_format_is_usage_error(tmp_path, capsys):
    path = write(tmp_path, "clean.dtsx", make_package())
    assert main([path, "--format", "xml"]) == 2
    assert "invalid choice" in capsys.readouterr().err


def test_quiet_suppresses_findings_but_keeps_summary(tmp_path, capsys):
    path = write(tmp_path, "dirty.dtsx", dirty_xml())
    assert main([path, "--quiet"]) == 1
    out = capsys.readouterr().out
    assert "FAIL" in out
    assert "fix:" not in out
    assert "FAILED:" in out


def test_no_remediation_removes_fix_lines(tmp_path, capsys):
    path = write(tmp_path, "dirty.dtsx", dirty_xml())
    assert main([path, "--no-remediation"]) == 1
    assert "fix:" not in capsys.readouterr().out


def test_text_output_has_no_ansi_escape_when_piped(tmp_path, capsys):
    path = write(tmp_path, "dirty.dtsx", dirty_xml())
    main([path])
    out = capsys.readouterr().out
    assert "\033[" not in out


def test_directory_scan_is_recursive(tmp_path, capsys):
    write(tmp_path, "top.dtsx", make_package())
    write(tmp_path, "nested/deep.dtsx", dirty_xml())
    assert main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "scanned 2 package(s)" in out


def test_no_recursive_skips_subdirectories(tmp_path, capsys):
    write(tmp_path, "top.dtsx", make_package())
    write(tmp_path, "nested/deep.dtsx", dirty_xml())
    assert main([str(tmp_path), "--no-recursive"]) == 0
    assert "scanned 1 package(s)" in capsys.readouterr().out


def test_safety_limit_override(tmp_path, capsys):
    path = write(tmp_path, "clean.dtsx", make_package())
    assert main([path, "--max-elements", "2"]) == 1
    out = capsys.readouterr().out
    assert "SSV003" in out


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_help_documents_exit_codes(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "--fail-on" in out
    assert "ssis-validate" in out


def test_report_file_matches_stdout_json(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("SSIS_VALIDATOR_TIMESTAMP", "2026-01-01T00:00:00Z")
    path = write(tmp_path, "dirty.dtsx", dirty_xml())
    target = tmp_path / "report.json"
    main([path, "--format", "json", "--output", str(target)])
    capsys.readouterr()
    from_file = target.read_text(encoding="utf-8")
    main([path, "--format", "json"])
    from_stdout = capsys.readouterr().out
    assert json.loads(from_file) == json.loads(from_stdout)


def test_relative_paths_flag_keeps_reports_portable(tmp_path, monkeypatch, capsys):
    from ssis_validator.cli import main
    from support import make_package

    package_dir = tmp_path / "pkgs"
    package_dir.mkdir()
    (package_dir / "clean.dtsx").write_text(make_package(), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    code = main(["pkgs", "--format", "json", "--relative-paths"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["packages"][0]["path"] == "pkgs/clean.dtsx"
    assert payload["options"]["path_base"] == "."
    assert str(tmp_path) not in capsys.readouterr().out


def test_absolute_paths_are_the_default(tmp_path, capsys):
    from ssis_validator.cli import main
    from support import make_package

    target = tmp_path / "clean.dtsx"
    target.write_text(make_package(), encoding="utf-8")
    code = main([str(target), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["packages"][0]["path"] == str(target)
    assert payload["options"]["path_base"] is None


@pytest.mark.parametrize(
    "rules",
    [
        ["--select", ","],
        ["--select", " "],
        ["--ignore", "*"],
        ["--select", "SSV204", "--ignore", "SSV2*"],
    ],
)
def test_a_run_with_no_rules_is_a_usage_error(tmp_path, capsys, rules):
    # It used to check nothing and print PASSED.
    path = write(tmp_path, "dirty.dtsx", dirty_xml())
    assert main([path, *rules]) == 2
    captured = capsys.readouterr()
    assert "no rules left to run" in captured.err
    assert captured.out == ""
