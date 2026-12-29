"""Regression tests for CLI input options and input-path error handling."""

from __future__ import annotations

import json

from ssis_validator import TOOL_NAME
from ssis_validator.cli import main
from support import make_package


def write_package(tmp_path):
    path = tmp_path / "clean.dtsx"
    path.write_text(make_package(), encoding="utf-8")
    return path


def test_max_text_chars_option_is_enforced(tmp_path, capsys):
    path = write_package(tmp_path)

    assert main([str(path), "--max-text-chars", "100000"]) == 0
    capsys.readouterr()

    assert main([str(path), "--format", "json", "--max-text-chars", "10"]) == 1
    payload = json.loads(capsys.readouterr().out)
    findings = payload["packages"][0]["findings"]
    assert any(finding["rule_id"] == "SSV003" for finding in findings)
    assert any("text_too_large" in finding.get("evidence", "") for finding in findings)


def test_missing_path_error_includes_help_hint(tmp_path, capsys):
    missing = tmp_path / "missing.dtsx"

    assert main([str(missing)]) == 2
    err = capsys.readouterr().err
    assert "does not exist" in err
    assert f"try '{TOOL_NAME} --help' for usage" in err
    assert "Traceback" not in err


def test_select_cannot_pass_a_file_that_did_not_parse(tmp_path, capsys):
    broken = tmp_path / "broken.dtsx"
    broken.write_text("<not-closed", encoding="utf-8")

    assert main([str(broken), "--select", "SSV1*,SSV6*"]) == 1
    assert "SSV001" in capsys.readouterr().out

    # An explicit --ignore still silences it, but the file is not reported OK.
    assert main([str(broken), "--ignore", "SSV0*"]) == 0
    out = capsys.readouterr().out
    assert "FAIL " in out
    assert "OK   " not in out
