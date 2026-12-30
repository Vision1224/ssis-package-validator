"""An unwritable --output is a usage error, not a traceback."""

import io
import os
import sys
from pathlib import Path

import pytest

from ssis_validator.cli import main
from support import make_package

SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "valid_package.dtsx"


def test_output_that_is_a_directory(tmp_path, capsys):
    assert main([str(SAMPLE), "--output", str(tmp_path)]) == 2
    assert "cannot write report" in capsys.readouterr().err


def test_output_below_a_file(tmp_path, capsys):
    blocker = tmp_path / "blocker"
    blocker.write_text("x")
    assert main([str(SAMPLE), "--output", str(blocker / "report.txt")]) == 2
    assert "cannot write report" in capsys.readouterr().err


def test_undecodable_file_name_does_not_truncate_the_report(tmp_path):
    packages = tmp_path / "packages"
    packages.mkdir()
    name = os.fsdecode(b"bad\xff.dtsx")
    (packages / name).write_bytes(SAMPLE.read_bytes())
    report = tmp_path / "report.txt"

    assert main([str(packages), "--output", str(report)]) == 0
    assert "bad" in report.read_text(encoding="utf-8")


def test_undecodable_file_name_on_stdout(tmp_path, monkeypatch):
    (tmp_path / os.fsdecode(b"bad\xff.dtsx")).write_bytes(SAMPLE.read_bytes())
    stdout = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors="strict")
    monkeypatch.setattr(sys, "stdout", stdout)

    assert main([str(tmp_path)]) == 0
    assert b"bad" in stdout.buffer.getvalue()


FORGE = "x\x1b[2J\nPASSED: forged\r"


def _clean_package(tmp_path):
    path = tmp_path / "clean.dtsx"
    path.write_text(make_package(), encoding="utf-8")
    return str(path)


def _no_forged_lines(err):
    assert "\x1b" not in err and "\r" not in err
    assert not any(line.startswith("PASSED") for line in err.splitlines())


def test_an_unknown_argument_cannot_forge_lines(tmp_path, capsys):
    path = _clean_package(tmp_path)
    assert main([path, "--" + FORGE]) == 2
    _no_forged_lines(capsys.readouterr().err)


@pytest.mark.parametrize("blocked", [False, True])
def test_the_output_file_messages_cannot_forge_lines(tmp_path, capsys, blocked):
    path = _clean_package(tmp_path)
    target = tmp_path / FORGE
    try:
        if blocked:
            target.mkdir()
        else:
            target.write_text("", encoding="utf-8")
    except OSError:
        pytest.skip("this file system refuses the name")
    assert main([path, "--output", str(target)]) == (2 if blocked else 0)
    _no_forged_lines(capsys.readouterr().err)
