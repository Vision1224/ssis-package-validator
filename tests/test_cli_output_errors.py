"""An unwritable --output is a usage error, not a traceback."""

import os
from pathlib import Path

from ssis_validator.cli import main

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
