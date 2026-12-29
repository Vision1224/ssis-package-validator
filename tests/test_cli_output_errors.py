"""An unwritable --output is a usage error, not a traceback."""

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
