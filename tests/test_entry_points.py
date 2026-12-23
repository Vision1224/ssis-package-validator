"""Tests for the module entry point and the installed console script."""

from __future__ import annotations

import os
import shutil
import site
import subprocess
import sys
import sysconfig

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(REPO_ROOT, "src")
SAMPLES = os.path.join(REPO_ROOT, "samples")


def find_console_script():
    """Locate ``ssis-validate`` even when its scripts directory is off ``PATH``."""

    suffix = ".exe" if os.name == "nt" else ""
    found = shutil.which("ssis-validate")
    if found:
        return found
    candidates = [
        os.path.join(sysconfig.get_path("scripts"), "ssis-validate" + suffix),
        os.path.join(os.path.dirname(sys.executable), "ssis-validate" + suffix),
    ]
    if site.USER_BASE:
        candidates.append(os.path.join(site.USER_BASE, "bin", "ssis-validate" + suffix))
        candidates.append(os.path.join(site.USER_BASE, "Scripts", "ssis-validate" + suffix))
    return next((path for path in candidates if os.path.exists(path)), None)


def run_module(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC
    env.pop("SSIS_VALIDATOR_TIMESTAMP", None)
    return subprocess.run(
        [sys.executable, "-m", "ssis_validator", *args],
        capture_output=True,
        text=True,
        env=env,
        cwd=REPO_ROOT,
    )


def test_python_m_reports_version():
    result = run_module("--version")
    assert result.returncode == 0
    assert "ssis-package-validator" in result.stdout


def test_python_m_scans_samples():
    from ssis_validator import __version__

    result = run_module(os.path.join(SAMPLES, "valid_package.dtsx"))
    assert result.returncode == 0
    assert __version__ in result.stdout


def test_python_m_list_rules_via_module():
    result = run_module("--list-rules")
    assert result.returncode == 0
    assert "SSV101" in result.stdout


def test_python_m_usage_error():
    result = run_module()
    assert result.returncode == 2
    assert "at least one path" in result.stderr


@pytest.mark.skipif(find_console_script() is None, reason="console script not installed")
def test_installed_console_script(tmp_path):
    sample = os.path.join(SAMPLES, "valid_package.dtsx")
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    result = subprocess.run(
        [find_console_script(), sample, "--format", "json"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert result.returncode == 0
    assert '"schema_version": "1.0"' in result.stdout
