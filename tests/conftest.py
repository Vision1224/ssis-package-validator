import os
import sys

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(REPO_ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from ssis_validator.rules import load_builtin_rules  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _rules_loaded():
    load_builtin_rules()


@pytest.fixture()
def samples_dir():
    return os.path.join(REPO_ROOT, "samples")
