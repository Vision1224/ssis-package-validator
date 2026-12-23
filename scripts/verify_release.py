#!/usr/bin/env python3
"""Verify the release candidate from its built artifacts, not the source tree.

The normal test suite imports ``ssis_validator`` from ``src/`` (pytest sets
``pythonpath``).  That is convenient but it cannot prove the *wheel* a user
installs is complete, has the right entry point, declares the right Python range,
or that the console script works without the checkout.  This script closes that
gap:

1. optionally materialises an exact ``git archive HEAD`` checkout,
2. builds a wheel and an sdist,
3. inspects their metadata and contents (no tests, no samples, no caches),
4. installs the wheel into a fresh virtual environment with ``--no-index``,
5. drives the installed console script and ``python -m ssis_validator`` over the
   synthetic corpus, and checks exit codes, the JSON schema, privacy,
   determinism, XML hardening, and that inputs are never modified.

Only the standard library is used here.  ``jsonschema`` and ``build`` are used
when present; ``jsonschema`` is optional (a structural check runs instead) and
``build`` is required only to produce the sdist.

Usage::

    python3 scripts/verify_release.py --clean-checkout
    python3 scripts/verify_release.py --json-out release-evidence.json
    python3 scripts/verify_release.py --skip-build --dist-dir dist
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
PINNED_TIMESTAMP = "2000-01-01T00:00:00Z"
EXPECTED_RULES = 53
EXPECTED_SUMMARY = {
    "packages_scanned": 14,
    "packages_parsed": 11,
    "packages_failed_to_parse": 3,
    "findings_total": 60,
    "errors": 32,
    "warnings": 23,
    "infos": 5,
    "exit_code": 1,
    "status": "failed",
}
#: Fake credentials committed in ``samples/``.  They must never reach a report.
FORBIDDEN_SECRETS = ("SuperSecret!2024", "Hunter2!", "TopSecret", "P@ssw0rd!")
ABSOLUTE_PATH_RE = re.compile(
    r"(?<![\w.-])/(?:home|Users|workspace|tmp|root|opt|var|usr|private|mnt)/"
)
CLEAN_ENV_DROP = {"PYTHONPATH", "PYTHONSTARTUP", "SSIS_VALIDATOR_TIMESTAMP"}


class ReleaseError(RuntimeError):
    """A release gate failed."""


class Recorder:
    """Collect named checks without aborting the whole run on the first failure."""

    def __init__(self) -> None:
        self.checks: List[Dict[str, str]] = []

    def run(self, name: str, func) -> None:
        try:
            detail = func() or ""
        except Exception as exc:  # noqa: BLE001 - every failure is evidence
            self.checks.append({"name": name, "status": "failed", "detail": str(exc)})
            print(f"[FAIL] {name}: {exc}")
            return
        self.checks.append({"name": name, "status": "passed", "detail": str(detail)})
        print(f"[PASS] {name}" + (f": {detail}" if detail else ""))

    @property
    def failed(self) -> List[Dict[str, str]]:
        return [check for check in self.checks if check["status"] != "passed"]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_version(source_dir: Path) -> str:
    text = (source_dir / "src" / "ssis_validator" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__ = "([^"]+)"', text, re.MULTILINE)
    if not match:
        raise ReleaseError("could not read __version__ from ssis_validator/__init__.py")
    return match.group(1)


def _read_pyproject(source_dir: Path) -> str:
    return (source_dir / "pyproject.toml").read_text(encoding="utf-8")


def _clean_env(**overrides: str) -> Dict[str, str]:
    env = {key: value for key, value in os.environ.items() if key not in CLEAN_ENV_DROP}
    env.update(overrides)
    return env


def _run(
    command: List[object],
    *,
    cwd: Path,
    env: Optional[Dict[str, str]] = None,
    check: bool = True,
) -> subprocess.CompletedProcess:
    rendered = [str(part) for part in command]
    result = subprocess.run(
        rendered,
        cwd=str(cwd),
        env=env if env is not None else _clean_env(),
        capture_output=True,
        text=True,
    )
    if check and result.returncode != 0:
        raise ReleaseError(
            f"command failed ({result.returncode}): {' '.join(rendered)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def materialize_clean_checkout(destination: Path, *, allow_dirty: bool) -> Path:
    """Extract ``git archive HEAD`` into *destination* and return the tree root."""

    status = _run(["git", "-C", REPO_ROOT, "status", "--porcelain"], cwd=REPO_ROOT)
    if status.stdout.strip() and not allow_dirty:
        raise ReleaseError(
            "working tree is dirty; commit first or pass --allow-dirty so the "
            "verification names an exact revision"
        )
    archive = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "archive", "--format=tar", "HEAD"],
        capture_output=True,
    )
    if archive.returncode != 0:
        raise ReleaseError("git archive HEAD failed: " + archive.stderr.decode(errors="replace"))
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
        tar.extractall(destination)  # noqa: S202 - trusted, local git archive
    return destination


def _revision() -> str:
    env_sha = os.environ.get("GITHUB_SHA")
    try:
        result = _run(["git", "-C", REPO_ROOT, "rev-parse", "HEAD"], cwd=REPO_ROOT)
    except ReleaseError:
        return env_sha or "unknown"
    return result.stdout.strip() or env_sha or "unknown"


def _tree_is_dirty() -> bool:
    try:
        result = _run(["git", "-C", REPO_ROOT, "status", "--porcelain"], cwd=REPO_ROOT)
    except ReleaseError:
        return False
    return bool(result.stdout.strip())


def build_artifacts(source_dir: Path, dist_dir: Path) -> Tuple[Path, Path]:
    """Build and return ``(wheel, sdist)``."""

    if dist_dir.exists():
        shutil.rmtree(dist_dir)
    dist_dir.mkdir(parents=True)
    if _module_available("build"):
        _run([sys.executable, "-m", "build", "--wheel", "--sdist", "--outdir", dist_dir],
             cwd=source_dir)
    else:
        _run([sys.executable, "-m", "pip", "wheel", ".", "--no-deps", "-w", dist_dir],
             cwd=source_dir)
        raise ReleaseError(
            "the 'build' package is required to produce an sdist; "
            "install it with 'python -m pip install build'"
        )
    wheels = sorted(dist_dir.glob("*.whl"))
    sdists = sorted(dist_dir.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise ReleaseError(f"expected one wheel and one sdist in {dist_dir}, "
                           f"found {len(wheels)} wheel(s) and {len(sdists)} sdist(s)")
    return wheels[0], sdists[0]


def find_existing_artifacts(dist_dir: Path) -> Tuple[Path, Path]:
    wheels = sorted(dist_dir.glob("*.whl"))
    sdists = sorted(dist_dir.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise ReleaseError(f"expected one wheel and one sdist in {dist_dir}")
    return wheels[0], sdists[0]


def _module_available(name: str) -> bool:
    try:
        __import__(name)
    except Exception:  # noqa: BLE001 - import errors mean "not usable here"
        return False
    return True


def expected_package_files(source_dir: Path) -> List[str]:
    root = source_dir / "src" / "ssis_validator"
    return sorted(path.relative_to(source_dir / "src").as_posix()
                  for path in root.rglob("*.py"))


def inspect_wheel(wheel: Path, version: str, source_dir: Path) -> Dict[str, str]:
    dist_info = f"ssis_package_validator-{version}.dist-info"
    with zipfile.ZipFile(wheel) as archive:
        names = [name for name in archive.namelist() if not name.endswith("/")]
        metadata = archive.read(f"{dist_info}/METADATA").decode("utf-8", "replace")
        entry_points = archive.read(f"{dist_info}/entry_points.txt").decode("utf-8", "replace")

    for required in (
        "Name: ssis-package-validator",
        f"Version: {version}",
        "Requires-Python: >=3.9",
    ):
        if required not in metadata:
            raise ReleaseError(f"wheel METADATA is missing {required!r}")
    runtime_requires = [
        line for line in metadata.splitlines()
        if line.startswith("Requires-Dist:") and "extra ==" not in line
    ]
    if runtime_requires:
        raise ReleaseError(
            "wheel declares runtime dependencies: " + ", ".join(runtime_requires)
        )
    if not re.search(r"(?m)^License(?:-Expression)?:", metadata):
        raise ReleaseError("wheel METADATA has no license field")
    if "ssis-validate = ssis_validator.cli:main" not in entry_points:
        raise ReleaseError("wheel entry_points.txt has no ssis-validate console script")

    package_files = {name for name in names if name.startswith("ssis_validator/")}
    expected = set(expected_package_files(source_dir))
    missing = expected - package_files
    unexpected = package_files - expected
    if missing or unexpected:
        raise ReleaseError(f"wheel package contents differ from source: "
                           f"missing={sorted(missing)} unexpected={sorted(unexpected)}")

    forbidden_prefixes = ("tests/", "samples/", "evidence/", "scripts/", "docs/", "schemas/")
    leaked = [name for name in names if name.startswith(forbidden_prefixes)]
    if leaked:
        raise ReleaseError(f"wheel ships non-runtime files: {sorted(leaked)[:5]}")
    if any(name.endswith((".dtsx", ".pyc")) or "__pycache__" in name for name in names):
        raise ReleaseError("wheel ships sample, cache, or bytecode files")
    if not any(name.startswith(f"{dist_info}/licenses/") or name.endswith("/LICENSE")
               for name in names):
        raise ReleaseError("wheel does not include the LICENSE file")

    return {
        "name": wheel.name,
        "sha256": _sha256(wheel),
        "size": str(wheel.stat().st_size),
        "modules": str(len(package_files)),
        "dist_info": dist_info,
    }


def inspect_sdist(sdist: Path, version: str) -> Dict[str, str]:
    prefix = f"ssis_package_validator-{version}/"
    with tarfile.open(sdist) as archive:
        members = [member.name for member in archive.getmembers() if member.isfile()]
    relative = {name[len(prefix):] for name in members if name.startswith(prefix)}
    required = {
        "pyproject.toml",
        "README.md",
        "LICENSE",
        "MANIFEST.in",
        "src/ssis_validator/__init__.py",
        "tests/test_samples.py",
        "samples/valid_package.dtsx",
        "schemas/report.schema.json",
        "docs/SECURITY.md",
        "docs/RELEASE.md",
        "scripts/verify_release.py",
    }
    missing = required - relative
    if missing:
        raise ReleaseError(f"sdist is not self-testable; missing {sorted(missing)}")
    if any("__pycache__" in name or name.endswith(".pyc") for name in members):
        raise ReleaseError("sdist contains bytecode or caches")
    return {"name": sdist.name, "sha256": _sha256(sdist), "size": str(sdist.stat().st_size)}


def _venv_bin(path: Path) -> Path:
    return path / ("Scripts" if os.name == "nt" else "bin")


def _venv_python(venv_bin: Path) -> Path:
    return venv_bin / ("python.exe" if os.name == "nt" else "python")


def _interpreter_runs(python: Path) -> bool:
    return _run([python, "-c", "import encodings"], cwd=python.parent,
                check=False).returncode == 0


def create_venv(python: str, path: Path) -> Path:
    """Create a working venv, tolerating relocatable/uv interpreters.

    Some standalone builds produce a venv whose interpreter cannot find its own
    stdlib when the base executable is a symlink. Probe the result and retry with
    the resolved executable. ``--without-pip`` avoids a dependency on
    ``ensurepip``; the wheel is installed by targeting the venv with pip.
    """

    candidates = [python]
    resolved = str(Path(python).resolve())
    if resolved not in candidates:
        candidates.append(resolved)
    for candidate in candidates:
        _run([candidate, "-m", "venv", "--clear", "--without-pip", str(path)],
             cwd=path.parent, check=False)
        venv_bin = _venv_bin(path)
        if _interpreter_runs(_venv_python(venv_bin)):
            return venv_bin
    raise ReleaseError("could not create a usable verification virtual environment")


def install_wheel(base_pythons: List[str], venv_bin: Path, wheel: Path) -> None:
    """Install the wheel with no index and no dependencies.

    If the venv has no pip, target it with a base interpreter's pip instead.
    ``--python`` keeps the install inside the throwaway venv.
    """

    venv_python = _venv_python(venv_bin)
    options = ["install", "--no-index", "--no-deps", "--disable-pip-version-check"]
    if _run([venv_python, "-m", "pip", "--version"], cwd=wheel.parent,
            check=False).returncode == 0:
        _run([venv_python, "-m", "pip", *options, wheel], cwd=wheel.parent)
        return
    last_error: Optional[Exception] = None
    for base in base_pythons:
        if _run([base, "-m", "pip", "--version"], cwd=wheel.parent,
                check=False).returncode != 0:
            continue
        try:
            _run([base, "-m", "pip", "--python", venv_python, *options, wheel],
                 cwd=wheel.parent)
            return
        except ReleaseError as exc:  # try the next candidate interpreter
            last_error = exc
    raise ReleaseError(
        "no pip could install the wheel into the verification venv"
        + (f": {last_error}" if last_error else "")
    )


def validate_report_schema(report: dict, schema_path: Path) -> str:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    if _module_available("jsonschema"):
        import jsonschema  # local import keeps the optional dependency optional

        jsonschema.validate(instance=report, schema=schema)
        return "jsonschema"
    for key in ("schema_version", "tool", "generated_at", "options", "rules_applied",
                "summary", "packages"):
        if key not in report:
            raise ReleaseError(f"report is missing top-level key {key!r}")
    if report["schema_version"] != "1.0":
        raise ReleaseError(f"unexpected schema_version {report['schema_version']!r}")
    if not isinstance(report["packages"], list):
        raise ReleaseError("report packages is not a list")
    for package in report["packages"]:
        for key in ("path", "status", "stats", "findings"):
            if key not in package:
                raise ReleaseError(f"package entry is missing {key!r}")
        for finding in package["findings"]:
            for key in ("rule_id", "severity", "category", "title", "message",
                        "location", "remediation", "evidence"):
                if key not in finding:
                    raise ReleaseError(f"finding is missing {key!r}")
    return "structural (jsonschema not installed)"


def privacy_problems(text: str, forbidden_paths: List[str]) -> List[str]:
    problems = [f"fake secret leaked: {needle}" for needle in FORBIDDEN_SECRETS
                if needle in text]
    for path in forbidden_paths:
        if path and path in text:
            problems.append(f"absolute path leaked: {path}")
    problems.extend(f"absolute path pattern leaked: {match.group(0)}"
                    for match in ABSOLUTE_PATH_RE.finditer(text))
    return sorted(set(problems))


def _write_fixture(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")


def installed_checks(
    recorder: Recorder,
    *,
    source_dir: Path,
    venv_bin: Path,
    version: str,
    work_dir: Path,
) -> Dict[str, object]:
    python = venv_bin / ("python.exe" if os.name == "nt" else "python")
    console = venv_bin / ("ssis-validate.exe" if os.name == "nt" else "ssis-validate")
    work = work_dir
    work.mkdir(parents=True, exist_ok=True)
    samples = source_dir / "samples"
    schema_path = source_dir / "schemas" / "report.schema.json"
    env = _clean_env(SSIS_VALIDATOR_TIMESTAMP=PINNED_TIMESTAMP)
    state: Dict[str, object] = {}

    def import_isolation() -> str:
        result = _run([python, "-I", "-c",
                       "import ssis_validator, sys; print(ssis_validator.__file__)"],
                      cwd=work)
        resolved = Path(result.stdout.strip()).resolve()
        if venv_bin.parent.resolve() not in resolved.parents:
            raise ReleaseError(f"imported {resolved} instead of the installed wheel")
        return str(resolved.relative_to(venv_bin.parent))

    def cli_version() -> str:
        result = _run([console, "--version"], cwd=source_dir)
        if result.returncode != 0 or version not in result.stdout:
            raise ReleaseError(f"unexpected --version output: {result.stdout!r}")
        return result.stdout.strip()

    def cli_list_rules() -> str:
        result = _run([console, "--list-rules"], cwd=source_dir)
        ids = sorted(set(re.findall(r"SSV\d{3}", result.stdout)))
        if len(ids) != EXPECTED_RULES:
            raise ReleaseError(f"expected {EXPECTED_RULES} rule ids, found {len(ids)}")
        return f"{len(ids)} rules"

    def clean_sample() -> str:
        result = _run([console, str(samples / "valid_package.dtsx")], cwd=source_dir)
        if result.returncode != 0 or "PASSED" not in result.stdout:
            raise ReleaseError(f"clean sample did not pass: exit {result.returncode}")
        return "exit 0"

    def corpus_report() -> str:
        json_path = work / "samples-report.json"
        text_path = work / "samples-report.txt"
        result = _run(
            [console, str(samples), "--format", "json", "--relative-paths",
             "--output", str(json_path)],
            cwd=source_dir, env=env, check=False,
        )
        if result.returncode != 1:
            raise ReleaseError(f"corpus should exit 1, exited {result.returncode}")
        report = json.loads(json_path.read_text(encoding="utf-8"))
        summary = report["summary"]
        for key, expected in EXPECTED_SUMMARY.items():
            if summary.get(key) != expected:
                raise ReleaseError(f"summary[{key!r}]={summary.get(key)!r}, expected {expected!r}")
        if len(report["rules_applied"]) != EXPECTED_RULES:
            raise ReleaseError("rules_applied does not list the full catalog")
        if report["generated_at"] != PINNED_TIMESTAMP:
            raise ReleaseError("generated_at did not honour SSIS_VALIDATOR_TIMESTAMP")
        for package in report["packages"]:
            if os.path.isabs(package["path"]) or "\\" in package["path"]:
                raise ReleaseError(f"non-portable package path: {package['path']!r}")
            if not package["path"].startswith("samples/"):
                raise ReleaseError(f"unexpected package path: {package['path']!r}")
        state["summary"] = summary
        state["json_path"] = json_path
        state["report"] = report

        text_result = _run(
            [console, str(samples), "--relative-paths", "--output", str(text_path)],
            cwd=source_dir, env=env, check=False,
        )
        if text_result.returncode != 1:
            raise ReleaseError(
                f"text corpus run should exit 1, exited {text_result.returncode}"
            )
        state["text_path"] = text_path
        state["schema"] = validate_report_schema(report, schema_path)
        return f"{summary['findings_total']} findings, {len(report['packages'])} packages"

    def privacy_json() -> str:
        text = Path(state["json_path"]).read_text(encoding="utf-8")
        forbidden = [str(REPO_ROOT), str(source_dir), str(Path.home()), str(work)]
        problems = privacy_problems(text, forbidden)
        if problems:
            raise ReleaseError("; ".join(problems))
        if "***" not in text:
            raise ReleaseError("report shows no redaction marker; masking may not have run")
        return "no secrets, no absolute paths"

    def privacy_text() -> str:
        text = Path(state["text_path"]).read_text(encoding="utf-8")
        problems = privacy_problems(text, [str(REPO_ROOT), str(source_dir),
                                           str(Path.home()), str(work)])
        if problems:
            raise ReleaseError("; ".join(problems))
        return "no secrets, no absolute paths"

    def determinism() -> str:
        first = work / "determinism-a.json"
        second = work / "determinism-b.json"
        for destination in (first, second):
            result = _run([console, str(samples), "--format", "json", "--relative-paths",
                           "--output", str(destination)], cwd=source_dir, env=env,
                          check=False)
            if result.returncode != 1:
                raise ReleaseError(
                    f"determinism run should exit 1, exited {result.returncode}"
                )
        if first.read_bytes() != second.read_bytes():
            raise ReleaseError("two pinned runs produced different reports")
        return "byte-identical"

    def module_entry() -> str:
        result = _run([python, "-m", "ssis_validator", "--version"], cwd=work)
        if result.returncode != 0 or version not in result.stdout:
            raise ReleaseError("python -m ssis_validator --version failed")
        return "python -m works"

    def usage_error() -> str:
        result = _run([console], cwd=source_dir, check=False)
        if result.returncode != 2 or "at least one path" not in result.stderr:
            raise ReleaseError(f"missing-path usage error was exit {result.returncode}")
        return "exit 2"

    def xxe_refused() -> str:
        payload = work / "xxe.dtsx"
        _write_fixture(
            payload,
            '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
            "<x>&e;</x>",
        )
        result = _run([console, str(payload)], cwd=source_dir, check=False)
        if result.returncode != 1 or "SSV002" not in result.stdout:
            raise ReleaseError(f"XXE payload was not refused: exit {result.returncode}")
        if "root:" in result.stdout:
            raise ReleaseError("external entity content reached the report")
        return "SSV002 doctype_forbidden"

    def input_unchanged() -> str:
        before = {path.name: _sha256(path) for path in samples.glob("*.dtsx")}
        _run([console, str(samples), "--format", "json", "--output", str(work / "again.json")],
             cwd=source_dir, env=env, check=False)
        after = {path.name: _sha256(path) for path in samples.glob("*.dtsx")}
        if before != after:
            raise ReleaseError("the validator modified its input files")
        return f"{len(before)} inputs unchanged"

    recorder.run("install.import_isolation", import_isolation)
    recorder.run("cli.version", cli_version)
    recorder.run("cli.list_rules", cli_list_rules)
    recorder.run("cli.clean_sample", clean_sample)
    recorder.run("cli.corpus_report", corpus_report)
    recorder.run("report.schema", lambda: str(state["schema"]))
    recorder.run("report.privacy_json", privacy_json)
    recorder.run("report.privacy_text", privacy_text)
    recorder.run("report.determinism", determinism)
    recorder.run("cli.module_entry", module_entry)
    recorder.run("cli.usage_error", usage_error)
    recorder.run("security.xxe_refused", xxe_refused)
    recorder.run("security.input_unchanged", input_unchanged)
    return state


def source_contract_checks(recorder: Recorder, source_dir: Optional[Path] = None) -> None:
    source_dir = source_dir or REPO_ROOT

    def version_consistent() -> str:
        init_version = _read_version(source_dir)
        match = re.search(r'(?m)^version = "([^"]+)"', _read_pyproject(source_dir))
        if not match:
            raise ReleaseError("pyproject.toml has no project version")
        if match.group(1) != init_version:
            raise ReleaseError(f"pyproject version {match.group(1)} != __version__ {init_version}")
        return init_version

    def supported_python() -> str:
        text = _read_pyproject(source_dir)
        if 'requires-python = ">=3.9"' not in text:
            raise ReleaseError("requires-python is not >=3.9")
        for minor in range(9, 14):
            if f"Programming Language :: Python :: 3.{minor}" not in text:
                raise ReleaseError(f"missing classifier for Python 3.{minor}")
        return "3.9-3.13"

    def zero_runtime_dependencies() -> str:
        if not re.search(r"(?m)^dependencies = \[\]", _read_pyproject(source_dir)):
            raise ReleaseError("project declares runtime dependencies")
        return "none"

    def release_doc() -> str:
        text = (source_dir / "docs" / "RELEASE.md").read_text(encoding="utf-8")
        for needle in ("Known limitations", "3.9", "3.13", "verify_release.py",
                       "Reproduc", "Privacy"):
            if needle not in text:
                raise ReleaseError(f"docs/RELEASE.md does not document {needle!r}")
        return "docs/RELEASE.md"

    def security_doc() -> str:
        text = (source_dir / "docs" / "SECURITY.md").read_text(encoding="utf-8")
        for needle in ("doctype_forbidden", "XXE", "redact"):
            if needle.lower() not in text.lower():
                raise ReleaseError(f"docs/SECURITY.md is missing {needle!r}")
        return "docs/SECURITY.md"

    def manifest_inputs() -> str:
        text = (source_dir / "MANIFEST.in").read_text(encoding="utf-8")
        for needle in ("tests", "samples", "schemas", "docs", "scripts"):
            if needle not in text:
                raise ReleaseError(f"MANIFEST.in does not include {needle!r}")
        return "self-testable sdist"

    recorder.run("source.version_consistent", version_consistent)
    recorder.run("source.supported_python", supported_python)
    recorder.run("source.zero_runtime_dependencies", zero_runtime_dependencies)
    recorder.run("source.release_doc", release_doc)
    recorder.run("source.security_doc", security_doc)
    recorder.run("source.manifest_inputs", manifest_inputs)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--clean-checkout", action="store_true",
                        help="verify an exact 'git archive HEAD' tree, not the working tree")
    parser.add_argument("--allow-dirty", action="store_true",
                        help="with --clean-checkout, ignore uncommitted changes")
    parser.add_argument("--dist-dir", type=Path, default=REPO_ROOT / "dist",
                        help="where to write the wheel and sdist (default: dist/)")
    parser.add_argument("--skip-build", action="store_true",
                        help="reuse the artifacts already in --dist-dir")
    parser.add_argument("--json-out", type=Path,
                        help="write a machine-readable verification summary")
    parser.add_argument("--keep-workdir", action="store_true",
                        help="keep the temporary clean checkout and venv for inspection")
    args = parser.parse_args(argv)

    recorder = Recorder()
    work_dir = Path(tempfile.mkdtemp(prefix="ssis-release-"))
    try:
        if args.clean_checkout:
            source_dir = materialize_clean_checkout(work_dir / "source",
                                                    allow_dirty=args.allow_dirty)
            mode = "clean-checkout"
        else:
            source_dir = REPO_ROOT
            mode = "working-tree"

        version = _read_version(source_dir)
        revision = _revision()
        dirty = _tree_is_dirty()
        source_contract_checks(recorder, source_dir)

        if args.skip_build:
            wheel, sdist = find_existing_artifacts(args.dist_dir)
        else:
            wheel, sdist = build_artifacts(source_dir, args.dist_dir)

        recorder.run("artifacts.wheel", lambda: str(inspect_wheel(wheel, version, source_dir)))
        recorder.run("artifacts.sdist", lambda: str(inspect_sdist(sdist, version)))

        venv_dir = work_dir / "venv"
        base_pythons = [sys.executable]
        resolved_python = str(Path(sys.executable).resolve())
        if resolved_python not in base_pythons:
            base_pythons.append(resolved_python)
        venv_bin = create_venv(sys.executable, venv_dir)
        install_wheel(base_pythons, venv_bin, wheel)
        state = installed_checks(recorder, source_dir=source_dir, venv_bin=venv_bin,
                                 version=version, work_dir=work_dir / "checks")

        payload = {
            "schema": "ssis-release-verification/1",
            "status": "passed" if not recorder.failed else "failed",
            "mode": mode,
            "revision": revision,
            "dirty": dirty,
            "tool_version": version,
            "python": sys.version.split()[0],
            "artifacts": {
                "wheel": {"name": wheel.name, "sha256": _sha256(wheel)},
                "sdist": {"name": sdist.name, "sha256": _sha256(sdist)},
            },
            "checks": recorder.checks,
            "samples_summary": state.get("summary"),
        }
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n",
                                     encoding="utf-8")

        if recorder.failed:
            print(f"release verification: FAILED ({len(recorder.failed)} check(s))", file=sys.stderr)
            return 1
        print(f"release verification: PASSED ({len(recorder.checks)} checks)")
        return 0
    finally:
        if args.keep_workdir:
            print(f"work directory kept at {work_dir}")
        else:
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
