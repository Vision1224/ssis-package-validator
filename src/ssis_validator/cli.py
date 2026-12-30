"""Command line interface: ``ssis-validate``.

Exit codes
----------
0  no findings at or above ``--fail-on`` (or ``--fail-on none``)
1  findings at or above ``--fail-on``
2  usage or input error (bad arguments, missing path, unknown rule id)
3  unexpected internal error
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import sys
from typing import List, Optional, Sequence

from . import TOOL_NAME, __version__
from .engine import AnalysisOptions, analyze, render_rule_catalog
from .errors import InputError, ValidatorError
from .models import Report, Severity
from .redaction import printable
from .report import render
from .rules import load_builtin_rules, rule_metadata
from .safe_xml import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_ELEMENTS,
    DEFAULT_MAX_TEXT_CHARS,
    SafeXmlLimits,
)

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_INTERNAL = 3


class _ArgumentParser(argparse.ArgumentParser):
    """argparse variant that raises instead of calling sys.exit (test friendly)."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise InputError(message)


def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="ssis-validate",
        description=(
            "Static analyzer for SSIS .dtsx packages. Detects configuration errors, "
            "broken references, duplicate identifiers, and actionable warnings. "
            "It never executes packages, connects to databases, or decrypts values."
        ),
        epilog=(
            "Examples:\n"
            "  ssis-validate samples/\n"
            "  ssis-validate package.dtsx --format json --output report.json\n"
            "  ssis-validate samples/ --fail-on warning --ignore 'SSV5*'\n"
            "  ssis-validate --list-rules\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("paths", nargs="*", help=".dtsx files and/or directories to scan")
    parser.add_argument(
        "--format", choices=("text", "json", "sarif"), default="text", help="report format (default: text)"
    )
    parser.add_argument(
        "-o", "--output", metavar="FILE", help="write the report to FILE instead of stdout"
    )
    parser.add_argument(
        "--fail-on",
        choices=("error", "warning", "info", "none"),
        default="error",
        help="lowest severity that makes the run fail (default: error)",
    )
    parser.add_argument(
        "--min-severity",
        choices=tuple(Severity.names()),
        default="info",
        help="hide findings below this severity (default: info)",
    )
    parser.add_argument(
        "--select",
        metavar="RULES",
        help="comma-separated rule ids or glob patterns to run (default: all)",
    )
    parser.add_argument(
        "--ignore",
        metavar="RULES",
        help="comma-separated rule ids or glob patterns to skip",
    )
    parser.add_argument(
        "--no-recursive", action="store_true", help="do not descend into subdirectories"
    )
    parser.add_argument(
        "--relative-paths",
        action="store_true",
        help="report package paths relative to the current directory (stable report diffs)",
    )
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colour in text output")
    parser.add_argument(
        "--quiet", action="store_true", help="print package results and summary without findings"
    )
    parser.add_argument(
        "--no-remediation", action="store_true", help="omit remediation hints from text output"
    )
    parser.add_argument(
        "--indent", type=int, default=2, metavar="N", help="JSON indentation width (default: 2)"
    )
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, help="per-file size limit")
    parser.add_argument(
        "--max-elements", type=int, default=DEFAULT_MAX_ELEMENTS, help="per-file XML element limit"
    )
    parser.add_argument("--max-depth", type=int, default=DEFAULT_MAX_DEPTH, help="per-file XML depth limit")
    parser.add_argument(
        "--max-text-chars",
        type=int,
        default=DEFAULT_MAX_TEXT_CHARS,
        help="per-file XML text character limit",
    )
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalog and exit")
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    return parser


def _split_patterns(value: Optional[str]) -> List[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def _expand_patterns(patterns: Sequence[str], catalog: Sequence[str]) -> set:
    """Expand rule ids and glob patterns against the catalog; reject unknown ids."""

    if not patterns:
        return set()
    matched: set = set()
    unknown: List[str] = []
    for pattern in patterns:
        if any(char in pattern for char in "*?["):
            hits = {rule_id for rule_id in catalog if fnmatch.fnmatchcase(rule_id, pattern.upper())}
            if not hits:
                unknown.append(pattern)
            matched |= hits
        elif pattern.upper() in catalog:
            matched.add(pattern.upper())
        else:
            unknown.append(pattern)
    if unknown:
        raise InputError(
            "unknown rule id or pattern: " + ", ".join(sorted(unknown))
            + " (use --list-rules to see the catalog)"
        )
    return matched


def _same_file(left: str, right: str) -> bool:
    try:
        return os.path.samefile(left, right)
    except OSError:
        return os.path.realpath(os.path.abspath(left)) == os.path.realpath(
            os.path.abspath(right)
        )


def _reject_output_over_input(output: str, report: Report) -> None:
    for package in report.packages:
        if _same_file(output, package.path):
            raise InputError(
                f"refusing to write the report over input package '{package.path}'"
            )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except InputError as exc:
        print(f"{TOOL_NAME}: error: {printable(str(exc))}", file=sys.stderr)
        print(f"try '{TOOL_NAME} --help' for usage", file=sys.stderr)
        return EXIT_USAGE

    load_builtin_rules()
    catalog = [meta.rule_id for meta in rule_metadata()]

    if args.list_rules:
        print(render_rule_catalog())
        return EXIT_OK

    if not args.paths:
        print(f"{TOOL_NAME}: error: at least one path is required", file=sys.stderr)
        print(f"try '{TOOL_NAME} --help' for usage", file=sys.stderr)
        return EXIT_USAGE

    try:
        selected = _expand_patterns(_split_patterns(args.select), catalog)
        ignored = _expand_patterns(_split_patterns(args.ignore), catalog)
        active = (selected if args.select else set(catalog)) - ignored
        if not active:
            raise InputError("no rules left to run; check --select and --ignore")
        fail_on = None if args.fail_on == "none" else Severity.parse(args.fail_on)
        options = AnalysisOptions(
            fail_on=fail_on,
            min_severity=Severity.parse(args.min_severity),
            select_rules=frozenset(selected) if args.select else None,
            ignore_rules=frozenset(ignored),
            limits=SafeXmlLimits(
                max_bytes=args.max_bytes,
                max_elements=args.max_elements,
                max_depth=args.max_depth,
                max_text_chars=args.max_text_chars,
            ),
            recursive=not args.no_recursive,
            # "." keeps the recorded base machine-independent: reports stay
            # diffable wherever the working directory happens to be.
            path_base="." if args.relative_paths else None,
        )
        report = analyze(list(args.paths), options)
        if args.output:
            _reject_output_over_input(args.output, report)
    except ValidatorError as exc:
        print(f"{TOOL_NAME}: error: {printable(str(exc))}", file=sys.stderr)
        print(f"try '{TOOL_NAME} --help' for usage", file=sys.stderr)
        return EXIT_USAGE
    except Exception as exc:  # pragma: no cover - last-resort guard
        print(f"{TOOL_NAME}: internal error: {printable(str(exc))}", file=sys.stderr)
        return EXIT_INTERNAL

    use_color = (
        not args.no_color
        and args.output is None
        and sys.stdout.isatty()
        and os.environ.get("NO_COLOR") is None
    )
    output = render(
        report,
        fmt=args.format,
        color=use_color,
        show_remediation=not args.no_remediation,
        quiet=args.quiet,
        indent=max(0, args.indent),
    )

    if args.output:
        try:
            parent = os.path.dirname(os.path.abspath(args.output))
            if parent:
                os.makedirs(parent, exist_ok=True)
            # Encode before opening, so a failure cannot leave an emptied file. A file
            # name that is not valid UTF-8 is written as an escape.
            data = output.encode("utf-8", errors="backslashreplace")
            with open(args.output, "wb") as handle:
                handle.write(data)
        except OSError as exc:
            print(
                f"{TOOL_NAME}: error: cannot write report to '{printable(args.output)}': "
                f"{printable(str(exc.strerror or exc))}",
                file=sys.stderr,
            )
            return EXIT_USAGE
        summary = report.summary()
        print(
            f"{TOOL_NAME}: wrote {printable(args.output)} "
            f"({summary['findings_total']} finding(s), exit {report.exit_code})",
            file=sys.stderr,
        )
    else:
        try:
            encoding = sys.stdout.encoding or "utf-8"
            sys.stdout.write(output.encode(encoding, "backslashreplace").decode(encoding))
            sys.stdout.flush()
        except BrokenPipeError:  # pragma: no cover - interactive pipe
            return report.exit_code

    return report.exit_code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
