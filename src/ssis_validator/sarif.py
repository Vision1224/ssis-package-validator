"""SARIF 2.1.0 rendering, the format GitHub code scanning reads."""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List
from urllib.parse import quote

from . import TOOL_NAME
from .models import Finding, Report
from .rules import load_builtin_rules, rule_metadata

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVELS = {"error": "error", "warning": "warning", "info": "note"}


def _result(finding: Finding) -> Dict[str, Any]:
    text = finding.message
    if finding.remediation:
        text += f" Fix: {finding.remediation}"
    return {
        "ruleId": finding.rule_id,
        "level": _LEVELS[finding.severity.value],
        "message": {"text": text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": quote(
                        finding.location.package.replace(os.sep, "/"), errors="surrogateescape"
                    )},
                    "region": {"startLine": finding.location.line or 1},
                }
            }
        ],
    }


def render_sarif(report: Report, *, indent: int = 2) -> str:
    load_builtin_rules()
    used = {finding.rule_id for finding in report.all_findings()}
    rules: List[Dict[str, Any]] = [
        {"id": meta.rule_id, "shortDescription": {"text": meta.title}}
        for meta in sorted(rule_metadata(), key=lambda item: item.rule_id)
        if meta.rule_id in used
    ]
    driver = {"name": TOOL_NAME, "version": report.tool_version, "rules": rules}
    payload = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": driver},
                "results": [_result(finding) for finding in report.all_findings()],
            }
        ],
    }
    return json.dumps(payload, indent=indent, ensure_ascii=False) + "\n"
