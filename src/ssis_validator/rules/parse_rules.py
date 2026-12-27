"""Findings emitted before a package model exists (SSV0xx parse-time rules).

These are not ``Rule`` subclasses because they do not run against a parsed
package; the engine maps parse failures onto them.
"""

from __future__ import annotations

from typing import Dict

from ..models import Severity
from .base import RuleMeta

PARSE_RULES: Dict[str, RuleMeta] = {
    "SSV001": RuleMeta(
        rule_id="SSV001",
        title="Package file is not well-formed XML",
        severity=Severity.ERROR,
        category="structure",
        description=(
            "The file cannot be parsed as XML, so no static analysis is possible. "
            "Truncated check-ins and merge conflicts are the usual causes."
        ),
        remediation="Re-save the package from the designer or restore it from source control.",
    ),
    "SSV002": RuleMeta(
        rule_id="SSV002",
        title="Unsafe XML construct rejected",
        severity=Severity.ERROR,
        category="security",
        description=(
            "The file contains a DOCTYPE, an entity declaration, or an external "
            "entity reference. These constructs enable XXE and entity-expansion "
            "attacks and never appear in legitimate SSIS packages, so the validator "
            "refuses to process the file."
        ),
        remediation=(
            "Do not open the file in any tool until its provenance is confirmed; "
            "regenerate the package from a trusted source."
        ),
    ),
    "SSV003": RuleMeta(
        rule_id="SSV003",
        title="Package exceeds XML safety limits",
        severity=Severity.ERROR,
        category="security",
        description=(
            "The file is larger, deeper, or more element-heavy than the configured "
            "ceilings. Oversized input is treated as hostile to keep validation "
            "deterministic and bounded."
        ),
        remediation="Confirm the file is a real package; raise the limits deliberately if it is legitimate.",
    ),
    "SSV004": RuleMeta(
        rule_id="SSV004",
        title="File is not an SSIS package",
        severity=Severity.ERROR,
        category="structure",
        description=(
            "The XML root element is not a DTS:Executable, so the file is not a "
            "package (it may be a project file, a .params file, or another XML "
            "document)."
        ),
        remediation="Point the validator at the .dtsx packages inside the SSIS project.",
    ),
}

#: Parse failure reason -> catalog rule id.
PARSE_RULE_BY_REASON: Dict[str, str] = {
    "malformed_xml": "SSV001",
    "unreadable": "SSV001",
    "doctype_forbidden": "SSV002",
    "entity_forbidden": "SSV002",
    "unparsed_entity_forbidden": "SSV002",
    "external_entity_forbidden": "SSV002",
    "skipped_entity_forbidden": "SSV002",
    "input_too_large": "SSV003",
    "too_many_elements": "SSV003",
    "nesting_too_deep": "SSV003",
    "text_too_large": "SSV003",
    "not_a_package": "SSV004",
}


def parse_rule_metadata() -> list:
    return [PARSE_RULES[key] for key in sorted(PARSE_RULES)]
