"""Rule package: static checks grouped by concern."""

from __future__ import annotations

from .base import (  # noqa: F401
    Rule,
    RuleMeta,
    all_rules,
    get_rule,
    load_builtin_rules,
    register,
    rule_metadata,
)

__all__ = [
    "Rule",
    "RuleMeta",
    "all_rules",
    "get_rule",
    "load_builtin_rules",
    "register",
    "rule_metadata",
]
