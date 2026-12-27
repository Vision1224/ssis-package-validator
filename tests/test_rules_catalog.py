"""Tests for the rule registry and catalog metadata."""

from __future__ import annotations

import re

import pytest

from ssis_validator.models import Severity
from ssis_validator.rules import all_rules, get_rule, register, rule_metadata
from ssis_validator.rules.base import Rule, RuleMeta

RULE_ID_PATTERN = re.compile(r"^SSV[0-9]{3}$")
VALID_CATEGORIES = {
    "structure",
    "connections",
    "references",
    "duplicates",
    "configuration",
    "security",
    "best-practices",
}


def test_catalog_has_at_least_45_rules():
    assert len(rule_metadata()) >= 45


def test_rule_ids_are_unique_and_well_formed():
    ids = [meta.rule_id for meta in rule_metadata()]
    assert len(ids) == len(set(ids))
    assert all(RULE_ID_PATTERN.match(rule_id) for rule_id in ids)


def test_catalog_is_sorted():
    ids = [meta.rule_id for meta in rule_metadata()]
    assert ids == sorted(ids)


def test_rule_metadata_is_complete():
    for meta in rule_metadata():
        assert meta.title.strip()
        assert meta.description.strip()
        assert meta.remediation.strip()
        assert isinstance(meta.severity, Severity)
        assert meta.category in VALID_CATEGORIES


def test_every_registered_rule_is_instantiable():
    for rule in all_rules():
        assert isinstance(rule, Rule)
        assert get_rule(rule.meta.rule_id) is rule


def test_every_category_is_populated():
    categories = {meta.category for meta in rule_metadata()}
    assert categories == VALID_CATEGORIES


def test_registering_a_duplicate_rule_id_fails():
    with pytest.raises(RuntimeError):
        register(type("Duplicate", (Rule,), {"meta": get_rule("SSV101").meta, "check": lambda self, pkg: []}))


def test_missing_rule_returns_none():
    assert get_rule("SSV999") is None


def test_rule_meta_is_frozen():
    meta = RuleMeta(
        rule_id="SSV999",
        title="x",
        severity=Severity.INFO,
        category="structure",
        description="x",
        remediation="x",
    )
    with pytest.raises(Exception):
        meta.rule_id = "SSV998"  # type: ignore[misc]


def test_severity_ordering_and_parsing():
    assert Severity.ERROR.rank > Severity.WARNING.rank > Severity.INFO.rank
    assert Severity.parse(" ERROR ") is Severity.ERROR
    with pytest.raises(ValueError):
        Severity.parse("critical")
