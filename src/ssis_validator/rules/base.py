"""Rule framework: metadata, registration, and finding construction."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Type

from ..models import Finding, Location, Severity
from ..package import SsisPackage


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    remediation: str


class Rule:
    """Base class for a static check over one parsed package."""

    meta: RuleMeta

    def check(self, package: SsisPackage) -> Iterable[Finding]:  # pragma: no cover - abstract
        raise NotImplementedError

    # ---- helpers ---------------------------------------------------------
    def finding(
        self,
        package: SsisPackage,
        message: str,
        *,
        object_path: str = "",
        property_name: Optional[str] = None,
        line: Optional[int] = None,
        evidence: Optional[str] = None,
        severity: Optional[Severity] = None,
    ) -> Finding:
        return Finding(
            rule_id=self.meta.rule_id,
            severity=severity or self.meta.severity,
            category=self.meta.category,
            title=self.meta.title,
            message=message,
            location=Location(
                package=package.path,
                object_path=object_path or (package.name or ""),
                property=property_name,
                line=line,
            ),
            remediation=self.meta.remediation,
            evidence=evidence,
        )


_REGISTRY: Dict[str, Rule] = {}


def register(rule_cls: Type[Rule]) -> Type[Rule]:
    meta = rule_cls.meta
    if meta.rule_id in _REGISTRY:
        raise RuntimeError(f"duplicate rule id registered: {meta.rule_id}")
    _REGISTRY[meta.rule_id] = rule_cls()
    return rule_cls


def all_rules() -> List[Rule]:
    return [_REGISTRY[key] for key in sorted(_REGISTRY)]


def rule_metadata() -> List[RuleMeta]:
    """All catalog metadata, including the parse-time rules."""

    from .parse_rules import parse_rule_metadata

    return parse_rule_metadata() + [rule.meta for rule in all_rules()]


def get_rule(rule_id: str) -> Optional[Rule]:
    return _REGISTRY.get(rule_id)


def load_builtin_rules() -> None:
    """Import rule modules so their decorators run."""

    from . import (  # noqa: F401  (import side effects register rules)
        best_practices,
        configuration,
        connections,
        duplicates,
        references,
        security,
        structure,
    )
