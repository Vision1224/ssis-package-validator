"""Exception types used across the validator."""

from __future__ import annotations

from typing import Optional


class ValidatorError(Exception):
    """Base class for all validator-specific errors."""


class PackageParseError(ValidatorError):
    """Raised when a file cannot be turned into an SSIS package model.

    ``reason`` is a stable machine-readable code so callers (and tests) can
    assert on the failure class without parsing prose.
    """

    def __init__(
        self,
        reason: str,
        message: str,
        *,
        line: Optional[int] = None,
        column: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.line = line
        self.column = column

    def __str__(self) -> str:  # pragma: no cover - trivial
        if self.line is not None:
            return f"{self.message} (line {self.line})"
        return self.message


class XmlSecurityError(PackageParseError):
    """Raised when XML contains constructs that are unsafe to process."""


class XmlLimitError(PackageParseError):
    """Raised when XML exceeds the configured safety limits."""


class ConfigurationError(ValidatorError):
    """Raised for invalid validator configuration (rules, thresholds)."""


class InputError(ValidatorError):
    """Raised when an input path cannot be used (missing, unreadable, wrong type)."""
