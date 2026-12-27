"""Static analyzer for SSIS ``.dtsx`` packages.

The package is intentionally dependency-free: parsing uses a hardened standard
library XML reader and nothing in this code base executes packages, connects to
databases, decrypts credentials, or logs sensitive values.
"""

from __future__ import annotations

__version__ = "1.0.0"
TOOL_NAME = "ssis-package-validator"

__all__ = ["__version__", "TOOL_NAME"]
