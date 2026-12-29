"""Optional-component policy for the test suite.

Locally, a test whose optional component is missing (Playwright, Chromium, Node.js, FastAPI) is skipped and
the skip reason is printed. CI sets ``VULNFORGE_REQUIRE_OPTIONAL=1``; in that mode the same condition is a
test FAILURE, so a missing dependency can never produce a green run with silently skipped coverage.

Platform-specific skips (POSIX mode bits, POSIX signal delivery) are not optional components. They use
``skip_platform`` and are checked against an explicit allowlist by ``scripts/check_skips.py``.
"""
from __future__ import annotations

import importlib
import os
from types import ModuleType

import pytest

REQUIRED = os.environ.get("VULNFORGE_REQUIRE_OPTIONAL", "") == "1"


def unavailable(reason: str) -> None:
    """Fail when optional components are required (CI); otherwise skip with the reason."""
    if REQUIRED:
        pytest.fail(f"required optional component unavailable: {reason}", pytrace=False)
    pytest.skip(reason, allow_module_level=True)


def optional_module(name: str, hint: str) -> ModuleType:
    """Import an optional module, or skip/fail the calling module with an actionable reason."""
    try:
        return importlib.import_module(name)
    except ImportError as exc:
        unavailable(f"{name} is not importable ({exc}); {hint}")
        raise  # unreachable: unavailable() always raises


def skip_platform(reason: str) -> None:
    """Skip for a platform limitation. The reason must match an entry in scripts/check_skips.py."""
    pytest.skip(reason)
