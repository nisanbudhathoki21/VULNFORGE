"""Shared helpers for passive content analyzers (underscore prefix: not auto-registered)."""
from __future__ import annotations

from typing import Iterator, Tuple

from ...core.models import HttpExchange, ScanContext


def captured_exchanges(ctx: ScanContext) -> Iterator[HttpExchange]:
    """Yield successful captured exchanges. Passive plugins read these; they never send requests."""
    requester = getattr(ctx, "requester", None)
    source = list(getattr(requester, "exchanges", []) or []) if requester is not None else []
    if not source:
        source = list(getattr(ctx, "pages", []) or [])
    for exchange in source:
        if isinstance(exchange, HttpExchange) and exchange.ok and exchange.status and exchange.status < 500:
            yield exchange


def is_html(exchange: HttpExchange) -> bool:
    content_type = (exchange.header("content-type") or "").lower()
    return "html" in content_type


def header_pairs(exchange: HttpExchange) -> Iterator[Tuple[str, str]]:
    for name, value in (exchange.response_headers or {}).items():
        yield str(name), str(value)
