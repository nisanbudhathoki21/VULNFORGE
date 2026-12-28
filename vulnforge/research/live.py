"""Live adapter: connects the research runner to the scope-checked `Requester`.

All scope, rate, budget and redirect controls stay in `Requester` and `AuthorizationContext`. This adapter only
converts an `HttpExchange` into the runner's sender dict. Response bodies are passed to boolean and digest checks
and are not stored in the evidence record.
"""
from __future__ import annotations

from typing import Any, Awaitable, Callable, Dict, Optional


def requester_sender(requester, module: str) -> Callable[..., Awaitable[Dict[str, Any]]]:
    async def send(method: str, url: str, headers: Dict[str, str], body: Optional[bytes]) -> Dict[str, Any]:
        body_text = body.decode("utf-8") if body is not None else None
        exchange = await requester.send(method, url, headers=dict(headers), body=body_text, module=module)
        return {
            "status": int(exchange.status or 0),
            "content_type": exchange.header("Content-Type", ""),          # case-insensitive lookup
            "body": exchange.response_body or "",
            "error": exchange.error,
            "exchange_id": exchange.exchange_id,
            "headers": dict(exchange.response_headers or {}),
            "duration_ms": float(exchange.duration_ms or 0.0),
            "wire_ms": exchange.wire_ms,
            "limiter_wait_ms": exchange.limiter_wait_ms,
            # Hop summary only (status, host change, destination). Destinations are digested by the fingerprint.
            "redirects": [dict(h) for h in (exchange.redirect_chain or [])],
        }
    return send
