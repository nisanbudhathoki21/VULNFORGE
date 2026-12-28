"""Evidence snapshot built from a completed scan context. Read-only; issues no requests."""
from __future__ import annotations

from typing import Any, Dict, List
from urllib.parse import parse_qsl, urlsplit

from ..engine.endpoint_correlation import correlations_for_context

FILE_PARAMS = frozenset({"file", "filename", "path", "name", "document", "doc", "template", "include"})
REDIRECT_PARAMS = frozenset({"next", "redirect", "url", "return", "returnto", "continue", "dest", "destination"})
SQL_LIKE_PARAMS = frozenset({"id", "q", "search", "query", "order", "sort", "filter"})


def snapshot(ctx) -> Dict[str, Any]:
    endpoints: List[Dict[str, Any]] = []
    for ep in (getattr(ctx, "endpoints", {}) or {}).values():
        if getattr(ep, "scope_status", "") == "IN_SCOPE" and 200 <= int(getattr(ep, "status", 0) or 0) < 300:
            endpoints.append({"url": str(ep.url), "status": int(ep.status), "exchange_ids": list(getattr(ep, "evidence_ids", []) or [])})
    params: List[Dict[str, str]] = []
    for param in (getattr(ctx, "parameters", {}) or {}).values():
        if getattr(param, "location", "") == "query":
            params.append({"name": str(param.name).lower(), "endpoint": str(param.endpoint_url)})
    pages = [p for p in (getattr(ctx, "pages", []) or []) if getattr(p, "ok", False)]
    origin = ""
    if pages:
        parts = urlsplit(pages[0].url)
        origin = f"{parts.scheme}://{parts.netloc}"
    dashboard = any(urlsplit(p.url).path == "/dashboard" for p in pages)
    matrix = {row["class_id"]: row["status"] for row in (getattr(ctx, "vulnerability_matrix", None) or [])}
    return {
        "origin": origin,
        "endpoints": endpoints,
        "parameters": params,
        "dashboard_observed": dashboard,
        "correlations": correlations_for_context(ctx),
        "passive_finding_titles": [str(getattr(f, "title", "")) for f in (getattr(ctx, "findings", []) or [])],
        "matrix_status": matrix,
        "identity_configured": bool((getattr(ctx.config, "auth_data", {}) or {}).get("identities")),
    }
