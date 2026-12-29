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
    observed_by_normalized: Dict[str, str] = {}
    for ep in (getattr(ctx, "endpoints", {}) or {}).values():
        if getattr(ep, "scope_status", "") == "IN_SCOPE" and 200 <= int(getattr(ep, "status", 0) or 0) < 300:
            endpoints.append({
                "url": str(ep.url),
                "normalized": str(getattr(ep, "normalized", ep.url)),
                "status": int(ep.status),
                "method": str(getattr(ep, "method", "GET") or "GET").upper(),
                "source": str(getattr(ep, "source", "")),
                "content_type": str(getattr(ep, "content_type", "")),
                "state_changing": bool(getattr(ep, "state_changing", False)),
                "exchange_ids": list(getattr(ep, "evidence_ids", []) or []),
            })
            observed_by_normalized[str(getattr(ep, "normalized", ep.url))] = str(ep.url)
    params: List[Dict[str, str]] = []
    for param in (getattr(ctx, "parameters", {}) or {}).values():
        params.append({
            "name": str(getattr(param, "name", "")).lower(),
            "endpoint": observed_by_normalized.get(
                str(getattr(param, "endpoint_url", "")), str(getattr(param, "endpoint_url", ""))),
            "location": str(getattr(param, "location", "unknown")).lower(),
        })
    pages = [p for p in (getattr(ctx, "pages", []) or []) if getattr(p, "ok", False)]
    origin = ""
    if pages:
        parts = urlsplit(pages[0].url)
        origin = f"{parts.scheme}://{parts.netloc}"
    dashboard = any(urlsplit(p.url).path == "/dashboard" for p in pages)
    # Signals are discovery evidence, not findings. Keep only bounded metadata and the
    # already-redacted detail emitted by the discovery stages.
    signals = []
    for signal in (getattr(ctx, "signals", []) or []):
        signals.append({
            "kind": str(getattr(signal, "kind", "")),
            "url": str(getattr(signal, "url", "")),
            "source": str(getattr(signal, "source", "")),
            "detail": str(getattr(signal, "detail", ""))[:500],
        })

    api_inventory = []
    for item in (getattr(ctx, "api_inventory", []) or []):
        api_inventory.append({
            "endpoint": str(item.get("endpoint", "")),
            "method": str(item.get("method", "GET")).upper(),
            "contract": str(item.get("contract", "NOT DETERMINED")),
            "source": str(item.get("source", "")),
        })

    technologies = []
    for technology in (getattr(ctx, "technologies", {}) or {}).values():
        technologies.append({
            "name": str(getattr(technology, "name", "")),
            "version": str(getattr(technology, "version", "UNKNOWN")),
            "category": str(getattr(technology, "category", "")),
        })

    # Only independently verified findings seed the related-finding specialist.
    # Candidate observations are not allowed to recursively amplify themselves.
    verified_findings = []
    for finding in (getattr(ctx, "findings", []) or []):
        if str(getattr(finding, "status", "")).upper() != "VERIFIED":
            continue
        endpoint = str(getattr(finding, "endpoint", ""))
        if not _is_in_scope_endpoint(endpoint, endpoints):
            continue
        verified_findings.append({
            "id": str(getattr(finding, "id", "")),
            "category": str(getattr(finding, "category", "")),
            "title": str(getattr(finding, "title", "")),
            "endpoint": endpoint,
        })

    matrix = {row["class_id"]: row["status"] for row in (getattr(ctx, "vulnerability_matrix", None) or [])}
    source_result = getattr(ctx, "source_intelligence", {}) or {}
    source_findings = []
    for item in source_result.get("review_leads", [])[:250]:
        if not isinstance(item, dict):
            continue
        source_findings.append({
            "evidence_id": str(item.get("evidence_id", ""))[:80],
            "category": str(item.get("category", ""))[:60],
            "file": str(item.get("file", ""))[:240],
            "line": int(item.get("line", 0) or 0),
            "source": str(item.get("source", ""))[:80],
            "sink": str(item.get("sink", ""))[:120],
            "parser": str(item.get("parser", ""))[:80],
            "status": str(item.get("status", "SOURCE_REVIEW_REQUIRED"))[:40],
        })

    return {
        "origin": origin,
        "pages": [{"url": str(p.url)} for p in pages],
        "endpoints": endpoints,
        "parameters": params,
        "dashboard_observed": dashboard,
        "correlations": correlations_for_context(ctx),
        "signals": signals,
        "api_inventory": api_inventory,
        "technologies": technologies,
        "verified_findings": verified_findings,
        "passive_finding_titles": [str(getattr(f, "title", "")) for f in (getattr(ctx, "findings", []) or [])],
        "matrix_status": matrix,
        "identity_configured": bool((getattr(ctx.config, "auth_data", {}) or {}).get("identities")),
        "source_findings": source_findings,
    }


def _is_in_scope_endpoint(url: str, endpoints: List[Dict[str, Any]]) -> bool:
    return bool(url) and any(item.get("url") == url for item in endpoints)
