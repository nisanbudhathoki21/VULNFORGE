"""Offline endpoint correlation (Batch 6). Never issues requests and never creates findings.

It links observed in-scope endpoints that share evidence:

* ``shared_template``: the same path template (numeric or ID-like segments replaced by ``{id}``).
* ``shared_parameter``: the same query parameter name on two or more distinct endpoints.
* ``shared_identifier``: the same concrete resource identifier value in two or more endpoint URLs.

Every correlation is an observation about how observed URLs relate. It is not an
authorization result and does not show that one endpoint can reach another's data.
Those questions belong to a verifier, and the planner must treat them as leads only.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from typing import Any, Dict, List, Set
from urllib.parse import parse_qsl, urlsplit

ID_SEGMENT_RE = re.compile(r"^(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[A-Za-z]+-[A-Za-z0-9]+-\d+)$", re.I)
IDENTIFIER_PARAMS = frozenset({"id", "uid", "user_id", "userid", "owner", "tenant", "tenant_id", "account",
                               "account_id", "order", "order_id", "doc", "document", "document_id"})


def path_template(path: str) -> str:
    segments = [("{id}" if ID_SEGMENT_RE.match(seg) else seg) for seg in path.split("/")]
    return "/".join(segments) or "/"


def _id_values(url: str) -> Set[str]:
    values: Set[str] = set()
    parts = urlsplit(url)
    for seg in parts.path.split("/"):
        if seg and ID_SEGMENT_RE.match(seg):
            values.add(seg)
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        if name.lower() in IDENTIFIER_PARAMS and value:
            values.add(value)
    return values


def _path_key(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.netloc}{path_template(parts.path)}"


def _cid(kind: str, key: str) -> str:
    return "corr-" + hashlib.sha256((kind + "\0" + key).encode("utf-8", "replace")).hexdigest()[:12]


def correlate_endpoints(endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Correlate endpoint dicts with keys: url, evidence_ids (optional), parameters (list of names).

    Returns deterministic, sorted correlation records. Endpoints without a successful observation
    should be filtered out by the caller.
    """
    records: List[Dict[str, Any]] = []
    by_template: Dict[str, Set[str]] = defaultdict(set)
    by_param: Dict[str, Set[str]] = defaultdict(set)
    by_value: Dict[str, Set[str]] = defaultdict(set)
    evidence_for: Dict[str, Set[str]] = defaultdict(set)
    for ep in endpoints:
        url = str(ep.get("url", ""))
        if not url:
            continue
        evidence_for[url].update(ep.get("evidence_ids", []) or [])
        by_template[_path_key(url)].add(url)
        for name in ep.get("parameters", []) or []:
            by_param[str(name)].add(url)
        for value in _id_values(url):
            by_value[value].add(url)

    def emit(kind: str, key: str, urls: Set[str], label: str) -> None:
        if len(urls) < 2:
            return
        ordered = sorted(urls)
        evidence: Set[str] = set()
        for url in ordered:
            evidence.update(evidence_for.get(url, set()))
        records.append({"correlation_id": _cid(kind, key), "kind": kind, "key": key, "label": label,
                        "endpoints": ordered, "evidence_ids": sorted(evidence),
                        "status": "OBSERVED_CORRELATION", "authorization_result": "NOT_DETERMINED"})

    for key in sorted(by_template):
        emit("shared_template", key, by_template[key], f"Endpoints share the path template {key.split('/', 1)[-1] or '/'}")
    for name in sorted(by_param):
        emit("shared_parameter", name, by_param[name], f"Query parameter `{name}` appears on several endpoints")
    for value in sorted(by_value):
        emit("shared_identifier", value, by_value[value], f"Identifier `{value}` appears in several endpoint URLs")
    return records


def correlations_for_context(ctx) -> List[Dict[str, Any]]:
    """Adapter: only observed, in-scope, successful endpoints are correlated."""
    params_by_url: Dict[str, List[str]] = defaultdict(list)
    for param in (getattr(ctx, "parameters", {}) or {}).values():
        if getattr(param, "location", "") == "query":
            params_by_url[str(param.endpoint_url)].append(str(param.name))
    endpoints: List[Dict[str, Any]] = []
    for ep in (getattr(ctx, "endpoints", {}) or {}).values():
        if getattr(ep, "scope_status", "") != "IN_SCOPE" or not 200 <= int(getattr(ep, "status", 0) or 0) < 300:
            continue
        url = str(ep.url)
        endpoints.append({"url": url, "evidence_ids": list(getattr(ep, "evidence_ids", []) or []),
                          "parameters": sorted(set(params_by_url.get(url, [])))})
    return correlate_endpoints(endpoints)
