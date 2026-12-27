"""Differential comparison of HTTP responses (pure; no network I/O; bodies are never retained).

Design:
  * `fingerprint(status, content_type, body, headers)` reduces one response to a bounded summary: status,
    content type, a digest of the NORMALIZED body, body length, and (for JSON) a shape map of paths to value
    types. Values are discarded. The raw body is not kept, so it cannot leak into evidence.
  * `compare(a, b)` compares two fingerprints and reports status, content-type, normalized-body, shape and
    security-header differences. It only describes differences. It never decides a vulnerability.
  * Noise filtering: UUIDs, ISO timestamps, long hex strings, and token-like values are replaced before digesting,
    so ordinary dynamic content does not look like a difference.
  * `control_is_stable(a, b)`: two responses to the same request must match before a difference can be attributed
    to the probe. Otherwise the difference is noise.
  * Timing is summarised with `timing_summary`, for information only. Timing is never used for decisions here.
"""
from __future__ import annotations

import hashlib
import json
import re
import statistics
from typing import Any, Dict, List, Optional

MAX_SHAPE_PATHS = 200
SECURITY_HEADERS = (
    "content-security-policy", "strict-transport-security", "x-content-type-options", "x-frame-options",
    "referrer-policy", "permissions-policy", "access-control-allow-origin", "access-control-allow-credentials",
    "set-cookie", "www-authenticate", "location",
)
# Header values are kept only for these. Other compared headers are stored as a short digest, so a change is visible
# while the value (which can carry user input or tokens) is not.
VALUE_HEADERS = frozenset({
    "content-security-policy", "strict-transport-security", "x-content-type-options", "x-frame-options",
    "referrer-policy", "permissions-policy", "access-control-allow-origin", "access-control-allow-credentials",
})

_NOISE = (
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<uuid>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?"), "<timestamp>"),
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "<hex>"),
    (re.compile(r"(?i)\b(?:csrf|nonce|token|session)[\"'=:\s]+[A-Za-z0-9_\-]{8,}"), "<token>"),
)


def normalize_text(body: str) -> str:
    """Replace dynamic tokens with fixed placeholders. Deterministic."""
    text = body or ""
    for pattern, placeholder in _NOISE:
        text = pattern.sub(placeholder, text)
    return text


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "other"


def json_shape(body: str) -> Optional[Dict[str, str]]:
    """Map JSON paths to value types. Values are discarded. Returns None when the body is not JSON."""
    try:
        doc = json.loads(body or "")
    except (ValueError, TypeError):
        return None
    shape: Dict[str, str] = {}

    def walk(node: Any, path: str) -> None:
        if len(shape) >= MAX_SHAPE_PATHS:
            return
        shape[path] = _type_name(node)
        if isinstance(node, dict):
            for key in sorted(node):
                walk(node[key], f"{path}.{key}")
        elif isinstance(node, list):
            for item in node[:5]:
                walk(item, f"{path}[]")

    walk(doc, "$")
    return shape


def _digest_marker(value: str) -> str:
    return "<sha256:" + hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()[:12] + ">"


def fingerprint(status: int, content_type: str, body: str, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    text = body or ""
    normalized = normalize_text(text)
    headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    return {
        "status": int(status or 0),
        "content_type": str(content_type or "").split(";")[0].strip().lower(),
        "body_length": len(text.encode("utf-8", "replace")),
        "normalized_digest": hashlib.sha256(normalized.encode("utf-8", "replace")).hexdigest()[:16],
        "json_shape": json_shape(text),
        "security_headers": {name: (headers[name] if name in VALUE_HEADERS else _digest_marker(headers[name]))
                             for name in SECURITY_HEADERS if name in headers and name != "set-cookie"},
        "set_cookie_present": "set-cookie" in headers,
    }


def compare(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    """Describe differences between two fingerprints. Never a vulnerability decision."""
    shape_a, shape_b = a.get("json_shape"), b.get("json_shape")
    shape_diff: Optional[Dict[str, List[str]]] = None
    if shape_a is not None and shape_b is not None:
        added = sorted(set(shape_b) - set(shape_a))
        removed = sorted(set(shape_a) - set(shape_b))
        changed = sorted(p for p in set(shape_a) & set(shape_b) if shape_a[p] != shape_b[p])
        shape_diff = {"added": added, "removed": removed, "type_changed": changed}
    ha, hb = a.get("security_headers", {}), b.get("security_headers", {})
    # Presence-only headers are compared by digest: a changed value is reported, the value is never stored.
    header_names = sorted((set(ha) ^ set(hb)) | {n for n in set(ha) & set(hb) if ha[n] != hb[n]})
    return {
        "status": {"baseline": a.get("status"), "other": b.get("status"), "equal": a.get("status") == b.get("status")},
        "content_type_equal": a.get("content_type") == b.get("content_type"),
        "normalized_body_equal": a.get("normalized_digest") == b.get("normalized_digest"),
        "length_delta": int(b.get("body_length", 0)) - int(a.get("body_length", 0)),
        "json_shape_diff": shape_diff,
        "security_header_differences": header_names,
        "set_cookie_presence_equal": a.get("set_cookie_present") == b.get("set_cookie_present"),
    }


def control_is_stable(first: Dict[str, Any], second: Dict[str, Any]) -> bool:
    """Two responses to the same request must agree on status and normalized body to be a usable control."""
    return (first.get("status") == second.get("status")
            and first.get("normalized_digest") == second.get("normalized_digest"))


def timing_summary(durations_ms: List[float]) -> Dict[str, Any]:
    """Information only. Network timing is noisy; this module never uses it to decide a result."""
    values = [float(v) for v in durations_ms if v is not None]
    if not values:
        return {"n": 0, "decision_use": "none"}
    return {
        "n": len(values), "median_ms": round(statistics.median(values), 2),
        "min_ms": round(min(values), 2), "max_ms": round(max(values), 2),
        "spread_ms": round(max(values) - min(values), 2), "decision_use": "none",
    }
