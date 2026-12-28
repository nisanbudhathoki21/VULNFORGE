"""Differential comparison of HTTP responses. Pure functions: no network I/O, no verdicts.

What is stored (privacy):
  * Digests only, keyed with HMAC-SHA256 under a key derived from the persistent evidence keyring
    (research/keyring.py). The key is never stored in evidence, so a digest cannot be reversed by guessing short
    values. Digests are comparable across processes that share the keyring, and every fingerprint records the
    key id it was made under. Fingerprints made under different key ids are not comparable.
    Without a keyring, a per-process random key is used and fingerprints are marked `digest_key_id: None`.
  * JSON paths and value types (keys are server-supplied structure; values are never stored).
  * Status codes, content-type (media type only), body length, and a bounded redirect summary
    (status sequence, host-change flags, destination digests). Response bodies are never stored.

Normalization (dynamic values that are expected to change between identical requests):
  UUIDs, ISO timestamps, long hex strings and token-like `name=value` pairs are replaced before the NORMALIZED
  digest is taken. Normalization never hides a security-relevant change:
  * the RAW digest still differs when those values change (reported as DYNAMIC_PATTERN_ONLY);
  * token-like values are also digested on their own (`token_digest`). A changed token is reported as
    TOKEN_LIKE_VALUE_CHANGED with security_relevant=True.
  * status, content type, headers, Set-Cookie presence, redirects and JSON paths/types are never normalized.

Comparison output is a list of typed differences with a `security_relevant` flag. The flag asks a reviewer to look.
It is not a verdict. Only the status-code rule in the runner decides results.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import statistics
from typing import Any, Dict, Iterable, List, Optional, Sequence

MAX_SHAPE_PATHS = 200
MAX_ARRAY_ITEMS = 5
SECURITY_HEADERS = (
    "content-security-policy", "strict-transport-security", "x-content-type-options", "x-frame-options",
    "referrer-policy", "permissions-policy", "access-control-allow-origin", "access-control-allow-credentials",
    "www-authenticate", "location", "set-cookie",
)

_KEY = secrets.token_bytes(32)   # per process fallback; never stored or logged
_KEY_ID: Optional[str] = None     # set only when a persistent keyring key is in use


def set_digest_key_for_tests(key: bytes) -> None:
    """Test hook: fix the digest key so tests can build fingerprints in different processes."""
    global _KEY, _KEY_ID
    _KEY = bytes(key)
    _KEY_ID = None


def use_keyring(doc: Dict[str, Any], kid: Optional[str] = None) -> str:
    """Key digests with the keyring's active (or named) key. Returns the key id used."""
    global _KEY, _KEY_ID
    from .keyring import digest_key
    key, used = digest_key(doc, kid)
    _KEY, _KEY_ID = key, used
    return used


def digest_key_id() -> Optional[str]:
    return _KEY_ID


def mac(text: str) -> str:
    return hmac.new(_KEY, str(text).encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:16]


# Credential-like values. The value charset includes = . + / so that `sess=...`, base64 and JWT-shaped values are
# covered; the keyword list covers common session and token names. A change in any matched value is reported as
# TOKEN_LIKE_VALUE_CHANGED (security-relevant) through token_digest, whether or not normalization hides it.
_TOKEN = re.compile(r"(?i)\b(?:csrf|nonce|token|session|sess|sid|auth|jwt|bearer|secret|api[_-]?key|access[_-]?token)"
                    r"[\"'=:\s]+[A-Za-z0-9_\-.=+/]{8,}")
_NOISE = (
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<uuid>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?"), "<timestamp>"),
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "<hex>"),
    (_TOKEN, "<token>"),
)


def normalize_text(body: str) -> str:
    """Replace dynamic patterns with fixed placeholders. Deterministic."""
    text = body or ""
    for pattern, placeholder in _NOISE:
        text = pattern.sub(placeholder, text)
    return text


def _token_values(body: str) -> List[str]:
    return sorted(m.group(0) for m in _TOKEN.finditer(body or ""))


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


def json_document(body: str) -> Optional[Dict[str, Any]]:
    """Return {shape, values, truncated} for a JSON body, or None. Values are digests, never the values."""
    try:
        doc = json.loads(body or "")
    except (ValueError, TypeError):
        return None
    shape: Dict[str, str] = {}
    values: Dict[str, str] = {}
    truncated = False

    def walk(node: Any, path: str) -> None:
        nonlocal truncated
        if len(shape) >= MAX_SHAPE_PATHS:
            truncated = True
            return
        shape[path] = _type_name(node)
        if isinstance(node, dict):
            for key in sorted(node):
                walk(node[key], f"{path}.{key}")
        elif isinstance(node, list):
            values[path + "#len"] = mac(str(len(node)))
            if len(node) > MAX_ARRAY_ITEMS:
                truncated = True
            for item in node[:MAX_ARRAY_ITEMS]:
                walk(item, f"{path}[]")
        else:
            text = normalize_text(node) if isinstance(node, str) else json.dumps(node)
            values[path] = mac(f"{_type_name(node)}:{text}")

    walk(doc, "$")
    return {"shape": shape, "values": values, "truncated": truncated}


def json_shape(body: str) -> Optional[Dict[str, str]]:
    doc = json_document(body)
    return None if doc is None else doc["shape"]


def _redirect_summary(redirects: Optional[Sequence[Dict[str, Any]]]) -> Dict[str, Any]:
    hops = list(redirects or [])
    return {
        "hops": [int(h.get("status_code") or h.get("status") or 0) for h in hops],
        "host_changes": sum(1 for h in hops if h.get("host_change")),
        "destinations": [mac(str(h.get("destination") or "")) for h in hops],
    }


def fingerprint(status: int, content_type: str, body: str, headers: Optional[Dict[str, str]] = None,
                redirects: Optional[Sequence[Dict[str, Any]]] = None) -> Dict[str, Any]:
    text = body or ""
    headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    doc = json_document(text)
    normalized = normalize_text(text)
    return {
        "status": int(status or 0),
        "digest_key_id": _KEY_ID,
        "content_type": str(content_type or "").split(";")[0].strip().lower(),
        "body_length": len(text.encode("utf-8", "replace")),
        "raw_digest": mac(text),
        "normalized_digest": mac(normalized),
        "token_digest": mac("|".join(_token_values(text))),
        "json_shape": None if doc is None else doc["shape"],
        "json_values": None if doc is None else doc["values"],
        "json_truncated": bool(doc and doc["truncated"]),
        "security_headers": {name: mac(headers[name]) for name in SECURITY_HEADERS
                             if name in headers and name != "set-cookie"},
        "set_cookie_present": "set-cookie" in headers,
        "redirects": _redirect_summary(redirects),
    }


def _diff(category: str, security_relevant: bool, detail: str) -> Dict[str, Any]:
    return {"category": category, "security_relevant": security_relevant, "detail": detail}


def compare(a: Dict[str, Any], b: Dict[str, Any], dynamic_paths: Iterable[str] = ()) -> Dict[str, Any]:
    """Compare two fingerprints. `a` is the reference (baseline or control); `b` is the other response.

    `dynamic_paths` are JSON paths whose values were found to vary between identical baseline requests. Value
    changes at those paths are reported as DYNAMIC_FIELD_VALUE and are not security-relevant. Type, presence and
    status changes at those paths are still reported.
    """
    dyn = set(dynamic_paths)
    diffs: List[Dict[str, Any]] = []
    ka, kb = a.get("digest_key_id"), b.get("digest_key_id")
    if ka is not None and kb is not None and ka != kb:
        # Digests under different keys cannot be compared: equal-looking results would be meaningless.
        return {"comparable": False, "reason": f"digests were made under different key ids ({ka} vs {kb})",
                "differences": [], "status": {"baseline": a.get("status"), "other": b.get("status"),
                                              "equal": a.get("status") == b.get("status")}}

    if a.get("status") != b.get("status"):
        diffs.append(_diff("STATUS_CHANGED", True, f"{a.get('status')} -> {b.get('status')}"))
    if a.get("content_type") != b.get("content_type"):
        diffs.append(_diff("CONTENT_TYPE_CHANGED", True, f"{a.get('content_type')!r} -> {b.get('content_type')!r}"))

    ra, rb = a.get("redirects", {}), b.get("redirects", {})
    if ra != rb:
        diffs.append(_diff("REDIRECT_CHANGED", True, f"hops {ra.get('hops')} -> {rb.get('hops')}"))

    if a.get("token_digest") != b.get("token_digest"):
        diffs.append(_diff("TOKEN_LIKE_VALUE_CHANGED", True,
                           "token-like values differ (values not stored); normalization does not hide this"))
    if a.get("raw_digest") != b.get("raw_digest") and a.get("normalized_digest") == b.get("normalized_digest") \
            and a.get("token_digest") == b.get("token_digest"):
        diffs.append(_diff("DYNAMIC_PATTERN_ONLY", False,
                           "only UUID/timestamp/hex patterns differ (normalized away)"))
    if a.get("body_length") != b.get("body_length"):
        diffs.append(_diff("SIZE_CHANGED", False, f"{a.get('body_length')} -> {b.get('body_length')} bytes"))
    if a.get("normalized_digest") != b.get("normalized_digest") and a.get("json_shape") is None \
            and b.get("json_shape") is None:
        diffs.append(_diff("BODY_CHANGED", False, "normalized non-JSON body differs (content not stored)"))

    shape_a, shape_b = a.get("json_shape"), b.get("json_shape")
    shape_diff: Optional[Dict[str, List[str]]] = None
    if shape_a is not None and shape_b is not None:
        added = sorted(set(shape_b) - set(shape_a))
        removed = sorted(set(shape_a) - set(shape_b))
        changed = sorted(p for p in set(shape_a) & set(shape_b) if shape_a[p] != shape_b[p])
        shape_diff = {"added": added, "removed": removed, "type_changed": changed}
        for p in added:
            diffs.append(_diff("JSON_PATH_ADDED", True, p))
        for p in removed:
            diffs.append(_diff("JSON_PATH_REMOVED", True, p))
        for p in changed:
            diffs.append(_diff("JSON_TYPE_CHANGED", True, f"{p}: {shape_a[p]} -> {shape_b[p]}"))
        va, vb = a.get("json_values") or {}, b.get("json_values") or {}
        for p in sorted((set(va) & set(vb)) - set(changed)):
            if va[p] != vb[p]:
                if p in dyn or p.replace("#len", "") in dyn:
                    diffs.append(_diff("DYNAMIC_FIELD_VALUE", False, p))
                else:
                    diffs.append(_diff("JSON_VALUE_CHANGED", False, p))

    ha, hb = a.get("security_headers", {}), b.get("security_headers", {})
    header_names_changed: List[str] = []
    for name in sorted((set(ha) | set(hb))):
        if ha.get(name) != hb.get(name):
            header_names_changed.append(name)
            if name == "location":
                diffs.append(_diff("REDIRECT_CHANGED", True, "location header differs (value not stored)"))
            else:
                diffs.append(_diff("SECURITY_HEADER_CHANGED", True, name))
    if a.get("set_cookie_present") != b.get("set_cookie_present"):
        diffs.append(_diff("SET_COOKIE_PRESENCE_CHANGED", True, f"{a.get('set_cookie_present')} -> {b.get('set_cookie_present')}"))

    return {
        "comparable": True,
        "status": {"baseline": a.get("status"), "other": b.get("status"), "equal": a.get("status") == b.get("status")},
        "content_type_equal": a.get("content_type") == b.get("content_type"),
        "normalized_body_equal": a.get("normalized_digest") == b.get("normalized_digest"),
        "length_delta": int(b.get("body_length", 0)) - int(a.get("body_length", 0)),
        "json_shape_diff": shape_diff,
        "security_header_differences": header_names_changed,
        "set_cookie_presence_equal": a.get("set_cookie_present") == b.get("set_cookie_present"),
        "differences": diffs,
        "security_relevant": any(d["security_relevant"] for d in diffs),
        "dynamic_paths_excluded": sorted(dyn),
    }


def control_is_stable(first: Dict[str, Any], second: Dict[str, Any]) -> bool:
    """Two responses to the same request must agree on status, content type and normalized body."""
    return (first.get("status") == second.get("status")
            and first.get("content_type") == second.get("content_type")
            and first.get("normalized_digest") == second.get("normalized_digest"))


def timing_summary(durations_ms: List[float]) -> Dict[str, Any]:
    """Information only. Network timing is noisy; this never decides a result."""
    values = [float(v) for v in durations_ms if v is not None]
    if not values:
        return {"n": 0, "decision_use": "none"}
    return {
        "n": len(values), "median_ms": round(statistics.median(values), 2),
        "min_ms": round(min(values), 2), "max_ms": round(max(values), 2),
        "spread_ms": round(max(values) - min(values), 2), "decision_use": "none",
    }
