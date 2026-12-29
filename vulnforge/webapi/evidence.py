"""Privacy-preserving serialization helpers for Web/API assessment evidence.

Raw response content is kept in memory only for analysis. Before persistence,
common credential formats and values under sensitive field names are redacted.
This is a defence-in-depth filter, not a guarantee that every application-specific
secret can be recognized; operators should still treat evidence as sensitive.
"""
from __future__ import annotations

import re
from typing import Dict, Iterable, Tuple

_REDACTED = "[REDACTED]"

_PATTERNS: Tuple[re.Pattern[str], ...] = (
    # Authorization and cookie headers/fields.
    re.compile(r"(?i)(\b(?:authorization|proxy-authorization)\s*[:=]\s*)(?:bearer\s+|basic\s+)?[^\s,;\"']+"),
    re.compile(r"(?i)(\b(?:set-cookie|cookie)\s*:\s*)[^\r\n]+"),
    # JSON and common key=value serialization formats.
    re.compile(r'''(?i)([\"']?(?:access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|api[_-]?key|client[_-]?secret|password|passwd|secret|session(?:id|_id)?|csrf(?:token|_token)?|private[_-]?key)[\"']?\s*[:=]\s*[\"']?)[^\"'&,\s}]+'''),
    # JWTs and common cloud/API key shapes.
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)


def redact_sensitive_text(value: str, *, secrets: Iterable[str] = ()) -> tuple[str, bool]:
    """Return a redacted copy and whether any replacement was made.

    Explicit secret values are replaced first. Empty and very short values are
    ignored to avoid corrupting ordinary evidence such as single-character data.
    """
    text = str(value or "")
    original = text
    for secret in sorted({str(s) for s in secrets if s and len(str(s)) >= 6}, key=len, reverse=True):
        text = text.replace(secret, _REDACTED)
    for pattern in _PATTERNS:
        text = pattern.sub(lambda m: (m.group(1) + _REDACTED) if m.lastindex else _REDACTED, text)
    return text, text != original


def redact_headers(headers: Dict[str, str] | None, *, secrets: Iterable[str] = ()) -> tuple[Dict[str, str], bool]:
    """Return response headers safe for evidence serialization."""
    safe: Dict[str, str] = {}
    changed = False
    for key, value in (headers or {}).items():
        if key.lower() in {"set-cookie", "cookie", "authorization", "proxy-authorization"}:
            safe[key] = _REDACTED
            changed = True
            continue
        safe_value, was_redacted = redact_sensitive_text(str(value), secrets=secrets)
        safe[key] = safe_value
        changed = changed or was_redacted
    return safe, changed


def requester_secrets(requester) -> list[str]:
    """Collect credential values configured on a Requester for redaction only.

    The values are never returned in reports or persisted; callers pass them only
    to ``redact_sensitive_text`` immediately before evidence serialization.
    """
    headers = getattr(getattr(requester, "_client", None), "headers", {})
    secrets: list[str] = []
    sensitive_names = {"authorization", "proxy-authorization", "cookie", "set-cookie",
                       "x-api-key", "api-key", "x-auth-token"}
    try:
        items = headers.items()
    except AttributeError:
        return secrets
    for key, value in items:
        if str(key).lower() in sensitive_names and value:
            raw = str(value)
            secrets.append(raw)
            parts = raw.split(None, 1)
            if len(parts) == 2 and parts[0].lower() in {"bearer", "basic"}:
                secrets.append(parts[1])
    return secrets
