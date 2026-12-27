"""Stable finding identity used for duplicate suppression (Phase 2, Batch 1).

A fingerprint is a SHA-256 over the fields that make two observations the same
issue: producing detector, category, title, normalized endpoint (including the
query string, so distinct URLs are never merged), method, parameter, and the
first evidence description. Fields that vary per run (timestamps, generated
IDs, response bodies) are excluded, so the same issue found twice produces the
same fingerprint while genuinely different issues do not collide.
"""
from __future__ import annotations

import hashlib
from typing import Iterable, List, Tuple
from urllib.parse import urlsplit

from .models import Finding

_SEPARATOR = "\x1f"
_FINGERPRINT_LENGTH = 24


def normalize_endpoint(url: str) -> str:
    """Lower-case scheme and host, drop the fragment, keep path and query."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    parts = urlsplit(raw if "://" in raw else "//" + raw)
    host = (parts.hostname or "").lower()
    port = f":{parts.port}" if parts.port else ""
    path = parts.path or "/"
    query = f"?{parts.query}" if parts.query else ""
    return f"{host}{port}{path}{query}"


def finding_fingerprint(finding: Finding) -> str:
    """Return a stable, run-independent identifier for the issue a finding describes."""
    first_evidence = finding.evidence[0].description if finding.evidence else ""
    parts = (
        (finding.source_plugin or "").strip().lower(),
        (finding.category or "").strip().lower(),
        (finding.title or "").strip().lower(),
        normalize_endpoint(finding.endpoint),
        (finding.method or "GET").strip().upper(),
        (finding.parameter or "").strip().lower(),
        first_evidence.strip().lower(),
    )
    digest = hashlib.sha256(_SEPARATOR.join(parts).encode("utf-8")).hexdigest()
    return digest[:_FINGERPRINT_LENGTH]


def split_duplicates(findings: Iterable[Finding], known: Iterable[str] = ()) -> Tuple[List[Finding], List[Finding]]:
    """Partition findings into (unique, duplicates) against ``known`` fingerprints and each other.

    Each unique finding receives its ``fingerprint`` attribute. The first occurrence wins.
    """
    seen = set(known)
    unique: List[Finding] = []
    duplicates: List[Finding] = []
    for finding in findings:
        fingerprint = finding_fingerprint(finding)
        finding.fingerprint = fingerprint
        if fingerprint in seen:
            duplicates.append(finding)
            continue
        seen.add(fingerprint)
        unique.append(finding)
    return unique, duplicates
