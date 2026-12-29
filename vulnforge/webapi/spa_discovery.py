"""Passive SPA/API route discovery from JavaScript and browser HAR evidence.

This module does not issue network requests or execute application JavaScript.
It extracts candidate routes from source text and previously captured HAR data.
All candidates are hints, not proof that a route is live or vulnerable. Runtime
assessment must still pass through the application's governed Requester.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urljoin, urlsplit, urlunsplit

_ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS"}
_STATIC_EXT = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|pdf|zip|gz|mp4|webm)(?:$|\?)", re.I)
_API_HINT = re.compile(r"(?:^|/)(?:api|graphql|rest|v[0-9]+)(?:/|$)", re.I)

# The patterns intentionally capture literal URL arguments only. Dynamic
# expressions are reported as unsupported rather than guessed.
_CALL_PATTERNS = (
    ("fetch", re.compile(r"\bfetch\s*\(\s*(['\"`])([^'\"`\s]+)\1", re.I)),
    ("axios", re.compile(r"\baxios\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*(['\"`])([^'\"`\s]+)\2", re.I)),
    ("axios-request", re.compile(r"\baxios\s*\(\s*\{[^}]{0,800}?\burl\s*:\s*(['\"`])([^'\"`\s]+)\1", re.I | re.S)),
    ("xhr", re.compile(r"\b(?:\w+\s*\.\s*)?open\s*\(\s*(['\"`])(GET|HEAD|OPTIONS)\1\s*,\s*(['\"`])([^'\"`\s]+)\3", re.I)),
)
_ROUTE_PATTERNS = (
    ("react-router", re.compile(r"\bpath\s*:\s*(['\"`])([^'\"`]+)\1")),
    ("router-path", re.compile(r"\b(?:app|router|server|api|bp|blueprint|routes)\s*\.\s*(?:get|post|put|patch|delete|route)\s*\(\s*(['"\x60])([^'"\x60]+)\1", re.I)),
)


@dataclass(frozen=True)
class RouteCandidate:
    method: str
    path: str
    source: str
    confidence: str
    object_parameter: str | None = None
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DiscoveryResult:
    candidates: list[RouteCandidate]
    unsupported: list[str]
    rejected: list[str]


def _origin(url: str) -> tuple[str, str, int | None]:
    p = urlsplit(url)
    if p.scheme.lower() not in {"http", "https"} or not p.hostname or p.username or p.password:
        raise ValueError("base_url must be an absolute HTTP(S) URL")
    scheme = p.scheme.lower()
    return scheme, p.hostname.lower().rstrip("."), p.port or (443 if scheme == "https" else 80)


def _same_origin(url: str, base_url: str) -> bool:
    try:
        return _origin(url) == _origin(base_url)
    except ValueError:
        return False


def _normalise_path(raw: str, base_url: str) -> str | None:
    raw = raw.strip()
    if not raw or raw.startswith(("#", "data:", "javascript:", "mailto:")):
        return None
    absolute = urljoin(base_url.rstrip("/") + "/", raw)
    if not _same_origin(absolute, base_url):
        return None
    p = urlsplit(absolute)
    path = re.sub(r"/{2,}", "/", p.path or "/")
    if _STATIC_EXT.search(path):
        return None
    return path.rstrip("/") or "/"


def _path_params(path: str) -> tuple[str, str | None]:
    """Normalize common route placeholders; only explicit placeholders are IDs."""
    path = re.sub(r"\[\.\.\.([A-Za-z_][\w]*)\]", r"{\1}", path)
    path = re.sub(r"\[([A-Za-z_][\w]*)\]", r"{\1}", path)
    path = re.sub(r":([A-Za-z_][\w]*)", r"{\1}", path)
    path = re.sub(r"<(?:(?:int|str|uuid):)?([A-Za-z_][\w]*)>", r"{\1}", path)
    params = re.findall(r"\{([A-Za-z_][\w]*)\}", path)
    return path, (params[-1] if params else None)


def _is_route_like(path: str) -> bool:
    return path == "/graphql" or bool(_API_HINT.search(path)) or bool(re.search(r"/[^/]+/\{[^}]+\}", path))


def discover_javascript(sources: Mapping[str, str] | Iterable[tuple[str, str]], *, base_url: str) -> DiscoveryResult:
    """Extract candidate API routes from JS/TS source or downloaded bundles.

    `sources` maps a source label/path to text. No files are read implicitly.
    Literal routes only are emitted; template strings with interpolation are
    reported as unsupported to avoid fabricating endpoints.
    """
    items = sources.items() if isinstance(sources, Mapping) else sources
    candidates: dict[tuple[str, str], RouteCandidate] = {}
    unsupported: list[str] = []
    rejected: list[str] = []
    _origin(base_url)
    for label, text in items:
        if not isinstance(text, str):
            unsupported.append(f"{label}: source was not text")
            continue
        for kind, pattern in _CALL_PATTERNS:
            for match in pattern.finditer(text):
                if kind == "xhr":
                    method, raw = match.group(2).upper(), match.group(4)
                elif kind == "axios":
                    method, raw = match.group(1).upper(), match.group(3)
                else:
                    method, raw = "GET", match.group(2)
                tail = text[match.end():match.end() + 200]
                if kind == "fetch" and re.match(r"\s*\+", tail):
                    unsupported.append(f"{label}:{text.count(chr(10), 0, match.start()) + 1}: dynamic fetch URL expression")
                    continue
                if kind == "fetch" and re.match(r"\s*,\s*\{[^}]*\bmethod\s*:", tail, re.I):
                    unsupported.append(f"{label}:{text.count(chr(10), 0, match.start()) + 1}: fetch options require semantic method analysis")
                    continue
                if kind == "axios" and method not in _ALLOWED_METHODS:
                    unsupported.append(f"{label}:{text.count(chr(10), 0, match.start()) + 1}: state-changing axios method {method} excluded")
                    continue
                if kind == "axios-request":
                    config_text = text[match.start():match.end() + 240]
                    method_match = re.search(r"""\\bmethod\\s*:\\s*(['"])([A-Za-z]+)\1""", config_text, re.I)
                    if method_match and method_match.group(2).upper() not in _ALLOWED_METHODS:
                        unsupported.append(f"{label}:{text.count(chr(10), 0, match.start()) + 1}: state-changing axios config method {method_match.group(2).upper()} excluded")
                        continue
                    if re.search(r"\\bmethod\\s*:", config_text, re.I) and not method_match:
                        unsupported.append(f"{label}:{text.count(chr(10), 0, match.start()) + 1}: dynamic axios config method")
                        continue
                if "${" in raw or "{" in raw and "}" not in raw:
                    unsupported.append(f"{label}:{text.count(chr(10), 0, match.start()) + 1}: dynamic {kind} URL")
                    continue
                path = _normalise_path(raw, base_url)
                if not path:
                    rejected.append(f"{label}: non-same-origin or non-route URL: {raw[:120]}")
                    continue
                path, param = _path_params(path)
                if not _is_route_like(path):
                    continue
                key = (method, path)
                candidates[key] = RouteCandidate(method, path, f"javascript:{kind}", "medium", param,
                                                  f"{label}:{text.count(chr(10), 0, match.start()) + 1}")
        for kind, pattern in _ROUTE_PATTERNS:
            for match in pattern.finditer(text):
                raw = match.group(2)
                path = _normalise_path(raw, base_url)
                if not path:
                    continue
                path, param = _path_params(path)
                if _is_route_like(path):
                    key = ("ROUTE", path)
                    candidates.setdefault(key, RouteCandidate("ROUTE", path, f"javascript:{kind}", "low", param,
                                                               f"{label}:{text.count(chr(10), 0, match.start()) + 1}"))
    return DiscoveryResult(sorted(candidates.values(), key=lambda x: (x.path, x.method)), sorted(set(unsupported)), rejected)


def discover_har(har: Mapping[str, Any] | str | Path, *, base_url: str,
                 allowed_prefixes: Sequence[str] = ("/api", "/graphql", "/rest"),
                 methods: Sequence[str] = ("GET", "HEAD", "OPTIONS")) -> DiscoveryResult:
    """Import passive browser capture from HAR; mutation methods are excluded by default."""
    if isinstance(har, (str, Path)):
        data = json.loads(Path(har).read_text(encoding="utf-8"))
    else:
        data = har
    _origin(base_url)
    allow = {m.upper() for m in methods} & _ALLOWED_METHODS
    entries = data.get("log", {}).get("entries", []) if isinstance(data, Mapping) else []
    candidates: dict[tuple[str, str], RouteCandidate] = {}
    rejected: list[str] = []
    unsupported: list[str] = []
    for index, entry in enumerate(entries):
        request = entry.get("request", {}) if isinstance(entry, Mapping) else {}
        method = str(request.get("method", "")).upper()
        url = str(request.get("url", ""))
        if method not in allow:
            rejected.append(f"HAR entry {index}: method {method or 'unknown'} is not permitted for discovery")
            continue
        path = _normalise_path(url, base_url)
        if not path:
            rejected.append(f"HAR entry {index}: outside origin or static asset")
            continue
        if not any(path == prefix or path.startswith(prefix.rstrip("/") + "/") for prefix in allowed_prefixes):
            continue
        path, param = _path_params(path)
        key = (method, path)
        candidates[key] = RouteCandidate(method, path, "har:browser-capture", "high", param,
                                          f"entry:{index}; status:{entry.get('response', {}).get('status', 'unknown')}")
    return DiscoveryResult(sorted(candidates.values(), key=lambda x: (x.path, x.method)), unsupported, rejected)
