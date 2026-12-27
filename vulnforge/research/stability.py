"""Baseline stability: repeated observations of one request, assessed without deciding any result.

Sampling:
  * `collect()` sends `n` identical requests through the injected sender (which goes through the scoped Requester).
  * Retries are allowed only for idempotent methods (GET, HEAD, OPTIONS) and only after a transport error (no
    response, or an error string). A 5xx response is data, not an error, and is never retried. State-changing
    methods are never retried.
  * Observations that errored are kept and counted. They are never treated as usable samples.

Assessment labels (rules, not probabilities; the order below is the decision order):
  NOT_MEASURED            one sample requested: stability was not measured
  INSUFFICIENT_SAMPLES    fewer than two usable samples (errors or interruption)
  STATUS_UNSTABLE         HTTP status differs between samples
  CONTENT_TYPE_UNSTABLE   media type differs between samples
  REDIRECT_UNSTABLE       redirect hops or destinations differ
  HEADER_UNSTABLE         security headers or Set-Cookie presence differ
  SHAPE_UNSTABLE          JSON paths or types differ
  TOKEN_LIKE_VALUE_UNSTABLE  token-like values differ (security-relevant; never normalized away)
  DETERMINISTIC           raw bodies are identical
  DYNAMIC_PATTERN_ONLY    raw bodies differ only in UUID/timestamp/hex patterns
  DYNAMIC_FIELDS          JSON values differ at named paths; the named paths are reported
  BODY_UNSTABLE           non-JSON body differs in normalized content

Confidence (a rule, not a statistic): MODERATE for a stable label with at least 3 usable samples, LOW with exactly
2, NONE otherwise. HIGH is never produced: there is no basis for it with the sample sizes this module uses.

`decision_blocked` is True only for STATUS_UNSTABLE, CONTENT_TYPE_UNSTABLE, TOKEN_LIKE_VALUE_UNSTABLE and
INSUFFICIENT_SAMPLES. The other labels are recorded, and the status-code rule still decides.
"""
from __future__ import annotations

import inspect
import json
from typing import Any, Callable, Dict, List, Optional

from .differential import fingerprint, timing_summary

MIN_SAMPLES = 1
MAX_SAMPLES = 4
IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
DECISION_BLOCKING = frozenset({"STATUS_UNSTABLE", "CONTENT_TYPE_UNSTABLE", "TOKEN_LIKE_VALUE_UNSTABLE",
                               "INSUFFICIENT_SAMPLES"})

Sender = Callable[..., Any]


class ConfigError(ValueError):
    pass


def validate_samples(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (MIN_SAMPLES <= value <= MAX_SAMPLES):
        raise ConfigError(f"stability samples must be an integer from {MIN_SAMPLES} to {MAX_SAMPLES}")
    return value


def observation(kind: str, exchange: Dict[str, Any], *, sample_index: int = 0, attempt: int = 0,
                redirects: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Build one raw observation. The body is used to make the fingerprint and is not kept."""
    error = exchange.get("error")
    status = int(exchange.get("status") or 0)
    usable = not error and status > 0
    fp = None
    if usable:
        fp = fingerprint(status, str(exchange.get("content_type") or ""), exchange.get("body") or "",
                         exchange.get("headers") or {}, redirects if redirects is not None else exchange.get("redirects"))
    return {
        "kind": kind, "sample_index": sample_index, "attempt": attempt,
        "status": status, "error": error, "exchange_id": exchange.get("exchange_id") or "",
        # Timing excludes the scanner's own pacing and penalty waits when the transport recorded wire_ms.
        "duration_ms": exchange.get("wire_ms", exchange.get("duration_ms")), "fingerprint": fp,
        "limiter_wait_ms": exchange.get("limiter_wait_ms"),
    }


async def _send(send: Sender, method: str, url: str, headers: Dict[str, str], body: Optional[bytes]) -> Dict[str, Any]:
    result = send(method, url, headers, body)
    if inspect.isawaitable(result):
        result = await result
    return result


MAX_COLLECT = 12   # timing policy ceiling (research/json_candidates.py); stability config stays at MAX_SAMPLES


async def collect(send: Sender, method: str, url: str, headers: Dict[str, str], body: Optional[bytes], *,
                  kind: str, n: int, out: List[Dict[str, Any]], retries: int = 0) -> None:
    """Append `n` observations to `out`. If an exception escapes (budget, stop, cancel), `out` keeps what was done.

    Retries apply only to idempotent methods and only after a transport error. `retries` defaults to 0, so POST,
    PUT, PATCH and DELETE are never retried, whatever the caller passes."""
    if isinstance(n, bool) or not isinstance(n, int) or not (1 <= n <= MAX_COLLECT):
        raise ConfigError(f"sample count must be an integer from 1 to {MAX_COLLECT}")
    method = method.upper()
    for i in range(n):
        attempt = 0
        while True:
            exchange = await _send(send, method, url, headers, body)
            out.append(observation(kind, exchange, sample_index=i, attempt=attempt))
            transport_error = bool(exchange.get("error")) or int(exchange.get("status") or 0) == 0
            if transport_error and method in IDEMPOTENT_METHODS and attempt < retries:
                attempt += 1
                continue
            break


def _sig_headers(fp: Dict[str, Any]) -> str:
    return json.dumps([sorted(fp.get("security_headers", {}).items()), fp.get("set_cookie_present")], sort_keys=True)


def _sig_shape(fp: Dict[str, Any]) -> str:
    return json.dumps(sorted((fp.get("json_shape") or {}).items()), sort_keys=True) if fp.get("json_shape") is not None else "none"


def _sig_redirect(fp: Dict[str, Any]) -> str:
    return json.dumps(fp.get("redirects", {}), sort_keys=True)


def assess(samples: List[Dict[str, Any]], *, requested: int, interrupted: bool = False) -> Dict[str, Any]:
    """Assess one request's samples. Pure. Returns a report; it never decides a finding."""
    usable = [s for s in samples if s.get("fingerprint") is not None]
    errors = [{"sample_index": s.get("sample_index"), "attempt": s.get("attempt"), "error": s.get("error") or f"status {s.get('status')}"}
              for s in samples if s.get("fingerprint") is None]
    report: Dict[str, Any] = {
        "requested": requested, "attempted": len(samples), "usable": len(usable), "errors": errors,
        "interrupted": bool(interrupted), "dynamic_paths": [], "statuses": [s.get("status") for s in samples],
        "timing": timing_summary([s.get("duration_ms") for s in usable]),
    }
    if requested <= 1 and not interrupted:
        return {**report, "verdict": "NOT_MEASURED", "confidence": "NONE", "decision_blocked": False,
                "reason": "One sample was requested, so stability was not measured."}
    if interrupted or len(usable) < 2:
        return {**report, "verdict": "INSUFFICIENT_SAMPLES", "confidence": "NONE", "decision_blocked": True,
                "reason": "Fewer than two usable samples; interrupted" if interrupted
                          else "Fewer than two usable samples; errors prevented a stability assessment."}

    fps = [s["fingerprint"] for s in usable]
    if len({f["status"] for f in fps}) > 1:
        label, reason = "STATUS_UNSTABLE", "HTTP status differs between identical requests."
    elif len({f["content_type"] for f in fps}) > 1:
        label, reason = "CONTENT_TYPE_UNSTABLE", "Media type differs between identical requests."
    elif len({_sig_redirect(f) for f in fps}) > 1:
        label, reason = "REDIRECT_UNSTABLE", "Redirect hops or destinations differ between identical requests."
    elif len({_sig_headers(f) for f in fps}) > 1:
        label, reason = "HEADER_UNSTABLE", "Security headers or Set-Cookie presence differ between identical requests."
    elif len({_sig_shape(f) for f in fps}) > 1:
        label, reason = "SHAPE_UNSTABLE", "JSON paths or types differ between identical requests."
    elif len({f["token_digest"] for f in fps}) > 1:
        label, reason = "TOKEN_LIKE_VALUE_UNSTABLE", ("Token-like values differ between identical requests. "
                                                      "This is security-relevant and is not normalized away.")
    elif len({f["raw_digest"] for f in fps}) == 1:
        label, reason = "DETERMINISTIC", "Raw bodies are identical across samples."
    elif len({f["normalized_digest"] for f in fps}) == 1:
        label, reason = "DYNAMIC_PATTERN_ONLY", "Raw bodies differ only in UUID, timestamp or hex patterns."
    elif all(f.get("json_values") is not None for f in fps):
        paths = set()
        keys = set().union(*[set(f["json_values"]) for f in fps])
        for key in keys:
            if len({f["json_values"].get(key) for f in fps}) > 1:
                paths.add(key)
        report["dynamic_paths"] = sorted(paths)
        label, reason = "DYNAMIC_FIELDS", "JSON values differ at the listed paths between identical requests."
    else:
        label, reason = "BODY_UNSTABLE", "A non-JSON body differs in normalized content; fields cannot be named."

    stable_label = label in ("DETERMINISTIC", "DYNAMIC_PATTERN_ONLY", "DYNAMIC_FIELDS")
    confidence = ("MODERATE" if len(usable) >= 3 else "LOW") if stable_label else "NONE"
    return {**report, "verdict": label, "confidence": confidence,
            "decision_blocked": label in DECISION_BLOCKING, "reason": reason}
