"""JSON type-confusion candidate discovery (no network I/O).

Sources, in priority order when the same (method, URL, field) appears more than once:
  1. explicit-spec      `json_tests` entries in the operator's --auth file (operator-supplied request and baseline)
  2. html-form          JSON-encoded HTML form fields (crawler: enctype contains "json")
  3. recorded-request   numeric fields in JSON request bodies the scan itself already sent

Rules:
  * A baseline value is never invented. It must be an observed numeric example or an explicit spec value.
  * Only JSON number fields are candidates. Other types are skipped with a reason.
  * State-changing methods (POST, PUT, PATCH) need consent. Consent is an explicit `json_tests` entry for the same
    method, URL and field. Without it the candidate is MANUAL_VERIFICATION_REQUIRED, not probed.
  * Every skip is recorded with a reason. Nothing is dropped silently.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from .corpus import is_numeric_sample
from .stability import ConfigError, validate_samples

STATE_CHANGING_JSON_METHODS = frozenset({"POST", "PUT", "PATCH"})
MAX_BODY_PARSE_BYTES = 65536
MIN_TIMING_SAMPLES = 5        # equals the timing policy minimum (research/timing.py DEFAULT_POLICY.min_samples)
MAX_TIMING_SAMPLES = 12
MAX_CANDIDATE_REQUESTS = 120  # per candidate, across baseline, control, probes and the optional repeat
NOT_TESTED = "NOT_TESTED"
MANUAL = "MANUAL_VERIFICATION_REQUIRED"


@dataclass(frozen=True)
class Candidate:
    request_url: str        # concrete URL with query stripped, and no fragment
    method: str
    field: str
    baseline: str           # JSON number literal, e.g. "7"
    baseline_source: str    # "explicit-spec" | "observed-form-example" | "observed-request-body"
    source: str             # "explicit-spec" | "html-form" | "recorded-request"
    consent: bool
    stability_samples: int = 1   # identical baseline and control samples (1 to 4)
    timing_samples: int = 0      # 0 = timing not measured; otherwise control and probe timing samples (5 to 12)
    repeat_state_changing: bool = False   # explicit opt-in: repeated state-changing requests may be sent

    @property
    def key(self) -> Tuple[str, str, str]:
        return (self.method, self.request_url, self.field)

    @property
    def endpoint(self) -> str:
        return self.request_url


def sampling_plan(stability_samples: int, timing_samples: int, payload_count: int, repeat_authorized: bool) -> Dict[str, Any]:
    """Worst-case transmissions for one candidate. This is the number reserved against the scan's request budget.

    Baseline and control get the same count, n, so both stability and timing see identical sampling.
    Each payload sends `probes` probes (at least one), plus one repeat only when the operator authorized repeats.
    """
    n = max(int(stability_samples), int(timing_samples))
    probes = max(1, int(timing_samples))
    repeat = 1 if repeat_authorized else 0
    total = 2 * n + payload_count * (probes + repeat)  # a repeat is sent only after a 5xx; this is the worst case
    return {"baseline_samples": n, "control_samples": n, "probes_per_payload": probes,
            "repeat_per_payload": repeat, "max_requests": total}


def _strip(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


def _json_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _literal(value: Any) -> str:
    return json.dumps(value)


def parse_explicit_specs(auth_data: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Validate `json_tests` entries. Returns (accepted, rejected). Rejections carry a reason."""
    raw = (auth_data or {}).get("json_tests", [])
    if raw in (None, []):
        return [], []
    if not isinstance(raw, list):
        return [], [{"source": "explicit-spec", "reason": "json_tests must be a list", "state": NOT_TESTED}]
    accepted: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []
    for index, item in enumerate(raw):
        label = f"json_tests[{index}]"
        if not isinstance(item, dict):
            rejected.append({"source": "explicit-spec", "reason": f"{label} must be an object", "state": NOT_TESTED})
            continue
        url = str(item.get("url") or "")
        parts = urlsplit(url)
        method = str(item.get("method") or "POST").upper()
        field = item.get("field")
        ctype = str(item.get("content_type") or "application/json").lower()
        baseline = item.get("baseline")
        if parts.scheme not in ("http", "https") or not parts.hostname:
            reason = f"{label}: url must be an absolute http(s) URL"
        elif "json" not in ctype:
            reason = f"{label}: unsupported content type {ctype!r}; only JSON bodies are tested"
        elif method not in STATE_CHANGING_JSON_METHODS:
            reason = f"{label}: method must be POST, PUT or PATCH"
        elif not isinstance(field, str) or not field.strip():
            reason = f"{label}: field must be a non-empty string"
        elif not _json_number(baseline):
            reason = f"{label}: baseline must be a JSON number; a non-numeric baseline is not tested"
        else:
            raw_samples = item.get("stability_samples", 1)
            raw_timing = item.get("timing_samples", 0)
            raw_repeat = item.get("repeat_state_changing", False)
            reason = None
            try:
                samples = validate_samples(raw_samples)
            except ConfigError as exc:
                samples, reason = 1, f"{label}: {exc}"
            if reason is None and (isinstance(raw_timing, bool) or not isinstance(raw_timing, int)
                                   or not (raw_timing == 0 or MIN_TIMING_SAMPLES <= raw_timing <= MAX_TIMING_SAMPLES)):
                reason = (f"{label}: timing_samples must be 0 (not measured) or an integer from "
                          f"{MIN_TIMING_SAMPLES} to {MAX_TIMING_SAMPLES}")
            if reason is None and not isinstance(raw_repeat, bool):
                reason = f"{label}: repeat_state_changing must be true or false"
            if reason is None:
                repeat_ok = bool(raw_repeat)
                if max(samples, raw_timing) > 1 and not repeat_ok:
                    reason = (f"{label}: stability_samples or timing_samples above 1 repeat a state-changing request; "
                              "set \"repeat_state_changing\": true to authorize the repeats")
                else:
                    plan = sampling_plan(samples, raw_timing, 2, repeat_ok)
                    if plan["max_requests"] > MAX_CANDIDATE_REQUESTS:
                        reason = (f"{label}: the sampling plan needs up to {plan['max_requests']} requests for one "
                                  f"candidate; the cap is {MAX_CANDIDATE_REQUESTS}")
            if reason is None:
                accepted.append({"request_url": _strip(url), "method": method, "field": field.strip(),
                                 "baseline": _literal(baseline), "stability_samples": samples,
                                 "timing_samples": raw_timing, "repeat_state_changing": repeat_ok})
                continue
        rejected.append({"source": "explicit-spec", "endpoint": _strip(url) if parts.hostname else url,
                         "parameter": str(field or ""), "method": method, "reason": reason, "state": NOT_TESTED})
    return accepted, rejected


def _recorded_body_candidates(exchanges) -> Tuple[List[Candidate], List[Dict[str, Any]]]:
    found: List[Candidate] = []
    skipped: List[Dict[str, Any]] = []
    for ex in exchanges or []:
        method = str(getattr(ex, "method", "") or "").upper()
        if method not in STATE_CHANGING_JSON_METHODS:
            continue
        headers = {str(k).lower(): str(v) for k, v in (getattr(ex, "request_headers", {}) or {}).items()}
        if "json" not in headers.get("content-type", "").lower():
            continue
        body = getattr(ex, "request_body", "") or ""
        if not body or len(body) > MAX_BODY_PARSE_BYTES:
            continue
        try:
            doc = json.loads(body)
        except ValueError:
            continue
        if not isinstance(doc, dict):
            continue
        for field, value in doc.items():
            url = _strip(ex.url)
            if not _json_number(value):
                skipped.append({"source": "recorded-request", "endpoint": url, "parameter": str(field),
                                "method": method, "reason": "recorded JSON field is not a number", "state": NOT_TESTED})
                continue
            found.append(Candidate(url, method, str(field), _literal(value), "observed-request-body",
                                   "recorded-request", False))
    return found, skipped


def discover(ctx) -> Tuple[List[Candidate], List[Dict[str, Any]]]:
    """Return (candidates to test, skipped records). Pure with respect to the network."""
    auth = getattr(getattr(ctx, "config", None), "auth_data", {}) or {}
    explicit_raw, rejected = parse_explicit_specs(auth)
    skipped: List[Dict[str, Any]] = list(rejected)
    explicit_by_key = {(s["method"], s["request_url"], s["field"]): s for s in explicit_raw}

    ordered: List[Candidate] = []
    seen = set()

    def add(cand: Candidate) -> None:
        if cand.key in seen:
            skipped.append({"source": cand.source, "endpoint": cand.request_url, "parameter": cand.field,
                            "method": cand.method, "reason": "duplicate candidate: already listed", "state": NOT_TESTED})
            return
        seen.add(cand.key)
        ordered.append(cand)

    for spec in explicit_raw:
        add(Candidate(spec["request_url"], spec["method"], spec["field"], spec["baseline"],
                      "explicit-spec", "explicit-spec", True, spec["stability_samples"],
                      spec["timing_samples"], spec["repeat_state_changing"]))

    for param in getattr(ctx, "parameters", {}).values():
        if getattr(param, "location", "") != "json":
            continue
        method = str(getattr(param, "method", "") or "").upper()
        url = _strip(getattr(param, "request_url", "") or "")
        name = str(getattr(param, "name", ""))
        if not getattr(param, "request_url", ""):
            skipped.append({"source": "html-form", "endpoint": "", "parameter": name, "method": method,
                            "reason": "no concrete request URL was observed for this JSON field", "state": NOT_TESTED})
            continue
        if not is_numeric_sample(getattr(param, "example", "")):
            skipped.append({"source": "html-form", "endpoint": url, "parameter": name, "method": method,
                            "reason": "no numeric example observed; a baseline value would be invented", "state": NOT_TESTED})
            continue
        try:
            value = json.loads(str(param.example).strip())
        except ValueError:
            value = None
        if not _json_number(value):
            skipped.append({"source": "html-form", "endpoint": url, "parameter": name, "method": method,
                            "reason": "observed example is not a valid JSON number", "state": NOT_TESTED})
            continue
        literal = _literal(value)
        key = (method, url, name)
        if key in explicit_by_key:
            continue  # the explicit spec above already covers this field (and provides consent)
        add(Candidate(url, method, name, literal, "observed-form-example", "html-form", False))

    recorded, recorded_skips = _recorded_body_candidates(getattr(getattr(ctx, "requester", None), "exchanges", []))
    skipped.extend(recorded_skips)
    for cand in recorded:
        if cand.key in explicit_by_key:
            continue
        add(cand)

    # Consent: a state-changing candidate without an explicit json_tests entry is not probed.
    final: List[Candidate] = []
    for cand in ordered:
        if cand.method in STATE_CHANGING_JSON_METHODS and cand.key not in explicit_by_key:
            skipped.append({
                "source": cand.source, "endpoint": cand.request_url, "parameter": cand.field, "method": cand.method,
                "reason": ("state-changing " + cand.method + " JSON field: the baseline and control requests can change "
                           "server state, so a json_tests entry for this method, URL and field is required"),
                "state": MANUAL,
            })
            continue
        final.append(cand)
    return final, skipped
