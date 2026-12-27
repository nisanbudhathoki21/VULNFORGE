"""Execute research families through an injected sender, and decide results with pure functions.

Sender contract: send(method, url, headers, body_bytes_or_None) -> dict with keys
    status (int), content_type (str), body (str, used only for boolean checks and never stored),
    error (str or None).
Results never exceed LIKELY. Nothing here produces VERIFIED: no browser execution and no exploitation.
"""
from __future__ import annotations

import inspect
import json
import time
import uuid

from .differential import compare, fingerprint
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .corpus import FAMILIES, Payload, Variant, generate_variants

Sender = Callable[[str, str, Dict[str, str], Optional[bytes]], Any]   # may return a dict or an awaitable dict

RESULT_LIKELY = "LIKELY"
RESULT_LIKELY_UNHANDLED = "LIKELY_UNHANDLED_INPUT"
RESULT_NOT_REPRODUCED = "NOT_REPRODUCED"
RESULT_INCONCLUSIVE = "INCONCLUSIVE"
RESULT_REPRODUCIBLE = "REPRODUCIBLE_UNHANDLED_INPUT"

# Raw (unencoded) markup that counts as reflection, per variant id. Empty = the variant cannot yield raw markup.
_RAW_MARKERS = {
    "RM-01/identity": ("<vf-probe>",),
    "RM-01/uppercase-tag": ("<VF-PROBE>",),
    "RM-01/percent-encoded": ("<vf-probe>",),       # decoded once by the server during query parsing
    "RM-01/double-percent-encoded": (),              # one decode leaves %3C: not markup
    "RM-01/fullwidth-brackets": ("<vf-probe>",),     # counts only if the server normalized to ASCII
}


# ---------------------------------------------------------------- helpers
def _ok(obs: Dict[str, Any]) -> bool:
    return not obs.get("error") and 0 < int(obs.get("status") or 0)


_WIRE_SAFE = "%:/?#[]@!$&'()*+,;=-._~"


def _wire(text: str) -> str:
    """Make a value legal for the request line without changing its meaning. Existing %XX sequences are kept,
    so a deliberately encoded variant reaches the server exactly as designed (one or two levels of encoding)."""
    import urllib.parse
    return urllib.parse.quote(text, safe=_WIRE_SAFE, encoding="utf-8")


def _replace_param(url: str, name: str, value: str) -> str:
    """Replace one query parameter. Other parameters are kept byte-for-byte. The value is placed as given."""
    import urllib.parse
    parts = urlsplit(url)
    kept = []
    for segment in parts.query.split("&") if parts.query else []:
        key = urllib.parse.unquote(segment.split("=", 1)[0])
        if key != name:
            kept.append(segment)
    kept.append(f"{name}={_wire(value)}")
    return urlunsplit(parts._replace(query="&".join(kept)))


def _observe(kind: str, variant_id: str, exchange: Dict[str, Any], marker: str, body_markers: Tuple[str, ...]) -> Dict[str, Any]:
    body = exchange.get("body") or ""
    return {
        "kind": kind,
        "variant_id": variant_id,
        "exchange_id": exchange.get("exchange_id") or "",
        # Bounded fingerprint for differential analysis. The raw body is not kept on the observation.
        "fingerprint": fingerprint(int(exchange.get("status") or 0), str(exchange.get("content_type") or ""),
                                   body, exchange.get("headers") or {}),
        "status": int(exchange.get("status") or 0),
        "error": exchange.get("error"),
        "content_type": str(exchange.get("content_type") or "").lower(),
        "canary_present": marker in body,
        "raw_markup_present": any(m in body for m in body_markers) if body_markers else False,
        "encoded_markup_present": "&lt;vf-probe&gt;" in body or "&lt;VF-PROBE&gt;" in body,
    }


# ---------------------------------------------------------------- decisions (pure)
def decide_reflection(control: Dict[str, Any], probes: List[Dict[str, Any]]) -> Tuple[str, Optional[str]]:
    """Returns (result, matched_variant_id). Needs a working control, then at least one raw-markup probe."""
    if not _ok(control) or control["status"] != 200:
        return RESULT_INCONCLUSIVE, None
    if not control["canary_present"]:
        return RESULT_NOT_REPRODUCED, None           # parameter not reflected at all
    usable = [p for p in probes if _ok(p) and p["status"] == 200]
    if not usable:
        return RESULT_INCONCLUSIVE, None
    for probe in usable:
        if probe["raw_markup_present"] and "text/html" in probe["content_type"]:
            return RESULT_LIKELY, probe["variant_id"]
    return RESULT_NOT_REPRODUCED, None


def decide_type_confusion(baseline: Dict[str, Any], control: Dict[str, Any], probe: Dict[str, Any]) -> str:
    """Baseline and same-type control must be 2xx. A probe 5xx is unhandled input. A 4xx or 2xx probe is handled."""
    if not (_ok(baseline) and baseline["status"] < 300):
        return RESULT_INCONCLUSIVE
    if not (_ok(control) and control["status"] < 300):
        return RESULT_INCONCLUSIVE     # the endpoint is unstable; a probe result would prove nothing
    if not _ok(probe):
        return RESULT_INCONCLUSIVE
    if probe["status"] >= 500:
        return RESULT_LIKELY_UNHANDLED
    return RESULT_NOT_REPRODUCED


# ---------------------------------------------------------------- execution
async def _send(send: Sender, method: str, url: str, headers: Dict[str, str], body: Optional[bytes]) -> Dict[str, Any]:
    result = send(method, url, headers, body)
    if inspect.isawaitable(result):
        result = await result
    return result


async def run_reflected_markup(send: Sender, url: str, parameter: str, payload: Payload, *, budget: int = 6,
                               canary: Optional[str] = None) -> Dict[str, Any]:
    marker = canary or ("vfr" + uuid.uuid4().hex[:10])
    variants = generate_variants(payload)
    max_probes = max(0, budget - 1)
    record = _record("reflected-markup", payload, url, parameter)
    control_url = _replace_param(url, parameter, marker)
    control = await _send(send, "GET", control_url, {}, None)
    record["observations"].append(_observe("plain-canary-control", "control", control, marker, ()))
    probes = []
    for variant in variants[:max_probes]:
        probe_url = _replace_param(url, parameter, marker + variant.value)
        exchange = await _send(send, "GET", probe_url, {}, None)
        markers = _RAW_MARKERS.get(variant.variant_id, ())
        obs = _observe("markup-probe", variant.variant_id, exchange, marker, markers)
        record["observations"].append(obs)
        probes.append(obs)
    record["budget"] = {"limit": budget, "used": 1 + len(probes), "variants_not_sent": max(0, len(variants) - max_probes)}
    result, matched = decide_reflection(record["observations"][0], probes)
    record["result"] = result
    record["matched_variant"] = matched
    record["expected_observable"] = payload.expected_observable
    record["finished_at"] = time.time()
    return record


async def run_json_type_confusion(send: Sender, url: str, parameter: str, baseline_value: str, payload: Payload,
                                  *, control_value: str = "2", budget: int = 4, repeat: bool = False) -> Dict[str, Any]:
    """Baseline, same-type control, then the type-confusion payload; optionally one repeat of the payload.

    The body is a JSON object with one field. Without `repeat`, at most three requests are sent. With `repeat`,
    a second identical probe is sent only when the first probe was an unhandled-input result:
      * the repeat is also a 5xx        -> REPRODUCIBLE_UNHANDLED_INPUT
      * the repeat is a handled status  -> LIKELY_UNHANDLED_INPUT (a single 5xx that did not repeat: POTENTIAL)
      * the repeat errored              -> INCONCLUSIVE
    """
    record = _record("json-type-confusion", payload, url, parameter)
    headers = {"Content-Type": "application/json", "Accept": "application/json"}

    def body(raw_json_value: str) -> bytes:
        return ("{" + json.dumps(parameter) + ": " + raw_json_value + "}").encode("utf-8")

    sent = 0
    baseline = await _send(send, "POST", url, headers, body(baseline_value)); sent += 1
    control = await _send(send, "POST", url, headers, body(control_value)); sent += 1
    probe = await _send(send, "POST", url, headers, body(payload.base_value)); sent += 1
    b = _observe("baseline", "baseline", baseline, "", ())
    c = _observe("same-type-control", "control", control, "", ())
    p = _observe("type-confusion-probe", payload.payload_id, probe, "", ())
    observations = [b, c, p]
    result = decide_type_confusion(b, c, p)
    if repeat and result == RESULT_LIKELY_UNHANDLED:
        again = await _send(send, "POST", url, headers, body(payload.base_value)); sent += 1
        r = _observe("type-confusion-probe-repeat", payload.payload_id, again, "", ())
        observations.append(r)
        if not _ok(r):
            result = RESULT_INCONCLUSIVE
        elif r["status"] >= 500:
            result = RESULT_REPRODUCIBLE
        # else: the 5xx did not repeat; the single unhandled-input result stands (POTENTIAL in the scan layer)
    record["observations"] = observations
    fb, fc, fp = b["fingerprint"], c["fingerprint"], p["fingerprint"]
    record["differential"] = {
        # The control is a same-type request with a different value, so its body is expected to differ from the
        # baseline. This is recorded for description only; no stability claim is made from it.
        "baseline_vs_control": compare(fb, fc),
        "probe_vs_control": compare(fc, fp),
        "note": "Descriptive only. Differences do not decide the result; the status-code rule does.",
    }
    record["budget"] = {"limit": budget, "used": sent, "variants_not_sent": 0}
    record["result"] = result
    record["matched_variant"] = payload.payload_id if result in (RESULT_LIKELY_UNHANDLED, RESULT_REPRODUCIBLE) else None
    record["expected_observable"] = payload.expected_observable
    record["finished_at"] = time.time()
    return record


def _record(family: str, payload: Payload, url: str, parameter: str) -> Dict[str, Any]:
    return {
        "test_id": "rt-" + uuid.uuid4().hex[:12], "family": family, "payload_id": payload.payload_id,
        "endpoint": urlunsplit(urlsplit(url)._replace(query="", fragment="")), "parameter": parameter,
        "provenance": payload.provenance, "safety": payload.safety, "purpose": payload.purpose,
        "observations": [], "started_at": time.time(),
        "verification": "NOT_VERIFIED",   # this engine never produces VERIFIED
    }


def assert_registry_consistent() -> None:
    from .corpus import EXECUTABLE_FAMILIES
    missing = set(FAMILIES) - EXECUTABLE_FAMILIES
    if missing:
        raise AssertionError(f"families without decision logic: {sorted(missing)}")
