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
from .stability import ConfigError
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from .corpus import FAMILIES, Payload, generate_variants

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


def decide_type_confusion_multi(baselines: List[Dict[str, Any]], controls: List[Dict[str, Any]],
                                probe: Dict[str, Any]) -> str:
    """Every baseline and control sample must be a usable 2xx with one shared status. A probe 5xx is unhandled input."""
    if not baselines or not controls:
        return RESULT_INCONCLUSIVE
    for group in (baselines, controls):
        if not all(_ok(o) and o["status"] < 300 for o in group):
            return RESULT_INCONCLUSIVE     # the endpoint is unstable or failing; a probe result would prove nothing
        if len({o["status"] for o in group}) > 1:
            return RESULT_INCONCLUSIVE
    if not _ok(probe):
        return RESULT_INCONCLUSIVE
    if probe["status"] >= 500:
        return RESULT_LIKELY_UNHANDLED
    return RESULT_NOT_REPRODUCED


def decide_type_confusion(baseline: Dict[str, Any], control: Dict[str, Any], probe: Dict[str, Any]) -> str:
    """Single-sample form of decide_type_confusion_multi (kept for existing callers)."""
    return decide_type_confusion_multi([baseline], [control], probe)


def _timed(obs: List[Dict[str, Any]]) -> List[Tuple[float, str]]:
    """(duration, exchange_id) for usable observations that carry a duration."""
    return [(float(o["duration_ms"]), o.get("exchange_id") or "") for o in obs
            if o.get("fingerprint") is not None and o.get("duration_ms") is not None]


def _timing_reason(label: str, policy, control_att: int, control_use: int, probe_att: int, probe_use: int,
                   timing_samples: int) -> str:
    if label != "INSUFFICIENT_SAMPLES":
        return ""
    need = policy.min_samples
    advice = ("Raise timing_samples in json_tests." if timing_samples < need else
              "Errors or outlier trimming removed usable observations; repeat on a more stable network.")
    return (f"Timing needs at least {need} usable control and {need} usable probe timings after outlier trimming. "
            f"Usable: control {control_use} of {control_att} sent, probe {probe_use} of {probe_att} sent. {advice}")


async def run_json_candidate(send: Sender, url: str, parameter: str, baseline_value: str, payloads: List[Payload],
                             record: Dict[str, Any], *, control_value: str = "2", samples: int = 1,
                             timing_samples: int = 0, repeat_authorized: bool = False,
                             context: Optional[Dict[str, Any]] = None, repeat: Optional[bool] = None,
                             probe_samples: int = 1) -> Dict[str, Any]:
    """`repeat` is the name existing callers use for `repeat_authorized`. `probe_samples` (1 to 4) is the count of
    reproducibility probes per payload, which is separate from `timing_samples` (0 or 5 to 12)."""
    if repeat is not None:
        if repeat_authorized and not repeat:
            raise ConfigError("conflicting repeat arguments")
        repeat_authorized = bool(repeat)
    from .stability import validate_samples as _validate
    _validate(probe_samples)
    """One candidate field: shared baseline and control, then per payload one or more probes and an optional repeat.

    Sampling (see json_candidates.sampling_plan):
      * baseline and control: n = max(samples, timing_samples) each, shared by every payload;
      * per payload: max(1, timing_samples) probes; the first probe decides the status-code result;
      * a repeat is sent only when `repeat_authorized` is True (explicit operator opt-in).
    Any sample count above 1 means repeated state-changing requests, so it also requires `repeat_authorized`.
    Timing and pairwise analyses are descriptive and never change `result`.

    `record` is filled in place, so a caller that catches an exception still has every observation that was made.
    """
    from .json_candidates import MAX_TIMING_SAMPLES, MIN_TIMING_SAMPLES
    from .pairwise import pairwise as pairwise_analyse
    from .stability import assess, collect, observation
    from .timing import DEFAULT_POLICY, analyse as timing_analyse

    _validate(samples)
    if timing_samples != 0 and (isinstance(timing_samples, bool) or not isinstance(timing_samples, int)
                                or not (MIN_TIMING_SAMPLES <= timing_samples <= MAX_TIMING_SAMPLES)):
        raise ConfigError(f"timing_samples must be 0 or an integer from {MIN_TIMING_SAMPLES} to {MAX_TIMING_SAMPLES}")
    n = max(samples, timing_samples)                 # baseline and control, shared by every payload
    probes = max(probe_samples, timing_samples, 1)  # probes per payload
    if (n > 1 or probes > 1) and not repeat_authorized:
        raise ConfigError("repeating a state-changing request needs repeat_authorized (repeat_state_changing in json_tests)")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}

    def body(raw_json_value: str) -> bytes:
        return ("{" + json.dumps(parameter) + ": " + raw_json_value + "}").encode("utf-8")

    baseline_obs: List[Dict[str, Any]] = record.setdefault("baseline_samples", [])
    control_obs: List[Dict[str, Any]] = record.setdefault("control_samples", [])
    record.setdefault("observations", [])
    record.setdefault("payload_runs", [])
    record["sampling"] = {"baseline_samples": n, "control_samples": n, "probes_per_payload": probes,
                          "timing_samples": timing_samples, "repeat_authorized": bool(repeat_authorized)}
    record["probe_samples"] = probes
    record["repeat_authorized"] = bool(repeat_authorized)
    await collect(send, "POST", url, headers, body(baseline_value), kind="baseline", n=n, out=baseline_obs)
    await collect(send, "POST", url, headers, body(control_value), kind="same-type-control", n=n, out=control_obs)
    record["stability"] = {"baseline": assess(baseline_obs, requested=n),
                           "control": assess(control_obs, requested=n)}
    stab_b, stab_c = record["stability"]["baseline"], record["stability"]["control"]
    usable_b = [o for o in baseline_obs if o.get("fingerprint")]
    usable_c = [o for o in control_obs if o.get("fingerprint")]
    non_2xx = [o["status"] for o in usable_b + usable_c if not (200 <= o["status"] < 300)]
    blocked = stab_b["decision_blocked"] or stab_c["decision_blocked"] or not usable_b or not usable_c or bool(non_2xx)
    dyn = set(stab_b.get("dynamic_paths", []))
    base_ctx = dict(context or {})
    base_ctx.setdefault("method", "POST")
    base_ctx.setdefault("endpoint", urlunsplit(urlsplit(url)._replace(query="", fragment="")))
    base_ctx.setdefault("parameter", parameter)
    base_ctx["auth_header_names"] = sorted(base_ctx.get("auth_header_names", []))
    b_timed, c_timed = _timed(usable_b), _timed(usable_c)

    for payload in payloads:
        run: Dict[str, Any] = {"payload_id": payload.payload_id, "observations": [], "result": None,
                               "requests": 0, "differential": None, "timing": None, "pairwise": None,
                               "repeat": "NOT_NEEDED"}
        if blocked:
            if not usable_b or not usable_c:
                why = "the baseline or control produced no usable response (errors or interruption)"
            elif stab_b["decision_blocked"] or stab_c["decision_blocked"]:
                why = f"the baseline or control is unstable ({stab_b['verdict'] if stab_b['decision_blocked'] else stab_c['verdict']})"
            else:
                why = f"the baseline or control did not return 2xx (statuses {sorted(set(non_2xx))})"
            run["result"] = RESULT_INCONCLUSIVE
            run["reason"] = f"Probe not sent: {why}."
            record["payload_runs"].append(run)
            continue

        probe_obs: List[Dict[str, Any]] = []
        first = await _send(send, "POST", url, headers, body(payload.base_value))
        o = observation("type-confusion-probe", first, sample_index=0)
        o["payload_id"] = payload.payload_id
        run["observations"].append(o)
        probe_obs.append(o)
        result = decide_type_confusion_multi(usable_b, usable_c, probe_obs[0])
        if result == RESULT_LIKELY_UNHANDLED:
            if repeat_authorized:
                # Explicit opt-in: re-send the same state-changing payload once to test whether the 5xx repeats.
                again = await _send(send, "POST", url, headers, body(payload.base_value))
                r = observation("type-confusion-probe-repeat", again)
                r["payload_id"] = payload.payload_id
                run["observations"].append(r)
                probe_obs.append(r)
                run["repeat"] = "SENT"
                if not _ok(r):
                    result = RESULT_INCONCLUSIVE
                elif r["status"] >= 500:
                    result = RESULT_REPRODUCIBLE
            else:
                run["repeat"] = "NOT_AUTHORIZED"        # no repeat without the operator's opt-in
        for i in range(1, probes):
            # Extra samples (probe_samples / timing_samples). Sent only when repeats are authorized (checked above).
            extra = await _send(send, "POST", url, headers, body(payload.base_value))
            e = observation("type-confusion-probe-sample", extra, sample_index=i)
            e["payload_id"] = payload.payload_id
            run["observations"].append(e)
            probe_obs.append(e)
        if probes > 1 and result == RESULT_REPRODUCIBLE:
            # Reproducible only if every probe sample is a usable 5xx. A probe that did not fail is intermittent.
            if all(_ok(o) and o["status"] >= 500 for o in probe_obs):
                run["repeat"] = run.get("repeat", "SENT") + "+ALL_5XX"
            elif all(_ok(o) for o in probe_obs):
                result = RESULT_LIKELY_UNHANDLED
                run["repeat"] = "NOT_ALL_5XX"
            else:
                result = RESULT_INCONCLUSIVE
                run["repeat"] = "PROBE_ERROR"
        run["result"] = result
        run["requests"] = len(run["observations"])

        fb = usable_b[0]["fingerprint"]
        fc = usable_c[0]["fingerprint"]
        fp = probe_obs[0].get("fingerprint")
        if fp is not None:
            run["differential"] = {
                "baseline_vs_control": compare(fb, fc, dyn),
                "probe_vs_control": compare(fc, fp, dyn),
                "probe_vs_baseline": compare(fb, fp, dyn),
                "dynamic_paths_excluded": sorted(dyn),
                "note": "Descriptive only. Differences do not decide the result; the status-code rule does.",
            }
        p_usable = [o for o in probe_obs if o.get("fingerprint") is not None]
        if timing_samples == 0:
            run["timing"] = {"label": "NOT_MEASURED", "decision_use": "none", "policy": asdict_policy(DEFAULT_POLICY),
                             "reason": "timing_samples is 0; set timing_samples (5 to 12) in json_tests to measure timing."}
        else:
            run["timing"] = timing_analyse(c_timed, _timed(probe_obs), baseline=b_timed or None)
            run["timing"]["reason"] = _timing_reason(run["timing"]["label"], DEFAULT_POLICY, len(control_obs),
                                                     len(c_timed), len(probe_obs), len(_timed(probe_obs)),
                                                     timing_samples)
            run["timing"]["counts"] = {"control_sent": len(control_obs), "control_usable": len(c_timed),
                                       "probe_sent": len(probe_obs), "probe_usable": len(_timed(probe_obs)),
                                       "min_samples": DEFAULT_POLICY.min_samples}
            run["timing"]["note_decision_use"] = "descriptive only; a timing label never sets a result"
        run["pairwise"] = pairwise_analyse(usable_c, p_usable, dynamic_paths=sorted(dyn),
                                           context={**base_ctx, "payload_id": payload.payload_id})
        record["payload_runs"].append(run)
    record["sent"] = len(baseline_obs) + len(control_obs) + sum(r["requests"] for r in record["payload_runs"])
    record["observations"] = list(baseline_obs) + list(control_obs) + [
        {**o, "payload_id": r.get("payload_id")} for r in record["payload_runs"] for o in r["observations"]]
    return record


def asdict_policy(policy) -> Dict[str, Any]:
    from dataclasses import asdict
    return asdict(policy)


async def run_json_type_confusion(send: Sender, url: str, parameter: str, baseline_value: str, payload: Payload,
                                  *, control_value: str = "2", budget: int = 4, repeat: bool = False) -> Dict[str, Any]:
    """Single-payload form of run_json_candidate, kept for existing callers. Same sends, same decision rules."""
    record = _record("json-type-confusion", payload, url, parameter)
    await run_json_candidate(send, url, parameter, baseline_value, [payload], record,
                             control_value=control_value, samples=1, repeat_authorized=repeat)
    run = record["payload_runs"][0]
    record["observations"] = (record["baseline_samples"] + record["control_samples"] + run["observations"])
    record["differential"] = run["differential"]
    record["budget"] = {"limit": budget, "used": record["sent"], "variants_not_sent": 0}
    record["result"] = run["result"]
    record["matched_variant"] = payload.payload_id if run["result"] in (RESULT_LIKELY_UNHANDLED, RESULT_REPRODUCIBLE) else None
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
