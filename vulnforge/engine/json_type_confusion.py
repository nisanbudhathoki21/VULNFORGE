"""JSON type-confusion check, integrated into the normal scan (registry class `improper_input_validation`).

Question answered: when a numeric JSON field receives an array or an object, does the endpoint answer with a
server error (5xx) while the same-type control succeeds? A 5xx is an unhandled-input signal, not proof of a
vulnerability. Result states are:

  NOT_TESTED                  a candidate exists but was not run (gate, scope, budget, cap, or no surface)
  MANUAL_VERIFICATION_REQUIRED state-changing candidate without explicit consent (see json_candidates.py)
  PLANNED / BLOCKED           gated by the profile, the active flag, or the registry selection
  EXECUTED                    all probes completed and the probes were handled (NOT a proof of absence)
  INCONCLUSIVE                errors, a failed control, or an unstable server response
  POTENTIAL                   one unhandled-input response; it did not repeat in the same run
  REPRODUCIBLE                the unhandled-input response repeated in the same run
  CONFIRMED                   never produced: this class cannot confirm (can_confirm is False)

Requests go through the scan's scoped Requester, so scope, rate, budget, and stop controls apply. Response bodies
are not stored. Findings are created only for POTENTIAL (status CANDIDATE) and REPRODUCIBLE (status LIKELY).

Per candidate, the baseline and same-type control are sent once and shared by every payload. Requests per candidate:
the sampling plan: 2 * n shared (baseline and control, n = max(stability_samples, timing_samples)) plus, per payload,
max(probe_samples, timing_samples) probes and one repeat only when the entry sets repeat_state_changing. The default
(one sample, no timing, no repeat) gives 4 requests for two payloads. Each reserved count is the worst case.
Differential blocks and stability labels are descriptive. Layers are listed in research/layers.py.
"""
from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any, Dict, List, Optional

from ..core.models import EvidenceItem, Finding, PlannedTest, STATUS_CANDIDATE, STATUS_LIKELY
from .methodology import build_test_methodology

CLASS_ID = "improper_input_validation"
TEST_TYPE = "json-type-confusion"
GATE = "json_type_confusion"
MAX_CANDIDATES = 3
RESULT_POTENTIAL = "POTENTIAL"
RESULT_REPRODUCIBLE = "REPRODUCIBLE"
RESULT_NOT_REPRODUCED = "NOT_REPRODUCED"
RESULT_INCONCLUSIVE = "INCONCLUSIVE"


def _payloads():
    from ..research.corpus import FAMILIES
    return list(FAMILIES["json-type-confusion"])


def _cost(cand) -> int:
    """Worst-case requests for one candidate (the budget reservation). Derived from the same plan the runner uses."""
    from ..research.json_candidates import sampling_plan
    return sampling_plan(cand.stability_samples, getattr(cand, "timing_samples", 0), len(_payloads()),
                         bool(getattr(cand, "repeat_state_changing", False)))["max_requests"]


def _candidate_result(runs: List[Dict[str, Any]]) -> str:
    results = [r.get("result") for r in runs]
    if "REPRODUCIBLE_UNHANDLED_INPUT" in results:
        return RESULT_REPRODUCIBLE
    if "LIKELY_UNHANDLED_INPUT" in results:
        return RESULT_POTENTIAL
    if runs and all(r == "NOT_REPRODUCED" for r in results):
        return RESULT_NOT_REPRODUCED
    return RESULT_INCONCLUSIVE


def _state_for(result: str) -> str:
    return {RESULT_REPRODUCIBLE: "REPRODUCIBLE", RESULT_POTENTIAL: "POTENTIAL",
            RESULT_NOT_REPRODUCED: "EXECUTED", RESULT_INCONCLUSIVE: "INCONCLUSIVE"}[result]


def _skip_record(item: Dict[str, Any], *, status: str = "NOT_RUN") -> Dict[str, Any]:
    return {
        "test_id": "test-" + uuid.uuid4().hex[:12], "type": TEST_TYPE, "status": status,
        "result_state": item.get("state", "NOT_TESTED"), "endpoint": item.get("endpoint", ""),
        "parameter": item.get("parameter", ""), "method": item.get("method", ""),
        "source": item.get("source", ""), "reason": item.get("reason", ""),
        "observations": [], "impact_proven": False, "verification": "NOT_VERIFIED",
        "methodology_id": build_test_methodology(TEST_TYPE).get("methodology_id", ""),
        "started_at": time.time(), "finished_at": time.time(),
    }


def _finalise(record: Dict[str, Any], finding_id: Optional[str] = None) -> None:
    """Derive observations, budget, summary and layers from what the candidate record holds (partial or complete)."""
    from ..research.layers import build_layers, check_layers
    baseline = list(record.get("baseline_samples") or [])
    control = list(record.get("control_samples") or [])
    observations = baseline + control
    for run in record.get("payload_runs") or []:
        for obs in run.get("observations", []):
            observations.append({**obs, "payload_id": run.get("payload_id")})
    record["observations"] = observations
    record["budget"] = {"limit": record.get("budget_limit", 0), "used": record.get("sent", len(observations))}
    stab = record.get("stability") or {}
    diffs = [run.get("differential") for run in record.get("payload_runs") or [] if run.get("differential")]
    probe_cats = sorted({d["category"] for run in record.get("payload_runs") or [] for d in
                         ((run.get("differential") or {}).get("probe_vs_control") or {}).get("differences", [])})
    record["summary"] = {
        "baseline_stability": (stab.get("baseline") or {}).get("verdict", "NOT_RUN"),
        "baseline_confidence": (stab.get("baseline") or {}).get("confidence", "NONE"),
        "control_stability": (stab.get("control") or {}).get("verdict", "NOT_RUN"),
        "samples_requested": (stab.get("baseline") or {}).get("requested", 1),
        "probe_vs_control_differences": probe_cats,
        "security_relevant_differences": sorted({d["category"] for dd in diffs for k in
                                                 ("baseline_vs_control", "probe_vs_control", "probe_vs_baseline")
                                                 for d in ((dd.get(k) or {}).get("differences", []))
                                                 if d.get("security_relevant")}),
        "decision_use": "none",
    }
    # Descriptive analyses. None of these sets a result; each carries decision_use "none".
    runs = record.get("payload_runs") or []
    record["summary"]["timing"] = {r.get("payload_id"): (r.get("timing") or {}).get("label", "NOT_RUN") for r in runs}
    record["summary"]["pairwise"] = {
        r.get("payload_id"): {
            "status_flags": (r.get("pairwise") or {}).get("status_flags", []),
            "dynamic_values": (r.get("pairwise") or {}).get("dynamic_values", False),
            "differences": [{"category": d.get("category"), "classification": d.get("classification"),
                             "pairs_with": d.get("pairs_with"), "pairs_total": d.get("pairs_total"),
                             "security_relevant": d.get("security_relevant")}
                            for d in (r.get("pairwise") or {}).get("differences", [])],
        } for r in runs if r.get("pairwise")}
    record["summary"]["inconclusive_reasons"] = [r.get("reason") for r in runs if r.get("reason")]
    record["summary"]["probe_samples"] = int(record.get("probe_samples") or 1)
    record["layers"] = build_layers(record, finding_id=finding_id)
    record["layer_violations"] = check_layers(record)


async def execute_json_type_confusion_tests(ctx) -> None:
    """Discover candidates, apply every gate, then run bounded probes for the surviving candidates."""
    from ..core.profiles import get_profile
    from ..http.client import ScanAborted
    from ..research.json_candidates import discover
    from ..research.live import requester_sender
    from ..research import runner as R
    from .active_file_checks import class_selected

    if not class_selected(ctx, CLASS_ID):
        return  # unselected registry class: no candidate records and no requests
    candidates, skipped = discover(ctx)
    for item in skipped:
        ctx.tests.append(_skip_record(item, status="NOT_RUN"))
    if not candidates:
        return
    if ctx.stopped or ctx.authorization.stopped:
        for cand in candidates:
            ctx.tests.append(_skip_record({
                "state": "NOT_TESTED",
                "endpoint": cand.request_url,
                "parameter": cand.field,
                "method": cand.method,
                "source": cand.source,
                "reason": "request budget or authorization stop prevented this check from running",
            }))
        return
    if ctx.requester is None:
        for cand in candidates:
            ctx.tests.append(_skip_record({"state": "NOT_TESTED", "endpoint": cand.request_url, "parameter": cand.field,
                                           "method": cand.method, "source": cand.source,
                                           "reason": "no HTTP client was initialised for this scan"}))
        return

    profile = get_profile(ctx.config.profile_name)
    active = bool(getattr(ctx.config, "active_requested", False))
    gated = not active or not profile.allows_active or GATE not in profile.active_check_classes
    if gated:
        reason = ("Active testing was not explicitly requested." if not active else
                  "The selected safety mode does not permit active testing." if not profile.allows_active else
                  f"The `{profile.name}` safety mode does not allow the `{GATE}` check.")
        for cand in candidates:
            plan = PlannedTest("test-" + uuid.uuid4().hex[:12], "", TEST_TYPE, cand.request_url, cand.method,
                               _cost(cand), "STATE_CHANGING_EXPLICIT_CONSENT", True,
                               "BLOCKED", methodology=build_test_methodology(TEST_TYPE, cand.request_url))
            ctx.test_plan.append(plan)
            ctx.tests.append({**_skip_record({"state": "NOT_TESTED", "endpoint": cand.request_url,
                                              "parameter": cand.field, "method": cand.method,
                                              "source": cand.source, "reason": reason}), "status": "BLOCKED"})
        ctx.emit("stage", f"JSON type-confusion checks blocked: {reason}")
        return

    payloads = _payloads()
    send = requester_sender(ctx.requester, TEST_TYPE)
    for index, cand in enumerate(candidates):
        if ctx.stopped:
            break
        base = {"endpoint": cand.request_url, "parameter": cand.field, "method": cand.method, "source": cand.source}
        if index >= MAX_CANDIDATES:
            ctx.tests.append(_skip_record({**base, "state": "NOT_TESTED",
                                           "reason": f"candidate cap reached ({MAX_CANDIDATES} per scan)"}))
            continue
        allowed, why = ctx.authorization.check(cand.request_url, purpose=TEST_TYPE, method=cand.method)
        if not allowed:
            ctx.tests.append(_skip_record({**base, "state": "NOT_TESTED",
                                           "reason": f"outside the authorized scope: {why}"}))
            continue
        cost = _cost(cand)
        budget = ctx.requester.budget
        remaining = budget.max_requests - budget.sent
        if remaining < cost:
            ctx.tests.append(_skip_record({**base, "state": "NOT_TESTED",
                                           "reason": f"request budget: {cost} needed, {remaining} remaining"}))
            continue

        planned = PlannedTest("test-" + uuid.uuid4().hex[:12], "", TEST_TYPE, cand.request_url, cand.method,
                              cost, "STATE_CHANGING_EXPLICIT_CONSENT", True, "PLANNED",
                              methodology=build_test_methodology(TEST_TYPE, cand.request_url))
        ctx.test_plan.append(planned)
        record: Dict[str, Any] = {
            "test_id": planned.test_id, "type": TEST_TYPE, "status": "INCOMPLETE", "result_state": "INCONCLUSIVE",
            **base, "parameter": cand.field, "baseline_source": cand.baseline_source, "consent": cand.consent,
            "methodology_id": planned.methodology.get("methodology_id", ""), "started_at": time.time(),
            "observations": [], "payload_runs": [], "impact_proven": False, "verification": "NOT_VERIFIED",
            "budget_limit": cost, "sent": 0, "stability_samples": cand.stability_samples,
            "timing_samples": getattr(cand, "timing_samples", 0),
            "repeat_state_changing": bool(getattr(cand, "repeat_state_changing", False)),
        }
        try:
            await R.run_json_candidate(send, cand.request_url, cand.field, cand.baseline, payloads, record,
                                       samples=cand.stability_samples,
                                       timing_samples=getattr(cand, "timing_samples", 0),
                                       repeat_authorized=bool(getattr(cand, "repeat_state_changing", False)))
            runs = record["payload_runs"]
            # FAILED: every request for this candidate failed at transport level (no response was obtained).
            # That is an execution failure, not an inconclusive result and never a success.
            transport_obs = (list(record.get("baseline_samples") or []) + list(record.get("control_samples") or [])
                             + [o for run in runs for o in run.get("observations", [])])
            if transport_obs and all(o.get("error") for o in transport_obs):
                result = RESULT_INCONCLUSIVE
                record["reason"] = "Every request for this candidate failed at transport level; no response was obtained."
                record["status"] = "FAILED"
            else:
                result = _candidate_result(runs)
                record["status"] = "INCOMPLETE" if result == RESULT_INCONCLUSIVE else "EXECUTED"
            record["result"] = result
            record["reproduction_status"] = result
            record["result_state"] = _state_for(result)
            blocked = [r for r in runs if r.get("reason")]
            if record["status"] != "FAILED":
                record["reason"] = {
                    RESULT_REPRODUCIBLE: "The unhandled-input response repeated within this run. Not confirmed: a 5xx alone does not prove a vulnerability.",
                    RESULT_POTENTIAL: "One unhandled-input response (5xx) to a same-type control that succeeded. It did not repeat within this run. Not confirmed.",
                    RESULT_NOT_REPRODUCED: "The probes were handled (no 5xx). This is not proof that the field is safe.",
                    RESULT_INCONCLUSIVE: (blocked[0]["reason"] if blocked else
                                          "Errors, a failed baseline or control, or an unstable response prevented a conclusion."),
                }[result]
            planned.status = record["status"]
        except (ScanAborted, asyncio.CancelledError):
            # INTERRUPTED: the operator stop or scan limit cut this candidate short. Partial observations are kept.
            record["status"] = "INTERRUPTED"
            record["result_state"] = "INCONCLUSIVE"
            record["reason"] = "Stopped by the scan controls before completion."
            record["finished_at"] = time.time()
            planned.status = "INTERRUPTED"
            _finalise(record)
            ctx.tests.append(record)
            raise
        except Exception as exc:  # isolated per candidate; FAILED, never a result
            record["status"] = "FAILED"
            record["result_state"] = "INCONCLUSIVE"
            record["reason"] = f"{type(exc).__name__}: check did not complete"
            planned.status = "FAILED"
        _finalise(record)
        record["finished_at"] = time.time()
        ctx.tests.append(record)
    ctx.emit("stage", f"JSON type-confusion candidates tested: {sum(t.get('type') == TEST_TYPE and t.get('status') in ('EXECUTED', 'INCOMPLETE') for t in ctx.tests)}")


def verify_json_type_confusion_tests(ctx) -> None:
    """Promote POTENTIAL and REPRODUCIBLE results to findings. Never VERIFIED or CONFIRMED."""
    for record in ctx.tests:
        if record.get("type") != TEST_TYPE or record.get("status") != "EXECUTED":
            continue
        record["independent_verifier"] = ("baseline and same-type control, one type-confusion probe per payload, "
                                          "and a repeat probe for reproducibility; no VERIFIED path exists")
        record["impact_proven"] = False
        result = record.get("result")
        if result not in (RESULT_POTENTIAL, RESULT_REPRODUCIBLE):
            continue
        endpoint = str(record.get("endpoint") or "")
        parameter = str(record.get("parameter") or "")
        reproducible = result == RESULT_REPRODUCIBLE
        finding = Finding(
            title=("Repeatable server error for an unexpected JSON type" if reproducible
                   else "Possible server error for an unexpected JSON type (not repeated)"),
            category="input validation",
            severity="medium" if reproducible else "low",
            description=(f"The JSON field `{parameter}` of {endpoint} returned a server error (HTTP 5xx) when it "
                         "received an array or object, while a same-type control value succeeded. "
                         "The server error is an unhandled-input signal. Impact was not tested."),
            endpoint=endpoint, parameter=parameter, method=str(record.get("method") or "POST"),
            confidence=0.7 if reproducible else 0.5,
            status=STATUS_LIKELY if reproducible else STATUS_CANDIDATE,
            state="REPRODUCED" if reproducible else "CANDIDATE",
            evidence=[EvidenceItem(
                description="Same-type control succeeded; the unexpected-type probe returned a 5xx.",
                request_summary=f"JSON body with one numeric field `{parameter}`; baseline, control, probe"
                                + (", repeat probe" if reproducible else ""),
                response_summary="Status codes only; response bodies are not stored.",
                detail={"test_id": record["test_id"],
                        "exchange_ids": [o.get("exchange_id") for o in record.get("observations", []) if o.get("exchange_id")],
                        "kinds": [o.get("kind") for o in record.get("observations", [])],
                        "payload_runs": record.get("payload_runs", [])})],
            remediation=("Validate each JSON field against its declared type and return 4xx for unexpected types. "
                         "Make sure exceptions in the handler are caught and mapped to a client error."),
            impact=("A server error on untyped input can indicate unhandled exceptions. Impact such as data exposure "
                    "or denial of service was not tested."),
            manual_verification=("In an isolated lab copy, send the same JSON with an array and with an object in this field. "
                                 "Check the server logs for the exception and confirm that no data changed. Do not run this on production data."),
            cwe="CWE-20", owasp="",
        )
        finding.id = "VF-" + uuid.uuid4().hex[:12]
        ctx.findings.append(finding)
        record["finding_id"] = finding.id
        from ..research.layers import build_layers
        record["layers"] = build_layers(record, finding_id=finding.id)


def summarize_row(ctx, class_tests: List[Dict[str, Any]], active: bool, allows_active: bool) -> tuple:
    """Matrix row for `improper_input_validation`: (status, reason, extra). Pure; no requests are sent."""
    from collections import Counter
    from .active_file_checks import class_selected  # noqa: F401  (selection is handled by the caller)
    from ..research.json_candidates import discover
    candidates, _skips = discover(ctx)
    states = Counter(t.get("result_state", "") for t in class_tests)
    extra: Dict[str, Any] = {"candidate_count": len(candidates), "result_states": dict(states)}
    if not active:
        return "SKIPPED", "Active testing was not explicitly requested.", extra
    if not allows_active:
        return "BLOCKED", "The selected safety mode does not permit active testing.", extra
    if any(t.get("status") == "BLOCKED" for t in class_tests):
        return "BLOCKED", "A configured JSON type-confusion check was gated by the safety profile or the check gate.", extra
    if states.get("REPRODUCIBLE"):
        return "OBSERVATION_ONLY", ("A 5xx response to an unexpected JSON type repeated within the run (REPRODUCIBLE). "
                                     "Not confirmed: a server error alone does not prove a vulnerability."), extra
    if states.get("POTENTIAL"):
        return "OBSERVATION_ONLY", ("One 5xx response to an unexpected JSON type did not repeat (POTENTIAL). "
                                     "Not confirmed."), extra
    if states.get("INCONCLUSIVE"):
        return "INCONCLUSIVE", "A JSON type-confusion probe did not complete with usable baseline, control, and probe responses.", extra
    if states.get("MANUAL_VERIFICATION_REQUIRED"):
        return "MANUAL_VERIFICATION_REQUIRED", ("A state-changing JSON field was not probed without explicit consent. "
                                                "Add a json_tests entry for it, or follow the manual workflow."), extra
    if states.get("EXECUTED"):
        return "TESTED_CLEAN", ("The probes for the tested JSON field(s) were handled without a 5xx response. "
                                "This does not clear the class or the endpoint."), extra
    if states.get("NOT_TESTED"):
        first = next((t.get("reason", "") for t in class_tests if t.get("result_state") == "NOT_TESTED"), "")
        return "NOT_TESTED", f"Candidates were discovered but not probed: {first}", extra
    if candidates and class_tests == []:
        return "PLANNED", "JSON candidates were discovered; the check has not run.", extra
    return "NO_TEST_SURFACE", ("No observed JSON number field with an observed numeric example, and no explicit "
                               "json_tests entry was supplied."), extra
