"""Bounded reflected-input check for observed GET search parameters (Batch 4).

Question answered: does an observed query parameter get reflected into an HTML
response *unencoded*? The probe is inert: it contains a unique canary and the
markup token ``<vf-probe>`` plus quote characters. No script is sent and no
browser executes anything, so the strongest result this module can produce is
LIKELY ("unencoded markup reflected in an HTML response"). Script execution
(VERIFIED) is out of scope here and is never claimed.

Request budget per spec: two GET requests (plain-canary control, then markup probe).
Response bodies are never stored; evidence keeps status, content type, and booleans.
"""
from __future__ import annotations

import secrets
import time
import uuid
from typing import Any, Dict, List
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from ..core.models import EvidenceItem, Finding, PlannedTest, STATUS_LIKELY
from .methodology import build_test_methodology
from .open_redirect_verification import replace_query_value

TEST_TYPE = "reflected-input-validation"
REFLECTION_PARAMETER_NAMES = frozenset({"q", "query", "search", "term", "s", "keyword"})
MARKUP_TOKEN = "<vf-probe>"
MAX_SPECS = 3
REQUEST_COST = 2


def _spec_candidates(ctx) -> List[Dict[str, str]]:
    """Return GET query parameters with search-like names on in-scope endpoints."""
    specs: List[Dict[str, str]] = []
    seen = set()
    for param in getattr(ctx, "parameters", {}).values():
        if getattr(param, "method", "GET").upper() != "GET" or getattr(param, "location", "") != "query":
            continue
        if str(getattr(param, "name", "")).lower() not in REFLECTION_PARAMETER_NAMES:
            continue
        # Only an *observed* parameter (present in the URL query) is mutated. The crawler can also
        # record the same parameter against a bare URL; those entries are skipped, not guessed at.
        if not any(name == param.name for name, _ in parse_qsl(urlsplit(param.endpoint_url).query, keep_blank_values=True)):
            continue
        base = urlunsplit(urlsplit(param.endpoint_url)._replace(query="", fragment=""))
        key = (base, param.name)
        if key in seen:
            continue
        seen.add(key)
        specs.append({"url": param.endpoint_url, "endpoint": base, "parameter": param.name})
        if len(specs) >= MAX_SPECS:
            break
    return specs


def _observe(exchange, canary: str) -> Dict[str, Any]:
    body = exchange.response_body or ""
    raw_markup = (canary + MARKUP_TOKEN) in body
    return {
        "exchange_id": exchange.exchange_id,
        "status": exchange.status,
        "error": exchange.error,
        "content_type": str(exchange.header("content-type", "") or ""),
        "canary_reflected": canary in body,
        "raw_markup_reflected": raw_markup,
        "markup_encoded": (canary + "&lt;vf-probe&gt;") in body,
    }


async def execute_reflection_tests(ctx) -> None:
    """Run the two-request reflection check for each candidate. Gated like other active checks."""
    if ctx.stopped:
        return
    from ..core.profiles import get_profile
    specs = _spec_candidates(ctx)
    if not specs:
        return
    profile = get_profile(ctx.config.profile_name)
    from .active_file_checks import class_selected
    gated = (not ctx.config.active_requested or not profile.allows_active
             or "reflected_input_validation" not in profile.active_check_classes
             or not class_selected(ctx, "xss"))
    if gated:
        for spec in specs:
            ctx.test_plan.append(PlannedTest(
                "test-" + uuid.uuid4().hex[:12], "", TEST_TYPE, spec["endpoint"], "GET", REQUEST_COST,
                "LOW_READ_ONLY", True, "BLOCKED",
                methodology=build_test_methodology(TEST_TYPE, spec["endpoint"])))
        ctx.emit("stage", "Reflected-input checks blocked: active mode is not enabled")
        return
    for spec in specs:
        if ctx.stopped:
            break
        planned = PlannedTest("test-" + uuid.uuid4().hex[:12], "", TEST_TYPE, spec["endpoint"], "GET",
                              REQUEST_COST, "LOW_READ_ONLY", True, "PLANNED",
                              methodology=build_test_methodology(TEST_TYPE, spec["endpoint"]))
        ctx.test_plan.append(planned)
        canary = "vfrefl" + secrets.token_hex(6)
        record: Dict[str, Any] = {
            "test_id": planned.test_id, "type": TEST_TYPE, "status": "INCOMPLETE",
            "endpoint": spec["endpoint"], "parameter": spec["parameter"],
            "methodology_id": planned.methodology.get("methodology_id", ""),
            "started_at": time.time(), "observations": [], "impact_proven": False,
        }
        try:
            plain_url = replace_query_value(spec["url"], spec["parameter"], canary)
            probe_url = replace_query_value(spec["url"], spec["parameter"], canary + MARKUP_TOKEN + "\"'")
            for test_url, kind, marker in ((plain_url, "plain-canary-control", canary),
                                           (probe_url, "markup-probe", canary)):
                exchange = await ctx.requester.send("GET", test_url, module=TEST_TYPE)
                obs = _observe(exchange, marker)
                obs["kind"] = kind
                record["observations"].append(obs)
                if exchange.error or exchange.status <= 0:
                    break
            complete = len(record["observations"]) == 2
            record["status"] = "EXECUTED" if complete else "INCOMPLETE"
            record["reproduction_status"] = reflection_result(record)
            planned.status = record["status"]
        except Exception as exc:  # isolate per-spec failures
            record["status"] = "INCOMPLETE"
            record["reason"] = f"{type(exc).__name__}: reflection check did not complete"
            planned.status = "INCOMPLETE"
            if type(exc).__name__ in {"ScanAborted", "CancelledError"}:
                record["finished_at"] = time.time()
                ctx.tests.append(record)
                raise
        record["finished_at"] = time.time()
        ctx.tests.append(record)
    ctx.emit("stage", f"Reflected-input observations collected: {sum(t.get('type') == TEST_TYPE for t in ctx.tests)}")


def reflection_result(record: Dict[str, Any]) -> str:
    """Pure decision function. Returns LIKELY, NOT_REPRODUCED, or INCONCLUSIVE."""
    observations = record.get("observations", [])
    if len(observations) != 2:
        return "INCONCLUSIVE"
    control, probe = observations
    for obs in (control, probe):
        if obs.get("error") or not obs.get("status") or obs.get("status") <= 0:
            return "INCONCLUSIVE"
    if control.get("status") != 200 or probe.get("status") != 200:
        return "INCONCLUSIVE"
    if not control.get("canary_reflected"):
        # Control failed: the parameter is not reflected at all, so nothing can be concluded.
        return "NOT_REPRODUCED"
    if not probe.get("raw_markup_reflected"):
        return "NOT_REPRODUCED"  # encoded, dropped, or not reflected in the probe response
    if "text/html" not in str(probe.get("content_type", "")).lower():
        return "NOT_REPRODUCED"  # not an HTML context
    return "LIKELY"


def verify_reflection_tests(ctx) -> None:
    """Promote LIKELY reflection results to findings. Never VERIFIED: no browser execution is performed."""
    for record in ctx.tests:
        if record.get("type") != TEST_TYPE or record.get("status") != "EXECUTED":
            continue
        result = reflection_result(record)
        record["reproduction_status"] = result
        record["independent_verifier"] = "plain canary control plus inert markup probe; no script was sent or executed"
        record["impact_proven"] = False
        if result != "LIKELY":
            continue
        endpoint = str(record.get("endpoint") or "")
        parameter = str(record.get("parameter") or "")
        finding = Finding(
            title="Unencoded markup reflected in HTML response",
            category="injection / cross-site scripting",
            severity="medium",
            description=(f"The `{parameter}` query parameter of {endpoint} is reflected into an HTML response "
                         "without encoding of the inert markup token used by the probe. Script execution was not tested."),
            endpoint=endpoint, parameter=parameter, method="GET", confidence=0.7,
            status=STATUS_LIKELY, state="REPRODUCED",
            evidence=[EvidenceItem(
                description="Canary control reflected; probe markup reflected unencoded in a text/html response.",
                request_summary=f"Two bounded GET requests mutating only `{parameter}`",
                response_summary="Canary reflected; markup token present unencoded; content-type text/html",
                detail={"test_id": record["test_id"], "exchange_ids": [o.get("exchange_id") for o in record["observations"]],
                        "kinds": [o.get("kind") for o in record["observations"]]})],
            remediation="Context-aware output encoding for every reflected value (HTML body, attribute, script). Apply a strict Content-Security-Policy as defense in depth.",
            impact="If the reflected context executes script, an attacker could act as the victim. Not proven here: no browser execution was observed.",
            manual_verification="Confirm in a browser, in an isolated lab copy, that the reflected markup is parsed as HTML and that the CSP does not block execution.",
            cwe="CWE-79", owasp="A03:2021-Injection",
        )
        finding.id = "VF-" + uuid.uuid4().hex[:12]
        ctx.findings.append(finding)
        record["finding_id"] = finding.id
