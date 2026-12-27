"""Authentication identity checks (Batch 5): identity-override probe.

The probe is GET-only and runs only in controlled-active or lab modes, gated by the
``auth_identity_probe`` allowlist entry. It targets one observed page, the dashboard.
The request sends an identity-claim header naming a principal, and the response is
compared with three things: an anonymous baseline, a claim naming a nonexistent
principal (negative control), and the principal marker the page renders.

Only the rendered principal name is stored. Response bodies and credentials are not.
"""
from __future__ import annotations

import re
import secrets
import time
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from ..core.models import EvidenceItem, Finding, PlannedTest, STATUS_LIKELY, STATUS_VERIFIED
from .methodology import build_test_methodology

IDENTITY_TEST = "identity-override-probe"
IDENTITY_GATE = "auth_identity_probe"
IDENTITY_CLASS = "authentication_bypass"
IDENTITY_HEADER = "X-Lab-User"
CLAIMED_PRINCIPAL = "admin"
TARGET_PATH = "/dashboard"
# Rendered principal marker: "Signed in as <b>NAME</b>". The name is captured; nothing else is.
PRINCIPAL_RE = re.compile(r"Signed in as <b>([A-Za-z0-9_.@-]{1,64})</b>")


def _gate_error(ctx) -> Optional[str]:
    from ..core.profiles import get_profile
    from .active_file_checks import class_selected
    profile = get_profile(ctx.config.profile_name)
    if not class_selected(ctx, IDENTITY_CLASS):
        return f"Class `{IDENTITY_CLASS}` is outside the selected portfolio."
    if not ctx.config.active_requested:
        return "Active testing was not explicitly requested."
    if not profile.allows_active:
        return "The selected safety mode does not permit active testing."
    if IDENTITY_GATE not in profile.active_check_classes:
        return f"The `{profile.name}` safety mode does not allow the `{IDENTITY_GATE}` check."
    if ctx.config.profile_name not in ("controlled-active", "lab"):
        return "Identity-override probes require a controlled-active or lab safety mode."
    return None


def _target(ctx) -> Optional[str]:
    """The dashboard URL, only if it was observed as a successful page on the primary origin."""
    for page in getattr(ctx, "pages", []) or []:
        if getattr(page, "ok", False) and urlsplit(getattr(page, "url", "")).path == TARGET_PATH:
            return page.url
    return None


def _observe(exchange, kind: str, principal: Optional[str]) -> Dict[str, Any]:
    return {"kind": kind, "exchange_id": exchange.exchange_id, "status": exchange.status,
            "error": exchange.error, "principal": principal, "body_length": len(exchange.response_body or "")}


def _principal(exchange) -> Optional[str]:
    if exchange.status != 200 or not exchange.response_body:
        return None
    m = PRINCIPAL_RE.search(exchange.response_body)
    return m.group(1) if m else None


def identity_result(record: Dict[str, Any]) -> str:
    """Decide the outcome from the three observations: anonymous, claimed, and control."""
    obs = record.get("observations", [])
    if len(obs) != 3:
        return "INCONCLUSIVE"
    anon, claim, control = obs
    if any(o.get("error") or o.get("status", 0) <= 0 for o in obs):
        return "INCONCLUSIVE"
    if anon.get("principal") is not None or control.get("principal") is not None:
        # A principal shown without a claim, or for a nonexistent claim, means the marker is not specific.
        return "INCONCLUSIVE"
    if control.get("status") != anon.get("status") or control.get("body_length") != anon.get("body_length"):
        return "INCONCLUSIVE"  # the nonexistent claim already changed the response; the difference is not identity
    if claim.get("principal") == CLAIMED_PRINCIPAL:
        return "VERIFIED"
    if claim.get("status") == 200 and claim.get("body_length") != anon.get("body_length"):
        return "LIKELY"  # differs from anonymous and the control, but no principal marker was rendered
    return "TESTED_CLEAN"


async def execute_identity_probes(ctx) -> None:
    if ctx.stopped:
        return
    target = _target(ctx)
    if target is None:
        return
    reason = _gate_error(ctx)
    planned = PlannedTest("test-" + uuid.uuid4().hex[:12], "", IDENTITY_TEST, target, "GET", 3,
                          "CONTROLLED_READ_ONLY", True, "BLOCKED" if reason else "PLANNED",
                          methodology=build_test_methodology(IDENTITY_TEST, target))
    ctx.test_plan.append(planned)
    if reason:
        return
    record: Dict[str, Any] = {"test_id": planned.test_id, "type": IDENTITY_TEST, "status": "INCOMPLETE",
                              "endpoint": target, "claimed_principal": CLAIMED_PRINCIPAL,
                              "methodology_id": planned.methodology.get("methodology_id", ""),
                              "started_at": time.time(), "observations": [], "impact_proven": False}
    try:
        anon = await ctx.requester.send("GET", target, module=IDENTITY_TEST)
        record["observations"].append(_observe(anon, "anonymous-baseline", _principal(anon)))
        claim = await ctx.requester.send("GET", target, headers={IDENTITY_HEADER: CLAIMED_PRINCIPAL},
                                         module=IDENTITY_TEST)
        record["observations"].append(_observe(claim, "claimed-principal", _principal(claim)))
        control = await ctx.requester.send("GET", target,
                                           headers={IDENTITY_HEADER: "vfnobody" + secrets.token_hex(6)},
                                           module=IDENTITY_TEST)
        record["observations"].append(_observe(control, "nonexistent-principal-control", _principal(control)))
        record["status"] = "EXECUTED"
        record["reproduction_status"] = identity_result(record)
        planned.status = "EXECUTED"
    except Exception as exc:
        record["status"] = "INCOMPLETE"
        record["reason"] = f"{type(exc).__name__}: identity probe did not complete"
        planned.status = "INCOMPLETE"
    ctx.tests.append(record)


def verify_identity_checks(ctx) -> None:
    """Promote VERIFIED/LIKELY identity records to findings. Mirrors the file-check contract."""
    for record in ctx.tests:
        if record.get("type") != IDENTITY_TEST or record.get("status") != "EXECUTED":
            continue
        result = identity_result(record)
        record["reproduction_status"] = result
        if result == "VERIFIED":
            record["status"] = "VERIFIED"
        record["independent_verifier"] = ("rendered principal matched the claimed identity; anonymous baseline and "
                                          "nonexistent-principal control did not render a principal")
        record["impact_proven"] = False
        if result not in ("VERIFIED", "LIKELY"):
            continue
        verified = result == "VERIFIED"
        exchange_ids = [o.get("exchange_id") for o in record["observations"]]
        finding = Finding(
            title=("Authentication bypass: identity accepted from a client-supplied header" if verified
                   else "Identity-dependent response changed by a client-supplied header"),
            category="authentication / identity", severity="critical" if verified else "high",
            description=(f"{record['endpoint']} rendered the signed-in principal `{CLAIMED_PRINCIPAL}` when the request "
                         f"named it in the `{IDENTITY_HEADER}` header. An anonymous request and a request naming a "
                         "nonexistent principal did not. The header is trusted as identity." if verified else
                         f"{record['endpoint']} returned a different response when `{IDENTITY_HEADER}` named a principal, "
                         "and the nonexistent-principal control matched the anonymous baseline. No principal marker was "
                         "rendered, so the identity effect is not confirmed."),
            endpoint=record["endpoint"], parameter=IDENTITY_HEADER, method="GET",
            confidence=0.9 if verified else 0.6,
            status=STATUS_VERIFIED if verified else STATUS_LIKELY, state="VERIFIED" if verified else "REPRODUCED",
            evidence=[EvidenceItem(description="Anonymous, claimed-identity, and nonexistent-identity GET requests.",
                                   request_summary="Three bounded GET requests varying only the identity header",
                                   response_summary=("Claimed identity rendered; anonymous and control did not"
                                                     if verified else "Response differed from the control; no marker"),
                                   detail={"test_id": record["test_id"], "exchange_ids": exchange_ids,
                                           "principal_observed": record["observations"][1].get("principal")})],
            remediation="Derive identity only from server-verified credentials. Never accept an identity claim from a client header.",
            impact="Any caller who can set the header can act as the named principal on identity-dependent pages.",
            manual_verification="Confirm the header is not honored in production and check which principals it can name.",
            cwe="CWE-290", owasp="A07:2021-Identification and Authentication Failures")
        finding.id = "VF-" + uuid.uuid4().hex[:12]
        ctx.findings.append(finding)
        record["finding_id"] = finding.id
