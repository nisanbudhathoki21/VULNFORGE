"""Controlled file-access checks (Batch 4): path traversal and exposed-file probes.

Both checks are GET-only, bounded, and gated by the profile's ``active_check_classes``
allowlist. Neither stores response bodies or secret values. Evidence keeps status,
booleans, the signature family name, and key counts.

* Path traversal (controlled modes only): a parameter named like a file reference
  is given a dot-segment escape toward /etc/passwd. A match needs the passwd
  signature in a 200 response and a nonexistent-name control that does not match.
  This is the only case that can reach VERIFIED.
* Exposed files (safe-active and above): fixed allowlist of metadata paths on the
  observed origin. ``/.git/HEAD`` with its exact signature can reach VERIFIED.
  Dotenv-shaped content is capped at LIKELY because the signature is weaker.
"""
from __future__ import annotations

import re
import secrets
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from ..core.models import EvidenceItem, Finding, PlannedTest, STATUS_LIKELY, STATUS_VERIFIED
from .methodology import build_test_methodology
from .open_redirect_verification import replace_query_value

TRAVERSAL_TEST = "path-traversal-validation"
EXPOSURE_TEST = "exposed-file-probe"
TRAVERSAL_GATE = "path_traversal_validation"
EXPOSURE_GATE = "exposed_file_probe"
FILE_PARAMETER_NAMES = frozenset({"file", "filename", "path", "name", "document", "doc", "template", "include"})
TRAVERSAL_PAYLOAD = "../" * 8 + "etc/passwd"
MAX_TRAVERSAL_SPECS = 2
EXPOSED_PATHS = ("/.git/HEAD", "/.env")
# Only the signature is compared; the body itself is never stored.
PASSWD_RE = re.compile(r"root:[^:\n]{0,32}:0:0:")
GIT_HEAD_RE = re.compile(r"\Aref: refs/[^\n]{1,200}\n?\Z")
DOTENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,40}=", re.M)


def class_selected(ctx, class_id: str) -> bool:
    """A check runs only when its registry class is in the selected portfolio (matrix and execution agree)."""
    from .vulnerability_registry import VULNERABILITY_CLASSES
    test_profile = str(getattr(ctx.config, "test_profile", "full") or "full").lower()
    return test_profile == "full" or test_profile in VULNERABILITY_CLASSES[class_id]["profiles"]


def _gate_error(ctx, gate: str, class_id: str) -> Optional[str]:
    """Return a reason string when the check may not run, else None."""
    from ..core.profiles import get_profile
    profile = get_profile(ctx.config.profile_name)
    if not class_selected(ctx, class_id):
        return f"Class `{class_id}` is outside the selected portfolio."
    if not ctx.config.active_requested:
        return "Active testing was not explicitly requested."
    if not profile.allows_active:
        return "The selected safety mode does not permit active testing."
    if gate not in profile.active_check_classes:
        return f"The `{profile.name}` safety mode does not allow the `{gate}` check."
    return None


def _traversal_specs(ctx) -> List[Dict[str, str]]:
    specs: List[Dict[str, str]] = []
    seen = set()
    for param in getattr(ctx, "parameters", {}).values():
        if getattr(param, "method", "GET").upper() != "GET" or getattr(param, "location", "") != "query":
            continue
        if str(getattr(param, "name", "")).lower() not in FILE_PARAMETER_NAMES:
            continue
        if not any(n == param.name for n, _ in parse_qsl(urlsplit(param.endpoint_url).query, keep_blank_values=True)):
            continue  # observed parameters only
        base = urlunsplit(urlsplit(param.endpoint_url)._replace(query="", fragment=""))
        if (base, param.name) in seen:
            continue
        seen.add((base, param.name))
        specs.append({"url": param.endpoint_url, "endpoint": base, "parameter": param.name})
        if len(specs) >= MAX_TRAVERSAL_SPECS:
            break
    return specs


def _origins(ctx) -> List[str]:
    origins: List[str] = []
    for page in getattr(ctx, "pages", []) or []:
        if getattr(page, "ok", False) and getattr(page, "url", ""):
            parts = urlsplit(page.url)
            origin = f"{parts.scheme}://{parts.netloc}"
            if origin not in origins:
                origins.append(origin)
        if len(origins) >= 1:  # one origin per run: the primary observed target
            break
    return origins


def _observe(exchange, signature_matched: bool, kind: str) -> Dict[str, Any]:
    return {"kind": kind, "exchange_id": exchange.exchange_id, "status": exchange.status,
            "error": exchange.error, "signature_matched": signature_matched}


# ---------------------------------------------------------------- path traversal

async def execute_traversal_tests(ctx) -> None:
    if ctx.stopped:
        return
    specs = _traversal_specs(ctx)
    if not specs:
        return
    reason = _gate_error(ctx, TRAVERSAL_GATE, "path_traversal")
    if reason is None and ctx.config.profile_name not in ("controlled-active", "lab"):
        reason = "Path traversal probes require a controlled-active or lab safety mode."
    for spec in specs:
        if ctx.stopped:
            break
        planned = PlannedTest("test-" + uuid.uuid4().hex[:12], "", TRAVERSAL_TEST, spec["endpoint"], "GET", 2,
                              "CONTROLLED_READ_ONLY", True, "BLOCKED" if reason else "PLANNED",
                              methodology=build_test_methodology(TRAVERSAL_TEST, spec["endpoint"]))
        ctx.test_plan.append(planned)
        if reason:
            continue
        record: Dict[str, Any] = {"test_id": planned.test_id, "type": TRAVERSAL_TEST, "status": "INCOMPLETE",
                                  "endpoint": spec["endpoint"], "parameter": spec["parameter"],
                                  "methodology_id": planned.methodology.get("methodology_id", ""),
                                  "started_at": time.time(), "observations": [], "impact_proven": False}
        try:
            probe_url = replace_query_value(spec["url"], spec["parameter"], TRAVERSAL_PAYLOAD)
            control_url = replace_query_value(spec["url"], spec["parameter"], "vfnope" + secrets.token_hex(6) + ".txt")
            for test_url, kind in ((probe_url, "traversal-probe"), (control_url, "nonexistent-control")):
                exchange = await ctx.requester.send("GET", test_url, module=TRAVERSAL_TEST)
                matched = bool(exchange.response_body) and exchange.status == 200 and bool(PASSWD_RE.search(exchange.response_body))
                record["observations"].append(_observe(exchange, matched, kind))
                if exchange.error or exchange.status <= 0:
                    break
            record["status"] = "EXECUTED" if len(record["observations"]) == 2 else "INCOMPLETE"
            record["reproduction_status"] = traversal_result(record)
            planned.status = record["status"]
        except Exception as exc:
            record["status"] = "INCOMPLETE"
            record["reason"] = f"{type(exc).__name__}: traversal check did not complete"
            planned.status = "INCOMPLETE"
            if type(exc).__name__ in {"ScanAborted", "CancelledError"}:
                record["finished_at"] = time.time()
                ctx.tests.append(record)
                raise
        record["finished_at"] = time.time()
        ctx.tests.append(record)
    ctx.emit("stage", "Path traversal checks executed; see test records for outcomes")


def traversal_result(record: Dict[str, Any]) -> str:
    obs = record.get("observations", [])
    if len(obs) != 2:
        return "INCONCLUSIVE"
    probe, control = obs
    if probe.get("error") or control.get("error") or probe.get("status", 0) <= 0 or control.get("status", 0) <= 0:
        return "INCONCLUSIVE"
    if control.get("signature_matched"):
        return "INCONCLUSIVE"  # the control also matched: the signature is not specific to the probe
    if probe.get("signature_matched"):
        return "VERIFIED"
    return "NOT_REPRODUCED"


# ---------------------------------------------------------------- exposed files

async def execute_exposure_probes(ctx) -> None:
    if ctx.stopped:
        return
    origins = _origins(ctx)
    if not origins:
        return
    reason = _gate_error(ctx, EXPOSURE_GATE, "configuration")
    for origin in origins:
        for path in EXPOSED_PATHS:
            if ctx.stopped:
                break
            endpoint = origin + path
            planned = PlannedTest("test-" + uuid.uuid4().hex[:12], "", EXPOSURE_TEST, endpoint, "GET", 2,
                                  "LOW_READ_ONLY", True, "BLOCKED" if reason else "PLANNED",
                                  methodology=build_test_methodology(EXPOSURE_TEST, endpoint))
            ctx.test_plan.append(planned)
            if reason:
                continue
            record: Dict[str, Any] = {"test_id": planned.test_id, "type": EXPOSURE_TEST, "status": "INCOMPLETE",
                                      "endpoint": endpoint, "parameter": "", "path": path,
                                      "methodology_id": planned.methodology.get("methodology_id", ""),
                                      "started_at": time.time(), "observations": [], "impact_proven": False}
            try:
                control_path = "/vf-nonexistent-" + secrets.token_hex(6)
                for test_url, kind in ((endpoint, "exposed-path-probe"), (origin + control_path, "nonexistent-control")):
                    exchange = await ctx.requester.send("GET", test_url, module=EXPOSURE_TEST)
                    signature, keys = _classify_exposure(exchange, path) if kind == "exposed-path-probe" else (None, 0)
                    obs = _observe(exchange, signature is not None, kind)
                    obs["signature"] = signature
                    obs["dotenv_key_lines"] = keys
                    record["observations"].append(obs)
                    if exchange.error or exchange.status <= 0:
                        break
                record["status"] = "EXECUTED" if len(record["observations"]) == 2 else "INCOMPLETE"
                record["reproduction_status"] = exposure_result(record)
                planned.status = record["status"]
            except Exception as exc:
                record["status"] = "INCOMPLETE"
                record["reason"] = f"{type(exc).__name__}: exposed-file probe did not complete"
                planned.status = "INCOMPLETE"
                if type(exc).__name__ in {"ScanAborted", "CancelledError"}:
                    record["finished_at"] = time.time()
                    ctx.tests.append(record)
                    raise
            record["finished_at"] = time.time()
            ctx.tests.append(record)


def _classify_exposure(exchange, path: str) -> Tuple[Optional[str], int]:
    """Return (signature family or None, dotenv key-line count). Never returns or stores values."""
    if exchange.status != 200 or not exchange.response_body:
        return None, 0
    body = exchange.response_body
    if path == "/.git/HEAD" and GIT_HEAD_RE.match(body):
        return "git-HEAD", 0
    if path == "/.env":
        keys = len(DOTENV_LINE_RE.findall(body))
        if keys >= 2:
            return "dotenv-key-lines", keys
    return None, 0


def exposure_result(record: Dict[str, Any]) -> str:
    obs = record.get("observations", [])
    if len(obs) != 2:
        return "INCONCLUSIVE"
    probe, control = obs
    if probe.get("error") or control.get("error") or probe.get("status", 0) <= 0 or control.get("status", 0) <= 0:
        return "INCONCLUSIVE"
    if control.get("signature") is not None:
        return "INCONCLUSIVE"
    if probe.get("signature") == "git-HEAD":
        return "VERIFIED"
    if probe.get("signature") == "dotenv-key-lines":
        return "LIKELY"
    return "NOT_REPRODUCED"


# ---------------------------------------------------------------- verification

def verify_file_checks(ctx) -> None:
    """Promote VERIFIED/LIKELY records to findings. Findings link to the test that produced them."""
    for record in ctx.tests:
        if record.get("type") not in (TRAVERSAL_TEST, EXPOSURE_TEST) or record.get("status") != "EXECUTED":
            continue
        if record["type"] == TRAVERSAL_TEST:
            result = traversal_result(record)
        else:
            result = exposure_result(record)
        record["reproduction_status"] = result
        if result == "VERIFIED":
            record["status"] = "VERIFIED"  # finalization keeps only VERIFIED findings linked to a VERIFIED test
        record["independent_verifier"] = ("passwd signature in a 200 traversal response; nonexistent-name control did not match"
                                          if record["type"] == TRAVERSAL_TEST else
                                          "exact metadata signature on a fixed path; nonexistent-path control did not match; body not stored")
        record["impact_proven"] = False
        if result not in ("VERIFIED", "LIKELY"):
            continue
        if record["type"] == TRAVERSAL_TEST:
            finding = Finding(
                title="Path traversal: system file content returned for a file parameter",
                category="injection / path traversal", severity="high",
                description=(f"The `{record['parameter']}` parameter of {record['endpoint']} returned content matching the "
                             "/etc/passwd signature for a dot-segment traversal probe, and not for a nonexistent-name control. "
                             "File content is not stored."),
                endpoint=record["endpoint"], parameter=record["parameter"], method="GET", confidence=0.9,
                status=STATUS_VERIFIED, state="VERIFIED",
                evidence=[EvidenceItem(description="Traversal probe matched the passwd signature; control did not.",
                                       request_summary="Two bounded GET requests varying only the file parameter",
                                       response_summary="Probe 200 with passwd signature; control without match",
                                       detail={"test_id": record["test_id"],
                                               "exchange_ids": [o.get("exchange_id") for o in record["observations"]]})],
                remediation="Resolve the path against a fixed base directory and reject any result outside it. Prefer identifiers over file names.",
                impact="Arbitrary readable files may be exposed. Which files are readable was not enumerated.",
                manual_verification="Confirm in an isolated copy that the path is canonicalized and contained.",
                cwe="CWE-22", owasp="A01:2021-Broken Access Control")
        else:
            is_git = any(o.get("signature") == "git-HEAD" for o in record["observations"])
            finding = Finding(
                title=("Version-control metadata exposed: /.git/HEAD is publicly readable" if is_git
                       else "Environment-style configuration file publicly readable"),
                category="security misconfiguration / exposed files", severity="medium" if is_git else "high",
                description=(f"{record['endpoint']} returned content matching a {'git HEAD' if is_git else 'dotenv'} signature, "
                             "and a nonexistent-path control did not. Body content is not stored."),
                endpoint=record["endpoint"], parameter="", method="GET", confidence=0.85 if is_git else 0.7,
                status=STATUS_VERIFIED if is_git else STATUS_LIKELY, state="VERIFIED" if is_git else "REPRODUCED",
                evidence=[EvidenceItem(description="Exact signature on a fixed metadata path; control did not match.",
                                       request_summary="Two bounded GET requests (fixed path and nonexistent path)",
                                       response_summary="Signature matched on probe; control did not match",
                                       detail={"test_id": record["test_id"],
                                               "exchange_ids": [o.get("exchange_id") for o in record["observations"]],
                                               "signature": record["observations"][0].get("signature"),
                                               "dotenv_key_lines": record["observations"][0].get("dotenv_key_lines", 0)})],
                remediation="Deny access to version-control and environment files at the web server; keep them outside the document root.",
                impact="Repository metadata or secrets may be recoverable. Secret values were not read or stored.",
                manual_verification="Confirm the file is not served in production and rotate any secrets it may contain.",
                cwe="CWE-538" if is_git else "CWE-200", owasp="A05:2021-Security Misconfiguration")
            if not is_git:
                finding.status, finding.state = STATUS_LIKELY, "REPRODUCED"
        finding.id = "VF-" + uuid.uuid4().hex[:12]
        ctx.findings.append(finding)
        record["finding_id"] = finding.id
