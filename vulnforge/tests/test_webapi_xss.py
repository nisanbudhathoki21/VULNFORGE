"""Reflected-XSS investigation: ground truth, negative controls, failure modes, Director integration.

Runs the Python lab (and the Node lab when Node.js is present) through the governed Requester and
the Chromium execution validator. Browser-dependent tests use the optional-component policy.
"""
import json
import shutil
from pathlib import Path

import pytest

from vulnforge.campaign.director import CampaignDirector, Control, RequestBudget
from vulnforge.campaign.opplan import Opplan
from vulnforge.core.authorization import AuthorizationContext
from vulnforge.governance.approvals import ApprovalGate
from vulnforge.governance.audit_chain import AuditChain
from vulnforge.tests._optional import unavailable
from vulnforge.webapi import browser as browser_mod
from vulnforge.webapi import xss as xss_mod
from vulnforge.webapi import xss_suite
from vulnforge.webapi.browser import BrowserUnavailable, ExecutionValidator
from vulnforge.webapi.engine import InvestigationError
from vulnforge.webapi.report import render_xss_markdown

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session", autouse=False)
def browser_ready():
    try:
        with ExecutionValidator():
            pass
    except BrowserUnavailable as exc:
        unavailable(f"chromium not available for XSS validation ({exc})")


@pytest.fixture(scope="module")
def py_suite(tmp_path_factory, browser_ready):
    out = tmp_path_factory.mktemp("xss-python")
    return xss_suite.investigate_lab("python", out, budget=3000), out


def _by(summary, endpoint, param):
    return next(r for r in summary["results"] if r["endpoint"] == endpoint and r["parameter"] == param)


# ------------------------------------------------------------ ground truth
def test_python_lab_matches_ground_truth_exactly(py_suite):
    result, _ = py_suite
    a = result["accuracy"]
    assert a["tested"] == a["entries"] == 27
    assert (a["tp"], a["fp"], a["fn"], a["inconclusive"]) == (21, 0, 0, 0)
    assert a["precision"] == 1.0 and a["recall"] == 1.0
    assert a["confirmed_strict_precision"] == 1.0
    assert a["reproduction_rate"] == 1.0
    assert a["root_causes"]["exact"] == a["root_causes"]["expected"] == 16


def test_node_lab_matches_ground_truth_when_node_is_present(tmp_path, browser_ready):
    if shutil.which("node") is None:
        unavailable("node.js is not installed (needed for the Node lab)")
    result = xss_suite.investigate_lab("node", tmp_path, budget=3000)
    a = result["accuracy"]
    assert a["fp"] == 0 and a["fn"] == 0 and a["inconclusive"] == 0
    assert a["root_causes"]["exact"] == a["root_causes"]["expected"]


# ------------------------------------------------------------ negative controls
@pytest.mark.parametrize("endpoint,param,reason_part", [
    ("/api/v1/echo", "q", "no candidate executed"),        # ordinary text reflection, partly encoded
    ("/api/v1/encoded", "q", "no candidate executed"),     # html.escape before output
    ("/api/v1/strong", "q", "no candidate executed"),      # quotes and angle brackets removed
    ("/api/v1/json-embed", "q", "no candidate executed"),  # inside a non-executed JSON data block
    ("/api/v1/plain", "q", "text/plain"),                  # reflected, but never rendered as HTML
    ("/api/v1/json-api", "q", "application/json"),
])
def test_secure_and_non_executable_reflections_are_rejected(py_suite, endpoint, param, reason_part):
    result, _ = py_suite
    r = _by(result["summary"], endpoint, param)
    assert r["classification"] == "Rejected"
    assert reason_part in r["reason"]


def test_reflection_without_execution_is_never_confirmed(py_suite):
    result, _ = py_suite
    echo = _by(result["summary"], "/api/v1/echo", "q")
    assert echo["reflections"] >= 1 and echo["classification"] != "Confirmed"


def test_sanitizer_that_misses_an_event_vector_is_bypassed(py_suite):
    result, out = py_suite
    f = next(x for x in result["summary"]["findings"] if x["endpoint"] == "/api/v1/word-filter")
    assert f["classification"] == "Confirmed"
    assert f["winner"]["template"] == "<details/open/ontoggle=F>"
    assert f["candidates"][0]["outcome"] == "inert"


def test_csp_that_blocks_execution_is_mitigated_not_confirmed(py_suite):
    result, _ = py_suite
    f = next(x for x in result["summary"]["findings"] if x["endpoint"] == "/api/v1/csp")
    assert f["classification"] == "Mitigated"
    blocked = [c for c in f["candidates"] if c["outcome"] == "blocked-by-csp"]
    assert blocked and all(c["what_if"]["hits"] for c in blocked)
    assert f["winner"] is None and f["body_file"] is None


def test_csp_that_permits_inline_script_is_confirmed(py_suite):
    result, _ = py_suite
    assert _by(result["summary"], "/api/v1/csp-unsafe", "q")["classification"] == "Confirmed"


def test_harness_fault_on_encoded_control_makes_result_inconclusive(tmp_path, browser_ready, monkeypatch):
    real = ExecutionValidator.probe

    def faulty(self, *, url, headers, body, status=200, ignore_csp=False, trigger=True):
        r = real(self, url=url, headers=headers, body=body, status=status, ignore_csp=ignore_csp, trigger=trigger)
        if "&lt;svg" in body and not url.startswith(browser_mod.SYNTHETIC_HOST):
            import re
            m = re.search(r"window\.__vf_hit\('(\w+)'\)", body)
            if m:
                r["hits"] = r["hits"] + [m.group(1)]
        return r

    monkeypatch.setattr(ExecutionValidator, "probe", faulty)
    result = xss_suite.investigate_lab("python", tmp_path, budget=3000, start=[("GET", "/api/v1/search", "q")])
    r = result["summary"]["results"][0]
    assert r["classification"] == "Inconclusive"
    assert "validator fault" in r["reason"]


def test_failed_replay_downgrades_confirmed_to_probable(tmp_path, browser_ready, monkeypatch):
    monkeypatch.setattr(xss_mod.XssInvestigator, "_replay", lambda self, ep, p, w: False)
    result = xss_suite.investigate_lab("python", tmp_path, budget=3000, start=[("GET", "/api/v1/search", "q")])
    r = result["summary"]["results"][0]
    assert r["classification"] == "Probable"
    assert r["replay"] == {"reproduced": False}


# ------------------------------------------------------------ investigation graph
def test_shared_rendering_helper_groups_into_one_root_cause(py_suite):
    result, _ = py_suite
    layout = next(rc for rc in result["summary"]["root_causes"] if rc["sink"] == "layout")
    eps = {i["endpoint"] for i in layout["instances"]}
    assert {"/api/v1/search", "/api/v1/profile/{name}", "/api/v1/news/{slug}", "/api/v1/sanitized"} <= eps
    assert len(layout["instances"]) == 6
    assert layout["source_file"] == "labs/xss/app.py"


def test_each_affected_route_is_verified_separately(py_suite):
    result, out = py_suite
    positives = [f for f in result["summary"]["findings"] if f["classification"] in ("Confirmed", "Mitigated")]
    assert len({f["endpoint"] + f["parameter"] for f in positives}) == len(positives)
    for f in positives:
        assert Path(f["evidence_file"]).exists()
        assert f["winner"] is None or f["winner"]["nonce"].startswith("vf")
    nonces = [f["winner"]["nonce"] for f in positives if f["winner"]]
    assert len(set(nonces)) == len(nonces)


def test_related_endpoints_were_discovered_from_the_shared_sink(py_suite):
    result, _ = py_suite
    rels = result["summary"]["relationships"]
    assert any(r["relation"] == "shared_render_sink" and r["sink"] == "layout" for r in rels)
    assert any(r["relation"] == "same_parameter" and r["name"] == "q" for r in rels)
    assert result["summary"]["reached_via"]


def test_source_flags_that_the_browser_did_not_confirm_are_recorded(py_suite):
    result, _ = py_suite
    noted = {(n["endpoint"], n["parameter"]) for n in result["summary"]["source_notes"]}
    assert {("/api/v1/echo", "q"), ("/api/v1/strong", "q"), ("/api/v1/json-embed", "q")} <= noted
    assert result["summary"]["discrepancies"] == []


def test_confirmed_findings_have_replay_saved_body_and_hash(py_suite):
    result, _ = py_suite
    for f in result["summary"]["findings"]:
        if f["classification"] != "Confirmed":
            continue
        assert f["replay"]["reproduced"] is True
        body = Path(f["body_file"]).read_text(encoding="utf-8")
        import hashlib
        assert hashlib.sha256(body.encode("utf-8")).hexdigest() == f["body_sha256"]
        assert f["winner"]["nonce"] in body
        assert any(r["seq"] in [c["seq"] for c in f["candidates"]] for r in f["requests"])


def test_accuracy_and_report_render_without_inventing_numbers(py_suite):
    result, out = py_suite
    md = render_xss_markdown(result["summary"], result["accuracy"])
    assert "Precision 1.0, recall 1.0" in md
    assert "Labels describe this lab only" in md
    assert "Confirmed | 20" in md


# ------------------------------------------------------------ governance and failure modes
def test_out_of_scope_host_is_refused_and_investigation_stops(tmp_path, browser_ready):
    proc, base = xss_suite.start_lab("python")
    port = int(base.rsplit(":", 1)[1])
    loop = xss_suite.LoopThread()
    try:
        auth = AuthorizationContext(allowed_hosts=["localhost"], allowed_ports=[port], allowed_methods=["GET"],
                                    profile_name="lab", confirmed=True)
        req = loop.run(xss_suite._requester(auth, 100))
        inv = xss_mod.XssInvestigator(base_url=base, requester=req, evidence_dir=tmp_path,
                                      source_path=xss_suite.LABS["python"]["source"], loop=loop)
        with ExecutionValidator() as v, pytest.raises(InvestigationError, match="OpenAPI"):
            inv.investigate(v)
        assert not any(e["status"] == 200 for e in inv.evidence)
    finally:
        loop.run(req.close())
        loop.close()
        proc.terminate()


def test_emergency_stop_before_run_sends_nothing(tmp_path, browser_ready):
    proc, base = xss_suite.start_lab("python")
    port = int(base.rsplit(":", 1)[1])
    loop = xss_suite.LoopThread()
    try:
        auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port], allowed_methods=["GET"],
                                    profile_name="lab", confirmed=True)
        auth.stop("operator emergency stop")
        req = loop.run(xss_suite._requester(auth, 100))
        inv = xss_mod.XssInvestigator(base_url=base, requester=req, evidence_dir=tmp_path,
                                      source_path=None, loop=loop)
        with ExecutionValidator() as v:
            summary = inv.investigate(v)
        # The stop is reported as an aborted run; no request left the harness and nothing is confirmed.
        assert summary["aborted"] and "stop" in summary["aborted"].lower()
        assert summary["counts"]["Confirmed"] == 0
        assert inv.evidence == [] or all(e["status"] == 0 for e in inv.evidence)
    finally:
        loop.run(req.close())
        loop.close()
        proc.terminate()


def test_budget_exhaustion_yields_inconclusive_never_confirmed(tmp_path, browser_ready):
    result = xss_suite.investigate_lab("python", tmp_path, budget=6, start=[("GET", "/api/v1/search", "q")])
    s = result["summary"]
    assert s["aborted"] and "budget" in s["aborted"].lower()
    assert s["counts"]["Confirmed"] == 0
    assert all(r["classification"] != "Confirmed" for r in s["results"])
    assert all(r["classification"] == "Inconclusive" for r in s["results"][-1:])


def test_browser_unavailable_is_inconclusive_for_the_director(tmp_path, monkeypatch):
    def refuse(self):
        raise BrowserUnavailable("chromium missing (simulated)")
    monkeypatch.setattr(ExecutionValidator, "__enter__", refuse)
    auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[1], allowed_methods=["GET"],
                                profile_name="lab", confirmed=True)
    spec, ver = xss_suite.make_xss_specialist(base_url="http://127.0.0.1:1", authorization=auth,
                                              evidence_dir=tmp_path, source_path=None, budget=10)
    res = spec(None, None)
    assert res.outcome == "inconclusive"
    assert ver(None, res) is None


def test_validator_selfcheck_failure_blocks_the_run(tmp_path, browser_ready, monkeypatch):
    monkeypatch.setattr(ExecutionValidator, "selfcheck", lambda self: {"ok": False, "positive_executed": False,
                                                                       "negative_executed": True, "browser": "x"})
    with pytest.raises(InvestigationError, match="self-check failed"):
        xss_suite.investigate_lab("python", tmp_path, budget=3000, start=[("GET", "/api/v1/search", "q")])


def test_director_requires_approval_and_the_independent_verifier(tmp_path, browser_ready):
    proc, base = xss_suite.start_lab("python")
    port = int(base.rsplit(":", 1)[1])
    try:
        auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port], allowed_methods=["GET", "POST"],
                                    profile_name="lab", confirmed=True)
        spec, ver = xss_suite.make_xss_specialist(base_url=base, authorization=auth, evidence_dir=tmp_path / "ev",
                                                  source_path=xss_suite.LABS["python"]["source"], budget=3000,
                                                  start=[("GET", "/api/v1/search", "q")])
        chain = AuditChain(tmp_path / "audit.jsonl", "eng-xss-1")
        gate = ApprovalGate(chain)
        plan = Opplan("eng-xss-1")
        plan.commit([{"id": "xss-1", "title": "reflected XSS investigation of search", "action_class": "web_probe",
                      "depends_on": []}], expected_revision=0)
        d = CampaignDirector(plan=plan, chain=chain, gate=gate, control=Control(chain),
                             budget=RequestBudget(5), target=base)
        d.register("web_probe", "xss-specialist", spec, ver)
        rep = d.run(approvals={})
        assert rep.status == "awaiting_approval" and plan.get("xss-1").state == "pending"
        req = gate.request("web_probe", base, requested_by="director", requested_kind="system")
        gate.decide(req.request_id, decided_by="operator", decided_kind="human", approve=True)
        d.run(approvals={"xss-1": req.request_id})
        assert plan.get("xss-1").state == "completed"
        assert plan.get("xss-1").verified_by == "independent-verifier"
        assert chain.verify().ok
    finally:
        proc.terminate()


def test_tampered_saved_response_is_rejected_by_the_verifier(tmp_path, browser_ready):
    result = xss_suite.investigate_lab("python", tmp_path, budget=3000, start=[("GET", "/api/v1/search", "q")])
    summary_path = tmp_path / "summary.json"
    assert xss_suite.verify_summary(summary_path) == "independent-verifier"
    finding = result["summary"]["findings"][0]
    Path(finding["body_file"]).write_text("<p>benign</p>", encoding="utf-8")
    assert xss_suite.verify_summary(summary_path) is None


def test_tampered_evidence_record_claiming_extra_control_is_rejected(tmp_path, browser_ready):
    result = xss_suite.investigate_lab("python", tmp_path, budget=3000, start=[("GET", "/api/v1/search", "q")])
    f = result["summary"]["findings"][0]
    rec = json.loads(Path(f["evidence_file"]).read_text(encoding="utf-8"))
    rec["controls"]["encoded_markup_executed"] = True
    Path(f["evidence_file"]).write_text(json.dumps(rec), encoding="utf-8")
    assert xss_suite.verify_summary(tmp_path / "summary.json") is None


def test_reproducible_xss_acceptance_demo_passes(tmp_path, browser_ready):
    """The XSS acceptance runner executes both labs through the browser validator and must exit 0."""
    import importlib.util
    import sys
    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("run_xss_acceptance", root / "scripts" / "run_xss_acceptance.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    argv, sys.argv = sys.argv, ["run_xss_acceptance.py", "--out", str(tmp_path / "demo")]
    try:
        rc = mod.main()
    finally:
        sys.argv = argv
    assert rc == 0
    acceptance = json.loads((tmp_path / "demo" / "acceptance.json").read_text(encoding="utf-8"))
    assert acceptance["checks"] and all(v is True for v in acceptance["checks"].values())
