"""Batch 8: evidence-driven assessment agent. Planner unit tests plus runs against the loopback labs."""
import threading
from types import SimpleNamespace

import pytest

from vulnforge.core.authorization import AuthorizationContext
from vulnforge.engine.orchestrator import ScanConfig, run_scan
from vulnforge.agent import evidence as EV
from vulnforge.agent.hypotheses import Hypothesis, generate_hypotheses
from vulnforge.agent.loop import run_assessment
from vulnforge.agent.memory import AssessmentMemory
from vulnforge.agent.planner import NEEDS_APPROVAL, RUN, SKIP, SENSITIVE_CLASSES, plan
from labs.runtime import create_server


class _Auth:
    def __init__(self, allowed=True):
        self.allowed = allowed

    def check(self, url, purpose="", method="GET"):
        return (self.allowed, "ok" if self.allowed else "out of scope")


def _cfg(profile="lab", active=True, test_profile="full", auth_data=None, check_classes=None):
    return SimpleNamespace(profile_name=profile, active_requested=active, test_profile=test_profile,
                           auth_data=auth_data or {}, check_classes=check_classes)


def _h(class_id, endpoint="http://127.0.0.1:1/api/x?name=1"):
    return Hypothesis(f"hyp-{class_id}", class_id, "R-TEST", "claim", [endpoint], "low")


def _decision(items, class_id):
    return next(i for i in items if i.class_id == class_id)


# ---------------------------------------------------------------- planner: each skip has its rule

def test_passive_request_schedules_nothing_and_says_why():
    items = plan([_h("xss")], config=_cfg(active=False), authorization=_Auth())
    d = _decision(items, "xss")
    assert d.decision == SKIP and "not requested" in d.reason


def test_safe_active_blocks_controlled_only_checks_but_allows_exposure():
    hyps = [_h("path_traversal"), _h("authentication_bypass"), _h("configuration", "http://127.0.0.1:1")]
    items = plan(hyps, config=_cfg(profile="safe-active"), authorization=_Auth())
    assert _decision(items, "path_traversal").decision == SKIP
    assert _decision(items, "authentication_bypass").decision == SKIP
    assert _decision(items, "configuration").decision == RUN


def test_identity_check_needs_a_real_hypothesis_not_a_default():
    items = plan([], config=_cfg(), authorization=_Auth())
    assert all(i.decision == SKIP for i in items)
    assert all("No evidence-backed hypothesis" in i.reason for i in items)


def test_bola_requires_configured_identities():
    items = plan([_h("bola")], config=_cfg(auth_data={}), authorization=_Auth())
    assert "two-identity" in _decision(items, "bola").reason
    items = plan([_h("bola")], config=_cfg(auth_data={"identities": {"a": {}, "b": {}}}), authorization=_Auth())
    assert _decision(items, "bola").decision == RUN


def test_out_of_scope_targets_are_never_scheduled():
    items = plan([_h("xss")], config=_cfg(), authorization=_Auth(allowed=False))
    d = _decision(items, "xss")
    assert d.decision == SKIP and "authorized scope" in d.reason


def test_portfolio_narrowing_is_respected_by_the_planner():
    items = plan([_h("xss")], config=_cfg(check_classes=["sqli"]), authorization=_Auth())
    assert "portfolio" in _decision(items, "xss").reason


def test_sensitive_class_needs_approval_and_runs_only_after_grant():
    hyps = [_h("xss")]
    d = _decision(plan(hyps, config=_cfg(), authorization=_Auth(), sensitive=frozenset({"xss"})), "xss")
    assert d.decision == NEEDS_APPROVAL
    d = _decision(plan(hyps, config=_cfg(), authorization=_Auth(), sensitive=frozenset({"xss"}),
                       approvals=frozenset({"xss"})), "xss")
    assert d.decision == RUN


def test_already_run_classes_are_not_repeated_without_new_evidence():
    items = plan([_h("xss")], config=_cfg(), authorization=_Auth(), already_run=frozenset({"xss"}))
    assert _decision(items, "xss").decision == SKIP and "Already executed" in _decision(items, "xss").reason


def test_hypothesis_rules_cite_observed_evidence_only():
    snap = {"origin": "http://h", "dashboard_observed": True,
            "parameters": [{"name": "file", "endpoint": "http://h/api/f?file=a"}],
            "endpoints": [], "correlations": []}
    hyps = generate_hypotheses(snap)
    classes = {h.class_id for h in hyps}
    assert {"configuration", "authentication_bypass", "path_traversal", "xss"} <= classes
    assert "sqli" not in classes and "open_redirect" not in classes      # no such parameter was observed
    assert hyps and all(h.evidence for h in hyps)                         # every hypothesis cites evidence
    assert all(h.status == "PROPOSED" for h in hyps)


# ---------------------------------------------------------------- live labs

@pytest.fixture()
def lab():
    servers = []

    def start(patched=False, level="high"):
        server = create_server(level, port=0, patched=patched)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        port = server.server_address[1]
        return f"http://127.0.0.1:{port}", port
    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


APPROVED = frozenset({"authentication_bypass"})  # the operator approves the identity probe for these runs


def _config(base, port, active=True):
    return ScanConfig(target=base + "/", original_target=base + "/", profile_name="lab",
                      allowed_hosts=["127.0.0.1"], allowed_ports=[port], allowed_methods=["GET"],
                      allow_private=True, authorization_confirmed=True, active_requested=active,
                      test_profile="full")


def _auth(port):
    return AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port], allowed_methods=["GET"],
                                profile_name="lab", allow_private=True, confirmed=True)


def test_unpatched_lab_is_confirmed_by_the_scanner_through_agent_rounds(lab, tmp_path):
    base, port = lab()
    mem = AssessmentMemory(str(tmp_path / "mem.db"))
    res = run_assessment(_config(base, port), _auth(port), mem, assessment_id="asm-unpatched", max_rounds=3, approvals=APPROVED)
    statuses = {(h["class_id"], h["status"]) for h in res["hypotheses"]}
    assert ("path_traversal", "CONFIRMED_BY_SCANNER") in statuses
    assert ("configuration", "CONFIRMED_BY_SCANNER") in statuses
    assert ("authentication_bypass", "CONFIRMED_BY_SCANNER") in statuses
    titles = " | ".join(f["title"] for f in res["scanner_verified_findings"])
    assert "Path traversal" in titles and "Authentication bypass" in titles
    # Round 2 executed exactly the scheduled classes and planned nothing new.
    executed = [r for r in res["rounds"] if r["kind"] == "verify"]
    assert len(executed) == 1
    assert set(executed[0]["executed"]) == set(res["rounds"][0]["scheduled_for_next_round"])
    assert res["rounds"][-1]["scheduled_for_next_round"] == []
    mem.close()


def test_patched_lab_refutes_the_same_hypotheses_and_reports_no_confirmed_finding(lab, tmp_path):
    base, port = lab(patched=True)
    mem = AssessmentMemory(str(tmp_path / "mem.db"))
    res = run_assessment(_config(base, port), _auth(port), mem, assessment_id="asm-patched", max_rounds=3, approvals=APPROVED)
    by_class = {h["class_id"]: h["status"] for h in res["hypotheses"]}
    assert by_class["path_traversal"] == "REFUTED_IN_TESTED_SCOPE"
    assert by_class["authentication_bypass"] == "REFUTED_IN_TESTED_SCOPE"
    assert res["scanner_verified_findings"] == []
    mem.close()


def test_narrowed_round_runs_only_the_selected_classes(lab):
    base, port = lab()
    cfg = _config(base, port)
    import dataclasses
    cfg = dataclasses.replace(cfg, check_classes=["path_traversal"])
    ctx = run_scan(cfg, _auth(port)).context
    types = {t["type"] for t in ctx.tests}
    assert "path-traversal-validation" in types   # the selected check actually ran
    assert types <= {"path-traversal-validation"}
    assert "identity-override-probe" not in types and "exposed-file-probe" not in types
    matrix = {r["class_id"]: r["status"] for r in ctx.vulnerability_matrix}
    assert matrix["configuration"] == "NOT_SELECTED"


def test_approval_gate_stops_before_the_sensitive_round_and_resumes_after_grant(lab, tmp_path):
    base, port = lab()
    mem = AssessmentMemory(str(tmp_path / "mem.db"))
    first = run_assessment(_config(base, port), _auth(port), mem, assessment_id="asm-approval",
                           max_rounds=3, sensitive=frozenset({"path_traversal"}))
    assert first["pending_approvals"] == ["path_traversal"]
    assert "awaiting human approval" in first["stop_reason"]
    ran_first = {c for r in first["rounds"] if r["kind"] == "verify" for c in r["executed"]}
    assert "path_traversal" not in ran_first                          # the gated class never ran before approval
    assert not any(f["title"].startswith("Path traversal") for f in first["scanner_verified_findings"])
    hist = mem.history("asm-approval")
    assert any(a["class_id"] == "path_traversal" and a["status"] == "PENDING" for a in hist["approvals"])

    mem.grant_approval("asm-approval", "path_traversal", decided_by="test-operator")
    second = run_assessment(_config(base, port), _auth(port), mem, assessment_id="asm-approval",
                            max_rounds=3, sensitive=frozenset({"path_traversal"}))
    assert any(r["kind"] == "verify" and "path_traversal" in r["executed"] for r in second["rounds"])
    assert any(f["title"].startswith("Path traversal") for f in second["scanner_verified_findings"])
    mem.close()


def test_identity_probe_is_blocked_until_a_human_approves_it(lab, tmp_path):
    base, port = lab()
    assert "authentication_bypass" in SENSITIVE_CLASSES
    mem = AssessmentMemory(str(tmp_path / "mem.db"))
    res = run_assessment(_config(base, port), _auth(port), mem, assessment_id="asm-default", max_rounds=3)
    assert res["pending_approvals"] == ["authentication_bypass"]
    assert not any(f["title"].startswith("Authentication bypass") for f in res["scanner_verified_findings"])
    executed = {c for r in res["rounds"] if r["kind"] == "verify" for c in r["executed"]}
    assert "authentication_bypass" not in executed                       # the sensitive class never ran
    assert executed                                                     # other permitted classes still ran
    assert "authentication_bypass" not in mem.executed_classes("asm-default")   # persisted record agrees
    mem.close()


def test_round_limit_prevents_any_active_round(lab, tmp_path):
    base, port = lab()
    mem = AssessmentMemory(str(tmp_path / "mem.db"))
    res = run_assessment(_config(base, port), _auth(port), mem, assessment_id="asm-limit", max_rounds=1, approvals=APPROVED)
    assert "round limit" in res["stop_reason"]
    assert not any(r["kind"] == "verify" for r in res["rounds"])
    assert res["hypotheses"] and all(h["status"] in ("PROPOSED", "UNTESTED") for h in res["hypotheses"])
    mem.close()


def test_hypotheses_are_stored_separately_and_never_become_findings(lab, tmp_path):
    base, port = lab()
    mem = AssessmentMemory(str(tmp_path / "mem.db"))
    res = run_assessment(_config(base, port), _auth(port), mem, assessment_id="asm-sep", max_rounds=3, approvals=APPROVED)
    hyp_ids = {h["hypothesis_id"] for h in res["hypotheses"]}
    finding_ids = {f["id"] for f in res["scanner_verified_findings"]}
    assert not (hyp_ids & finding_ids)
    assert res["scanner_verified_findings"] and hyp_ids
    assert all(not f["id"].startswith("hyp-") for f in res["scanner_verified_findings"])
    assert all(f["status"] == "VERIFIED" for f in res["scanner_verified_findings"])
    mem.close()


def test_research_history_persists_and_reopens(lab, tmp_path):
    base, port = lab()
    path = str(tmp_path / "mem.db")
    mem = AssessmentMemory(path)
    run_assessment(_config(base, port), _auth(port), mem, assessment_id="asm-persist", max_rounds=3, approvals=APPROVED)
    mem.close()
    reopened = AssessmentMemory(path)
    hist = reopened.history("asm-persist")
    assert [r["kind"] for r in hist["rounds"]] == ["observe", "verify"]
    assert hist["decisions"] and hist["hypotheses"]
    assert {"CONFIRMED_BY_SCANNER"} & {h["status"] for h in hist["hypotheses"]}
    reopened.close()


def test_result_declares_the_reasoning_provider_and_needs_no_network_model():
    from vulnforge.agent.loop import REASONING_PROVIDER
    assert "no language model" in REASONING_PROVIDER


def test_scheduled_checks_differ_between_targets_because_the_evidence_differs(lab, tmp_path):
    """The agent is not a fixed checklist: the medium lab has no file-like parameter, so traversal is not scheduled."""
    high_base, high_port = lab(level="high")
    med_base, med_port = lab(level="medium")
    high = run_assessment(_config(high_base, high_port), _auth(high_port),
                          AssessmentMemory(str(tmp_path / "h.db")), assessment_id="asm-h", max_rounds=1)
    medium = run_assessment(_config(med_base, med_port), _auth(med_port),
                            AssessmentMemory(str(tmp_path / "m.db")), assessment_id="asm-m", max_rounds=1)
    high_sched = set(high["rounds"][0]["scheduled_for_next_round"])
    med_sched = set(medium["rounds"][0]["scheduled_for_next_round"])
    assert "path_traversal" in high_sched
    assert "path_traversal" not in med_sched
    assert high_sched != med_sched
