"""Governance and campaign foundation tests (offline, deterministic, no network).

Each test names the mandatory control it exercises.
"""
import json

import pytest

from vulnforge.campaign.director import (
    CampaignDirector, Control, RequestBudget, SpecialistResult,
)
from vulnforge.campaign.opplan import (
    Opplan, OpplanError, StaleRevisionError, TransitionError, validate_proposal,
)
from vulnforge.governance.approvals import ApprovalError, ApprovalGate
from vulnforge.governance.audit_chain import GENESIS, AuditChain

TARGET = "http://lab.invalid/app"          # documentation TLD; never contacted
ENG = "eng-test-1"


def _chain(tmp_path, name="audit.jsonl"):
    return AuditChain(tmp_path / name, ENG)


def _plan(*objs):
    plan = Opplan(ENG)
    plan.commit(list(objs), expected_revision=0)
    return plan


def _obj(oid, action="web_probe", deps=()):
    return {"id": oid, "title": f"title {oid}", "action_class": action, "depends_on": list(deps)}


def _director(tmp_path, plan, budget=10, approvals=None):
    chain = _chain(tmp_path)
    gate = ApprovalGate(chain)
    control = Control(chain)
    d = CampaignDirector(plan=plan, chain=chain, gate=gate, control=control,
                         budget=RequestBudget(budget), target=TARGET)
    return d, chain, gate, control


def _ok_specialist(name_outcome="no-finding"):
    def run(obj, ctx):
        return SpecialistResult(outcome=name_outcome, evidence=[f"ev/{obj.id}.json"], summary="ok")
    return run


def _verifier_by(name):
    return lambda obj, res: name


# ------------------------------------------------------------ audit chain
def test_audit_chain_appends_and_verifies(tmp_path):
    c = _chain(tmp_path)
    c.append("director", "start", {"a": 1})
    c.append("specialist", "step", {"b": 2})
    v = c.verify()
    assert v.ok and v.records == 2 and v.head == c.head() != GENESIS


def test_audit_chain_detects_edited_record(tmp_path):
    """Evidence integrity: changing one stored byte breaks verification."""
    c = _chain(tmp_path)
    c.append("director", "start", {"n": 1})
    c.append("director", "step", {"n": 2})
    lines = c.path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    rec["detail"]["n"] = 999
    lines[0] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    c.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    v = c.verify()
    assert not v.ok and v.bad_seq == 1


def test_audit_chain_detects_deleted_middle_record(tmp_path):
    c = _chain(tmp_path)
    for i in range(3):
        c.append("director", "step", {"i": i})
    lines = c.path.read_text(encoding="utf-8").splitlines()
    c.path.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
    assert not c.verify().ok


def test_audit_chain_rejects_foreign_engagement_record(tmp_path):
    """Per-engagement isolation: a record from another engagement is refused."""
    other = AuditChain(tmp_path / "audit.jsonl", "eng-other")
    other.append("director", "start", {})
    assert not AuditChain(tmp_path / "audit.jsonl", ENG).verify().ok


def test_audit_chain_redacts_secret_values(tmp_path):
    c = _chain(tmp_path)
    rec = c.append("requester", "http", {"authorization": "Bearer abc", "api_key": "k", "path": "/x"})
    assert rec["detail"]["authorization"] == "[REDACTED]"
    assert rec["detail"]["api_key"] == "[REDACTED]"
    assert rec["detail"]["path"] == "/x"
    assert "Bearer abc" not in (tmp_path / "audit.jsonl").read_text(encoding="utf-8")


# -------------------------------------------------------------- approvals
def test_agent_cannot_approve_its_own_action(tmp_path):
    """The LLM/agent cannot approve: only kind=human decides."""
    gate = ApprovalGate(_chain(tmp_path))
    req = gate.request("exploit_validate", TARGET, requested_by="web-specialist", requested_kind="agent")
    with pytest.raises(ApprovalError, match="only a human"):
        gate.decide(req.request_id, decided_by="web-specialist", decided_kind="agent", approve=True)
    with pytest.raises(ApprovalError, match="only a human"):
        gate.decide(req.request_id, decided_by="model-router", decided_kind="model", approve=True)
    assert gate.status(req.request_id) == "pending"


def test_requester_cannot_approve_own_request_even_as_human(tmp_path):
    gate = ApprovalGate(_chain(tmp_path))
    req = gate.request("exploit_validate", TARGET, requested_by="operator-1", requested_kind="human")
    with pytest.raises(ApprovalError, match="own request"):
        gate.decide(req.request_id, decided_by="operator-1", decided_kind="human", approve=True)


def test_approval_is_bound_to_target_and_single_use(tmp_path):
    """Unauthorized target and replay are refused."""
    gate = ApprovalGate(_chain(tmp_path))
    req = gate.request("exploit_validate", TARGET, requested_by="web-specialist", requested_kind="agent")
    gate.decide(req.request_id, decided_by="alice", decided_kind="human", approve=True)
    with pytest.raises(ApprovalError, match="does not cover"):
        gate.consume(req.request_id, action_class="exploit_validate", target="http://other.invalid", actor="x")
    gate.consume(req.request_id, action_class="exploit_validate", target=TARGET, actor="x")
    with pytest.raises(ApprovalError, match="consumed"):
        gate.consume(req.request_id, action_class="exploit_validate", target=TARGET, actor="x")


def test_approval_decisions_are_audited(tmp_path):
    chain = _chain(tmp_path)
    gate = ApprovalGate(chain)
    req = gate.request("exploit_validate", TARGET, requested_by="web-specialist", requested_kind="agent")
    with pytest.raises(ApprovalError):
        gate.decide(req.request_id, decided_by="web-specialist", decided_kind="agent", approve=True)
    actions = [r["action"] for r in chain.records()]
    assert "approval.requested" in actions and "approval.refused" in actions


# ----------------------------------------------------------------- opplan
def test_invalid_model_proposals_are_rejected():
    """Invalid LLM output: unknown action, unknown field, cycle, missing dep, duplicate id."""
    bad = [
        [_obj("a", action="run_shell")],
        [dict(_obj("a"), exploit_payload="x")],
        [_obj("a", deps=["b"]), _obj("b", deps=["a"])],
        [_obj("a", deps=["missing"])],
        [_obj("a"), _obj("a")],
        [_obj("a", deps=["a"])],
        "not a list",
    ]
    for proposal in bad:
        with pytest.raises(OpplanError):
            validate_proposal(proposal)


def test_stale_revision_is_rejected():
    plan = _plan(_obj("a"))
    with pytest.raises(StaleRevisionError):
        plan.commit([_obj("a"), _obj("b")], expected_revision=0)
    assert plan.revision == 1


def test_frozen_objective_cannot_be_rewritten_or_dropped():
    plan = _plan(_obj("a"), _obj("b", deps=["a"]))
    plan.start("a", executor="x")
    plan.complete("a", evidence=["ev/a"], verifier="y")
    with pytest.raises(OpplanError):
        plan.commit([_obj("a", action="report"), _obj("b", deps=["a"])], expected_revision=plan.revision)
    with pytest.raises(OpplanError):
        plan.commit([_obj("b", deps=["a"])], expected_revision=plan.revision)


def test_completion_requires_evidence_and_independent_verifier():
    plan = _plan(_obj("a"))
    plan.start("a", executor="spec")
    with pytest.raises(TransitionError, match="evidence"):
        plan.complete("a", evidence=[], verifier="ver")
    with pytest.raises(TransitionError, match="other than its executor"):
        plan.complete("a", evidence=["ev/a"], verifier="spec")
    plan.complete("a", evidence=["ev/a"], verifier="ver")
    assert plan.get("a").state == "completed"


def test_dependent_objective_waits_for_prerequisite():
    plan = _plan(_obj("a"), _obj("b", deps=["a"]))
    assert [o.id for o in plan.ready()] == ["a"]


# --------------------------------------------------------------- director
def test_director_completes_verified_objectives_in_dependency_order(tmp_path):
    plan = _plan(_obj("a", action="observe"), _obj("b", action="parse_local", deps=["a"]))
    d, chain, _, _ = _director(tmp_path, plan)
    d.register("observe", "recon", _ok_specialist(), _verifier_by("verifier"))
    d.register("parse_local", "parser", _ok_specialist(), _verifier_by("verifier"))
    rep = d.run()
    assert rep.status == "idle"
    assert plan.get("a").state == "completed" and plan.get("b").state == "completed"
    assert chain.verify().ok


def test_unverified_or_self_verified_result_does_not_complete(tmp_path):
    """Unverified results cannot become completed objectives."""
    plan = _plan(_obj("a", action="observe"))
    d, _, _, _ = _director(tmp_path, plan)
    d.register("observe", "recon", _ok_specialist("finding"), _verifier_by("recon"))  # self-verify
    d.run()
    assert plan.get("a").state == "blocked"
    assert plan.get("a").failure_reason == "not independently verified"


def test_finding_without_evidence_is_blocked(tmp_path):
    plan = _plan(_obj("a", action="observe"))
    d, _, _, _ = _director(tmp_path, plan)
    d.register("observe", "recon",
               lambda o, c: SpecialistResult(outcome="finding", evidence=[]), _verifier_by("v"))
    d.run()
    assert plan.get("a").state == "blocked"


def test_specialist_failure_is_contained_and_run_recovers(tmp_path):
    """Agent failure and recovery: a crashing specialist blocks only its objective."""
    plan = _plan(_obj("a", action="observe"), _obj("b", action="parse_local"))

    def crash(obj, ctx):
        raise RuntimeError("boom")

    d, chain, _, _ = _director(tmp_path, plan)
    d.register("observe", "recon", crash, _verifier_by("v"))
    d.register("parse_local", "parser", _ok_specialist(), _verifier_by("v"))
    d.run()
    assert plan.get("a").state == "blocked" and "RuntimeError" in plan.get("a").failure_reason
    assert plan.get("b").state == "completed"
    assert any(r["action"] == "objective.failed" for r in chain.records())


def test_unregistered_action_class_is_blocked(tmp_path):
    plan = _plan(_obj("a", action="hunt"))
    d, _, _, _ = _director(tmp_path, plan)
    d.run()
    assert plan.get("a").state == "blocked"


def test_duplicate_specialist_registration_is_refused(tmp_path):
    d, _, _, _ = _director(tmp_path, _plan(_obj("a")))
    d.register("web_probe", "web", _ok_specialist(), _verifier_by("v"))
    with pytest.raises(ValueError):
        d.register("web_probe", "web2", _ok_specialist(), _verifier_by("v"))


def test_consequential_action_waits_for_human_approval(tmp_path):
    plan = _plan(_obj("x", action="exploit_validate"))
    d, _, gate, _ = _director(tmp_path, plan)
    d.register("exploit_validate", "exploit", _ok_specialist("finding"), _verifier_by("verifier"))
    rep = d.run()
    assert rep.status == "awaiting_approval"
    assert plan.get("x").state == "pending"


def test_consequential_action_runs_only_with_consumed_human_approval(tmp_path):
    plan = _plan(_obj("x", action="exploit_validate"))
    d, _, gate, _ = _director(tmp_path, plan)
    d.register("exploit_validate", "exploit", _ok_specialist("finding"), _verifier_by("verifier"))
    req = gate.request("exploit_validate", TARGET, requested_by="director", requested_kind="system")
    gate.decide(req.request_id, decided_by="alice", decided_kind="human", approve=True)
    rep = d.run(approvals={"x": req.request_id})
    assert rep.status == "idle" and plan.get("x").state == "completed"


def test_approval_for_other_target_blocks_objective(tmp_path):
    plan = _plan(_obj("x", action="exploit_validate"))
    d, _, gate, _ = _director(tmp_path, plan)
    d.register("exploit_validate", "exploit", _ok_specialist("finding"), _verifier_by("verifier"))
    req = gate.request("exploit_validate", "http://elsewhere.invalid", requested_by="director", requested_kind="system")
    gate.decide(req.request_id, decided_by="alice", decided_kind="human", approve=True)
    d.run(approvals={"x": req.request_id})
    assert plan.get("x").state == "blocked"


def test_budget_exhaustion_stops_run_cleanly(tmp_path):
    plan = _plan(_obj("a", action="observe"), _obj("b", action="observe"), _obj("c", action="observe"))
    d, chain, _, _ = _director(tmp_path, plan, budget=2)
    d.register("observe", "recon", _ok_specialist(), _verifier_by("v"))
    rep = d.run()
    assert rep.status == "budget_exhausted"
    assert sum(1 for o in plan.objectives.values() if o.state == "completed") == 2
    assert any(r["action"] == "budget.exhausted" for r in chain.records())


def test_emergency_stop_halts_before_next_step(tmp_path):
    plan = _plan(_obj("a", action="observe"), _obj("b", action="observe"))
    d, chain, _, control = _director(tmp_path, plan)

    def stop_after_first(obj, ctx):
        control.emergency_stop("operator", "test stop")
        return SpecialistResult(outcome="no-finding", evidence=["ev/a"])

    d.register("observe", "recon", stop_after_first, _verifier_by("v"))
    rep = d.run()
    assert rep.status == "stopped"
    assert plan.get("b").state == "pending"
    assert any(r["action"] == "control.emergency_stop" for r in chain.records())


def test_pause_then_resume_continues_from_same_point(tmp_path):
    plan = _plan(_obj("a", action="observe"), _obj("b", action="observe"))
    d, chain, _, control = _director(tmp_path, plan)
    control.pause("operator")
    assert d.run().status == "paused"
    assert plan.get("a").state == "pending"
    control.resume("operator")
    d.register("observe", "recon", _ok_specialist(), _verifier_by("v"))
    assert d.run().status == "idle"
    assert plan.get("b").state == "completed"


def test_stopped_run_cannot_be_resumed(tmp_path):
    _, _, _, control = _director(tmp_path, _plan(_obj("a")))
    control.emergency_stop("operator", "halt")
    with pytest.raises(RuntimeError):
        control.resume("operator")


def test_offline_core_does_not_need_any_llm(tmp_path):
    """Core works with no model: plan, director, approvals and chain use no provider."""
    plan = _plan(_obj("a", action="observe"))
    d, chain, _, _ = _director(tmp_path, plan)
    d.register("observe", "recon", _ok_specialist(), _verifier_by("v"))
    assert d.run().status == "idle"
    assert chain.verify().ok
