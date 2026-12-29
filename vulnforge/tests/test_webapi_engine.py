"""Web/API investigation engine tests against the local synthetic lab.

Every test starts its own loopback lab on a free port. No external host is contacted.
"""
import json
import socket
from pathlib import Path

import pytest

from labs.webapi import app as lab
from vulnforge.campaign.director import CampaignDirector, Control, RequestBudget
from vulnforge.campaign.opplan import Opplan
from vulnforge.core.authorization import AuthorizationContext
from vulnforge.governance.approvals import ApprovalGate
from vulnforge.governance.audit_chain import AuditChain
from vulnforge.webapi import source_intel
from vulnforge.webapi.specialist import REQUIRED_CONFIRMED_CHECKS, make_web_specialist

LAB_APP = Path(lab.__file__)
CREDS = {
    "alice": {"username": "alice", "password": "alice-lab-pw", "user_id": 1},
    "bob": {"username": "bob", "password": "bob-lab-pw", "user_id": 2},
}
V1_USERS = "/api/v1/users/{id}/profile"
V1_ORDERS = "/api/v1/orders/{id}"
V2_USERS = "/api/v2/users/{id}/profile"
V2_INVOICES = "/api/v2/invoices/{id}"
SEEDS = [1, 2, 3, 101, 102, 201, 202]


@pytest.fixture
def lab_server():
    srv = lab.start("127.0.0.1", 0)
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


def _auth(port, **kw):
    base = dict(allowed_hosts=["127.0.0.1"], allowed_ports=[port], allowed_methods=["GET", "POST"],
                profile_name="lab", confirmed=True)
    base.update(kw)
    return AuthorizationContext(**base)


def _spec(tmp_path, port, *, start_paths=None, budget=400, source=LAB_APP, auth=None, base=None):
    evidence = tmp_path / "evidence"
    specialist, verifier = make_web_specialist(
        base_url=base or f"http://127.0.0.1:{port}", authorization=auth or _auth(port), creds=CREDS,
        seed_ids=SEEDS, evidence_dir=evidence, source_path=source,
        start_paths=start_paths, request_budget=budget)
    return specialist, verifier, evidence


def _run_director(tmp_path, specialist, verifier, *, approve=True, port=0):
    chain = AuditChain(tmp_path / "audit.jsonl", "eng-web-1")
    gate = ApprovalGate(chain)
    plan = Opplan("eng-web-1")
    plan.commit([{"id": "web-1", "title": "BOLA investigation from v1 users profile",
                  "action_class": "web_probe", "depends_on": []}], expected_revision=0)
    d = CampaignDirector(plan=plan, chain=chain, gate=gate, control=Control(chain),
                         budget=RequestBudget(5), target=f"http://127.0.0.1:{port}")
    d.register("web_probe", "web-specialist", specialist, verifier)
    approvals = {}
    if approve:
        req = gate.request("web_probe", f"http://127.0.0.1:{port}", requested_by="director", requested_kind="system")
        gate.decide(req.request_id, decided_by="operator", decided_kind="human", approve=True)
        approvals = {"web-1": req.request_id}
    rep = d.run(approvals=approvals)
    return rep, plan, chain


def _summary(evidence):
    return json.loads((evidence / "investigation-summary.json").read_text(encoding="utf-8"))


# ------------------------------------------------------------- lab and scope
def test_lab_refuses_non_loopback_bind():
    with pytest.raises(ValueError, match="loopback"):
        lab.start("0.0.0.0", 0)


def test_scope_refuses_host_outside_allowlist(lab_server):
    """Unauthorized scope rejection: a request to a non-allowed host is denied by the Requester."""
    import asyncio
    from vulnforge.http.client import Requester
    from vulnforge.core.profiles import get_profile

    port = lab_server.server_port
    auth = _auth(port)
    async def run():
        req = Requester(auth, get_profile("lab"))
        try:
            return await req.send("GET", f"http://127.0.0.2:{port}/health", module="test")
        finally:
            await req.close()
    ex = asyncio.run(run())
    assert ex.status == 0 and ex.error.startswith("scope-denied")


def test_state_changing_methods_need_lab_mode(lab_server):
    """Existing control: POST is refused outside the lab/controlled profiles."""
    with pytest.raises(ValueError, match="state-changing"):
        AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_methods=["GET", "POST"],
                             profile_name="standard", confirmed=True)


def test_emergency_stop_before_run_is_inconclusive_and_sends_nothing(lab_server, tmp_path):
    port = lab_server.server_port
    auth = _auth(port)
    auth.stop("operator stop")
    spec, ver, evidence = _spec(tmp_path, port, auth=auth)
    res = spec(None, {})
    assert res.outcome == "inconclusive"
    assert not evidence.exists()


def test_budget_exhaustion_stops_investigation(lab_server, tmp_path):
    port = lab_server.server_port
    spec, ver, _ = _spec(tmp_path, port, budget=4)
    res = spec(None, {})
    assert res.outcome == "inconclusive" and "budget" in res.summary


def test_unavailable_service_is_inconclusive_not_a_crash(tmp_path):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    closed_port = s.getsockname()[1]
    s.close()
    spec, ver, _ = _spec(tmp_path, closed_port, auth=_auth(closed_port))
    res = spec(None, {})
    assert res.outcome == "inconclusive"


# ----------------------------------------------------------- investigation
def test_bola_is_confirmed_on_v1_user_profile(lab_server, tmp_path):
    port = lab_server.server_port
    spec, ver, evidence = _spec(tmp_path, port, start_paths=[V1_USERS])
    res = spec(None, {})
    assert res.outcome == "finding"
    s = _summary(evidence)
    confirmed = [f for f in s["findings"] if f["endpoint"] == V1_USERS and f["classification"] == "Confirmed"]
    assert {(f["owner"], f["attacker"], f["object_id"]) for f in confirmed} == {("alice", "bob", 1), ("bob", "alice", 2)}


def test_every_confirmed_finding_has_all_checks_true(lab_server, tmp_path):
    port = lab_server.server_port
    spec, ver, evidence = _spec(tmp_path, port, start_paths=[V1_USERS])
    spec(None, {})
    for f in _summary(evidence)["findings"]:
        record = json.loads(Path(f["evidence_file"]).read_text(encoding="utf-8"))
        assert record["classification"] == "Confirmed"
        assert all(record["checks"][k] is True for k in REQUIRED_CONFIRMED_CHECKS)


def test_secure_v2_routes_are_rejected_not_confirmed(lab_server, tmp_path):
    """Secure negative controls: v2 routes refuse other principals; no finding is created."""
    port = lab_server.server_port
    spec, ver, evidence = _spec(tmp_path, port, start_paths=[V1_USERS])
    spec(None, {})
    s = _summary(evidence)
    assert not [f for f in s["findings"] if f["endpoint"] in (V2_USERS, V2_INVOICES)]
    rejected = {r["endpoint"] for r in s["rejected_hypotheses"] if r["probe_status"] == 403}
    assert V2_USERS in rejected and V2_INVOICES in rejected


def test_orders_weakness_is_found_through_shared_helper_follow_up(lab_server, tmp_path):
    """Discovery-driven investigation: start only at v1 users; reach v1 orders via the shared helper."""
    port = lab_server.server_port
    spec, ver, evidence = _spec(tmp_path, port, start_paths=[V1_USERS])
    spec(None, {})
    s = _summary(evidence)
    assert s["reached_via"][V1_ORDERS]["from"] == V1_USERS
    rel = [r for r in s["relationships"] if r["to"] == V1_ORDERS and r["relation"] == "shared_helper"]
    assert rel and rel[0]["helper"] == "_load_object" and rel[0]["helper_guard"] == "unguarded"
    assert [f for f in s["findings"] if f["endpoint"] == V1_ORDERS and f["classification"] == "Confirmed"]


def test_same_resource_kind_follow_up_is_recorded(lab_server, tmp_path):
    port = lab_server.server_port
    spec, ver, evidence = _spec(tmp_path, port, start_paths=[V1_USERS])
    spec(None, {})
    rels = _summary(evidence)["relationships"]
    assert any(r["from"] == V1_USERS and r["to"] == V2_USERS and r["relation"] == "same_resource_kind" for r in rels)


def test_tokens_never_appear_in_evidence(lab_server, tmp_path):
    port = lab_server.server_port
    spec, ver, evidence = _spec(tmp_path, port, start_paths=[V1_USERS])
    spec(None, {})
    text = "\n".join(p.read_text(encoding="utf-8") for p in evidence.glob("*.json"))
    assert "tok-1" not in text and "tok-2" not in text
    assert "alice-lab-pw" not in text and "bob-lab-pw" not in text


def test_evidence_records_body_hashes(lab_server, tmp_path):
    port = lab_server.server_port
    spec, ver, evidence = _spec(tmp_path, port, start_paths=[V1_USERS])
    spec(None, {})
    record = json.loads(next(p for p in sorted(evidence.glob("VF-WEB-*.json"))).read_text(encoding="utf-8"))
    assert all(len(e["body_sha256"]) == 64 for e in record["evidence"])


# ------------------------------------------------------------ source model
def test_source_model_marks_v1_unguarded_and_v2_guarded():
    model = source_intel.analyse(LAB_APP)
    assert model.guard_status("get_user_profile_v1") == "unguarded"
    assert model.guard_status("get_order_v1") == "unguarded"
    assert model.guard_status("get_user_profile_v2") == "guarded"
    assert model.guard_status("get_invoice_v2") == "guarded"


def test_source_model_finds_shared_helper():
    model = source_intel.analyse(LAB_APP)
    shared = model.shared_helpers()
    assert "_load_object" in shared
    assert set(shared["_load_object"]) >= {"get_user_profile_v1", "get_order_v1"}


def test_source_intel_refuses_dynamic_route_table(tmp_path):
    f = tmp_path / "dyn.py"
    f.write_text("ROUTES = build_routes()\n", encoding="utf-8")
    with pytest.raises(source_intel.SourceIntelError):
        source_intel.analyse(f)


def test_source_intel_refuses_unsupported_source_types(tmp_path):
    """Unsupported languages are refused. JavaScript and PHP are supported by the XSS milestone."""
    f = tmp_path / "app.rb"
    f.write_text("x", encoding="utf-8")
    with pytest.raises(source_intel.SourceIntelError):
        source_intel.analyse(f)


def test_source_intel_analyses_javascript_and_php_files(tmp_path):
    js = tmp_path / "app.js"
    js.write_text("const express = require('express');\n", encoding="utf-8")
    model = source_intel.analyse(js)
    assert model.file.endswith("app.js")
    # Parsed as JavaScript, with no Express routes: the honest note, not a refusal.
    assert model.routes == []
    assert any("no Express-style routes found" in u for u in model.unsupported)


def test_source_says_guarded_but_runtime_vulnerable_is_recorded_as_discrepancy(lab_server, tmp_path):
    """Code and runtime disagree: the engine records the discrepancy instead of forcing a conclusion."""
    text = LAB_APP.read_text(encoding="utf-8")
    old = 'def get_user_profile_v1(caller, object_id):\n    obj = _load_object("users", object_id)\n'
    new = ('def get_user_profile_v1(caller, object_id):\n    obj = _load_object("users", object_id)\n'
           '    if obj and obj["owner_id"] != caller["id"]:\n        return 403, {"error": "forbidden"}\n')
    assert text.count(old) == 1
    fake = tmp_path / "app_claims_guard.py"
    fake.write_text(text.replace(old, new), encoding="utf-8")
    port = lab_server.server_port
    spec, ver, evidence = _spec(tmp_path, port, start_paths=[V1_USERS], source=fake)
    spec(None, {})
    s = _summary(evidence)
    assert any(d["endpoint"] == V1_USERS and d["source_guard"] == "guarded" for d in s["discrepancies"])


def test_verifier_rejects_tampered_evidence(lab_server, tmp_path):
    port = lab_server.server_port
    spec, ver, evidence = _spec(tmp_path, port, start_paths=[V1_USERS])
    res = spec(None, {})
    assert ver(None, res) == "independent-verifier"
    target = next(Path(p) for p in res.evidence if "VF-WEB-" in p)
    rec = json.loads(target.read_text(encoding="utf-8"))
    rec["checks"]["control_nonexistent_404"] = False
    target.write_text(json.dumps(rec), encoding="utf-8")
    assert ver(None, res) is None


def test_verifier_rejects_missing_evidence(lab_server, tmp_path):
    port = lab_server.server_port
    spec, ver, evidence = _spec(tmp_path, port, start_paths=[V1_USERS])
    res = spec(None, {})
    Path(res.evidence[0]).unlink()
    assert ver(None, res) is None


# ----------------------------------------------------- director integration
def test_director_refuses_to_run_web_probe_without_approval(lab_server, tmp_path):
    port = lab_server.server_port
    spec, ver, evidence = _spec(tmp_path, port, start_paths=[V1_USERS])
    rep, plan, chain = _run_director(tmp_path, spec, ver, approve=False, port=port)
    assert rep.status == "awaiting_approval"
    assert plan.get("web-1").state == "pending"
    assert not evidence.exists()


def test_director_completes_web_objective_only_with_independent_verifier(lab_server, tmp_path):
    port = lab_server.server_port
    spec, ver, evidence = _spec(tmp_path, port, start_paths=[V1_USERS])
    rep, plan, chain = _run_director(tmp_path, spec, ver, approve=True, port=port)
    assert plan.get("web-1").state == "completed"
    assert plan.get("web-1").verified_by == "independent-verifier"
    assert chain.verify().ok
    actions = [r for r in chain.records() if r["action"] == "objective.completed"]
    assert actions and actions[0]["actor"] == "independent-verifier"


def test_secure_only_objective_completes_as_no_finding(lab_server, tmp_path):
    """A negative result is recorded and verified, not silently dropped."""
    port = lab_server.server_port
    spec, ver, evidence = _spec(tmp_path, port, start_paths=[V2_INVOICES])
    rep, plan, chain = _run_director(tmp_path, spec, ver, approve=True, port=port)
    assert plan.get("web-1").state == "completed"
    s = _summary(evidence)
    assert s["counts"]["Confirmed"] == 0
    assert s["rejected_hypotheses"]


def test_director_blocks_when_tampered_evidence_fails_verification(lab_server, tmp_path):
    port = lab_server.server_port
    spec, ver, evidence = _spec(tmp_path, port, start_paths=[V1_USERS])

    def tampering_spec(obj, ctx):
        res = spec(obj, ctx)
        target = next(Path(p) for p in res.evidence if "VF-WEB-" in p)
        rec = json.loads(target.read_text(encoding="utf-8"))
        rec["checks"]["attacker_200"] = False
        target.write_text(json.dumps(rec), encoding="utf-8")
        return res

    rep, plan, chain = _run_director(tmp_path, tampering_spec, ver, approve=True, port=port)
    assert plan.get("web-1").state == "blocked"
    assert plan.get("web-1").failure_reason == "not independently verified"


def test_reproducible_acceptance_demo_passes(tmp_path):
    """The acceptance runner executes the full chain and must exit 0."""
    import importlib.util
    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("run_web_acceptance", root / "scripts" / "run_web_acceptance.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    import sys
    argv, sys.argv = sys.argv, ["run_web_acceptance.py", "--out", str(tmp_path / "demo")]
    try:
        rc = mod.main()
    finally:
        sys.argv = argv
    assert rc == 0
    acceptance = json.loads((tmp_path / "demo" / "acceptance.json").read_text(encoding="utf-8"))
    assert all(v is True for v in acceptance.values())
