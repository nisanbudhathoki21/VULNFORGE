"""Batch 9: assessment service lifecycle, approval gate, restart recovery, and dashboard routes.

Runs use the loopback lab servers only. Waits poll real state with a deadline; they never assume timing.
"""
import sqlite3
import threading
import time

import pytest
from fastapi.testclient import TestClient

from labs.runtime import create_server
from vulnforge.agent import api as agent_api
from vulnforge.agent.loop import AssessmentStopped
from vulnforge.agent.memory import AssessmentMemory
from vulnforge.agent.service import (AWAITING_APPROVAL, COMPLETED, INTERRUPTED, STOPPED, AssessmentManager,
                                     ServiceError, _Control, approval_phrase, parse_target)


@pytest.fixture
def lab():
    servers = []

    def start(patched=False, level="high"):
        server = create_server(level, port=0, patched=patched)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}/"
    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def _wait(manager, assessment_id, states, timeout=240):
    deadline = time.time() + timeout
    while time.time() < deadline:
        status = manager.get(assessment_id)["assessment"]["status"]
        if status in states:
            return status
        time.sleep(0.2)
    raise AssertionError(f"timed out; last status {status}")


@pytest.fixture
def manager(tmp_path):
    return AssessmentManager(str(tmp_path / "agent"), scan_db_path=str(tmp_path / "scans.db"))


def test_create_requires_explicit_authorization(manager, lab):
    with pytest.raises(ServiceError, match="authorized"):
        manager.create(target=lab(), safety_mode="lab", authorized=False)


def test_target_rules_reject_credentials_and_remote_lab_targets():
    with pytest.raises(ServiceError):
        parse_target("http://user:pw@127.0.0.1:9/", "lab")
    with pytest.raises(ServiceError):
        parse_target("ftp://127.0.0.1/", "lab")
    with pytest.raises(ServiceError, match="loopback"):
        parse_target("http://203.0.113.9/", "lab")
    assert parse_target("http://127.0.0.1:8080/x", "safe-active")["port"] == 8080


def test_unknown_or_malicious_identifiers_are_not_resolved(manager):
    for bad in ["../../etc/passwd", "asm-../x", "asm-zzzzzzzzzzzz"]:
        with pytest.raises(ServiceError) as exc:
            manager.get(bad)
        assert exc.value.code == 404


def test_approval_gate_blocks_identity_probe_until_exact_phrase(manager, lab):
    base = lab(patched=False)
    created = manager.create(target=base, safety_mode="lab", max_rounds=2, authorized=True)
    aid = created["assessment"]["assessment_id"]
    assert "authorization" not in str(created).lower()   # the API response carries no credential fields
    assert _wait(manager, aid, {AWAITING_APPROVAL, COMPLETED}) == AWAITING_APPROVAL
    state = manager.get(aid)
    assert any(a["class_id"] == "authentication_bypass" and a["status"] == "PENDING" for a in state["approvals"])
    with pytest.raises(ServiceError) as exc:
        manager.approve(aid, "authentication_bypass", "yes please")
    assert exc.value.code == 400
    with pytest.raises(ServiceError) as exc:
        manager.approve(aid, "path_traversal", approval_phrase("path_traversal"))
    assert exc.value.code == 409
    manager.approve(aid, "authentication_bypass", approval_phrase("authentication_bypass"))
    assert manager.get(aid)["assessment"]["status"] in ("RUNNING", "COMPLETED")   # never a stale AWAITING_APPROVAL
    assert _wait(manager, aid, {COMPLETED, AWAITING_APPROVAL, STOPPED, INTERRUPTED}) == COMPLETED
    final = manager.get(aid)
    verified = {h["class_id"]: h["status"] for h in final["hypotheses"]}
    assert verified.get("authentication_bypass") == "CONFIRMED_BY_SCANNER"
    assert final["integrity_ok"] is True
    # Hypotheses remain proposals in the API payload, and the notice says so.
    assert "proposals" in final["notice"]
    # Every round's scanner evidence is persisted under the round's scan id, beside ordinary scans.
    from vulnforge.core.store import Store
    store = Store(manager.scan_db_path)
    scan_ids = {r["scan_id"] for r in final["rounds"]}
    assert scan_ids and all(store.get_scan(sid) is not None for sid in scan_ids)
    assert store.get_scan(aid + "-r2") is not None


def test_stop_and_pause_are_refused_when_not_applicable(manager, lab):
    base = lab(patched=True)
    aid = manager.create(target=base, safety_mode="lab", max_rounds=1, authorized=True)["assessment"]["assessment_id"]
    _wait(manager, aid, {COMPLETED, AWAITING_APPROVAL})
    with pytest.raises(ServiceError) as exc:
        manager.stop(aid)
    assert exc.value.code == 409
    with pytest.raises(ServiceError) as exc:
        manager.resume(aid)
    assert exc.value.code == 409


def test_control_pause_blocks_then_resume_releases_and_stop_raises():
    control = _Control()
    control.pause()
    released = threading.Event()

    def worker():
        control.checkpoint("before-round-2")
        released.set()

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    assert not released.wait(0.5)            # paused: the checkpoint blocks
    control.resume()
    assert released.wait(5)                  # resumed: the checkpoint returns
    control.stop()
    with pytest.raises(AssessmentStopped):
        control.checkpoint("before-round-3")


def test_restart_marks_interrupted_assessments(tmp_path):
    data = tmp_path / "agent"
    data.mkdir()
    mem = AssessmentMemory(str(data / "asm-0123456789ab.db"))
    mem.new_assessment("asm-0123456789ab", "http://127.0.0.1:1/", {"safety_mode": "lab"})
    mem.set_status("asm-0123456789ab", "RUNNING")
    mem.close()
    manager = AssessmentManager(str(data))
    state = manager.get("asm-0123456789ab")
    assert state["assessment"]["status"] == INTERRUPTED
    assert "process ended" in state["assessment"]["status_note"]


def test_stored_config_has_no_secret_fields(manager, lab):
    base = lab(patched=True)
    created = manager.create(target=base, safety_mode="lab", max_rounds=1, authorized=True)
    aid = created["assessment"]["assessment_id"]
    _wait(manager, aid, {COMPLETED, AWAITING_APPROVAL})
    db = sqlite3.connect(str(manager.dir / f"{aid}.db"))
    blob = db.execute("SELECT config_json FROM assessments").fetchone()[0].lower()
    db.close()
    for word in ("token", "password", "authorization", "cookie", "header"):
        assert word not in blob


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_api, "_MANAGER", AssessmentManager(str(tmp_path / "api-agent"),
                                                                 scan_db_path=str(tmp_path / "api-scans.db")))
    from vulnforge.dashboard import app
    return TestClient(app, base_url="http://127.0.0.1")


def test_routes_validate_authorization_and_map_errors(client):
    r = client.post("/api/vf/agent/assessments", json={"target_url": "http://127.0.0.1:9/", "authorized": False})
    assert r.status_code == 400
    r = client.get("/api/vf/agent/assessments/asm-000000000000")
    assert r.status_code == 404
    r = client.get("/api/vf/agent/assessments/..%2F..%2Fetc")
    assert r.status_code == 404
    r = client.post("/api/vf/agent/assessments", json={"target_url": "http://127.0.0.1:9/", "authorized": True,
                                                        "max_rounds": 9})
    assert r.status_code == 422


def test_routes_return_no_credentials_and_separate_hypotheses(client, lab):
    base = lab(patched=True)
    r = client.post("/api/vf/agent/assessments", json={"target_url": base, "safety_mode": "lab",
                                                       "max_rounds": 1, "authorized": True})
    assert r.status_code == 200, r.text
    aid = r.json()["assessment"]["assessment_id"]
    deadline = time.time() + 240
    while time.time() < deadline:
        body = client.get(f"/api/vf/agent/assessments/{aid}").json()
        if body["assessment"]["status"] in (COMPLETED, AWAITING_APPROVAL):
            break
        time.sleep(0.2)
    text = r.text + str(body).lower()
    for word in ("bearer", "authorization:", "cookie", "password"):
        assert word not in text
    hyp = client.get(f"/api/vf/agent/assessments/{aid}/hypotheses").json()
    assert "proposals" in hyp["notice"]
    hist = client.get(f"/api/vf/agent/assessments/{aid}/history").json()
    assert isinstance(hist["reasoning_summary"], list)
    assert client.get("/api/vf/agent/assessments").status_code == 200


def test_reasoning_summary_reports_executed_classes_not_later_skips():
    from vulnforge.agent.service import reasoning_summary
    hist = {
        "rounds": [
            {"round_no": 1, "kind": "observe", "classes": "[]", "finished_at": 1.0},
            {"round_no": 2, "kind": "verify", "classes": '["sqli", "xss"]', "finished_at": 2.0},
        ],
        "decisions": [
            {"round_no": 2, "class_id": "sqli", "decision": "RUN", "reason": "evidence"},
            {"round_no": 2, "class_id": "xss", "decision": "RUN", "reason": "evidence"},
            {"round_no": 3, "class_id": "sqli", "decision": "SKIP", "reason": "Already executed in an earlier round."},
            {"round_no": 3, "class_id": "cors", "decision": "SKIP", "reason": "No evidence-backed hypothesis."},
            {"round_no": 3, "class_id": "authentication_bypass", "decision": "NEEDS_APPROVAL", "reason": "sensitive"},
        ],
        "hypotheses": [{"status": "CONFIRMED_BY_SCANNER"}, {"status": "OPEN_UNRESOLVED"}],
    }
    lines = reasoning_summary(hist)
    assert "Verification ran for: sqli, xss." in lines
    assert "Human approval was required before running: authentication_bypass." in lines
    joined = " ".join(lines)
    assert "sqli (" not in joined            # executed classes are never reported as not run
    assert "cors" not in joined              # no-evidence skips are omitted from the operator list
