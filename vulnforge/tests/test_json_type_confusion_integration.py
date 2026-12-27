"""JSON type-confusion check through the NORMAL scan path (run_scan, the store, the dashboard route, and the CLI).

A standalone runner test does not satisfy these requirements. Each scenario below runs the orchestrator, and the
POST counts are read from the scan's own exchange log (module "json-type-confusion").
"""
from __future__ import annotations

import dataclasses
import json
import os
import socket
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from labs.research_fixture import create_research_server
from vulnforge.core.authorization import AuthorizationContext
from vulnforge.core.models import STATUS_CANDIDATE, STATUS_LIKELY, STATUS_VERIFIED
from vulnforge.core.profiles import PROFILES
from vulnforge.core.store import Store
from vulnforge.engine.orchestrator import ScanConfig, run_scan
from vulnforge.engine.vulnerability_registry import VULNERABILITY_CLASSES, build_vulnerability_matrix
from vulnforge.research import runner as R
from vulnforge.research.json_candidates import Candidate, discover

REPO = Path(__file__).resolve().parents[2]
TEST_TYPE = "json-type-confusion"
COST_PER_CANDIDATE = 4   # default plan: baseline and control once (shared), then one probe per payload (2 payloads); no repeat without authorization
COST_PER_CANDIDATE_AUTHORIZED = 6   # the same candidate with repeat_state_changing: each 5xx payload adds one repeat


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _spec(port, *, field="id", baseline=7, method="POST", content_type="application/json", path="/api/item",
          repeat=False):
    """repeat=True is the operator's explicit authorization to re-send the state-changing POST (needed for REPRODUCIBLE)."""
    spec = {"url": f"http://127.0.0.1:{port}{path}", "method": method, "field": field,
            "baseline": baseline, "content_type": content_type}
    if repeat:
        spec["repeat_state_changing"] = True
    return spec


def _scan(port, *, auth_data, mode_path="/", test_profile="high", profile_name="lab", active=True,
          methods=("GET", "HEAD", "OPTIONS", "POST"), extra_ports=(), budget=300):
    authorization = AuthorizationContext(
        allowed_hosts=["127.0.0.1"], allowed_ports=[port, *extra_ports], allowed_methods=list(methods),
        profile_name=profile_name, allow_private=True, confirmed=True)
    config = ScanConfig(
        target=f"http://127.0.0.1:{port}{mode_path}", profile_name=profile_name, allowed_hosts=["127.0.0.1"],
        allowed_ports=[port, *extra_ports], allow_private=True, authorization_confirmed=True,
        active_requested=active, test_profile=test_profile, test_profile_explicit=True,
        request_rate=50, request_budget=budget, request_timeout=3, auth_data=auth_data)
    return run_scan(config, authorization)


@pytest.fixture
def lab():
    """Start the research fixture in the requested mode; yields a factory."""
    servers = []

    def start(mode):
        server = create_research_server(mode)
        servers.append(server)
        return server.server_address[1]

    yield start
    for server in servers:
        server.shutdown()


def _json_tests(ctx):
    return [t for t in ctx.tests if t.get("type") == TEST_TYPE]


def _record_for(ctx, host_port_fragment):
    """The record for an explicit spec (the discovered form on the same page is a separate record)."""
    matches = [t for t in _json_tests(ctx) if host_port_fragment in str(t.get("endpoint", ""))]
    assert len(matches) == 1, [t.get("endpoint") for t in _json_tests(ctx)]
    return matches[0]


def _json_posts(ctx):
    return [e for e in ctx.requester.exchanges if e.module == TEST_TYPE and e.method == "POST"]


def _row(ctx):
    rows = [r for r in build_vulnerability_matrix(ctx, getattr(ctx.config, "test_profile", "full"))
            if r["class_id"] == "improper_input_validation"]
    assert len(rows) == 1
    return rows[0]


def _json_findings(ctx):
    return [f for f in ctx.findings if f.category == "input validation"]


def _assert_never_confirmed(ctx):
    assert all(f.status != STATUS_VERIFIED for f in ctx.findings)
    assert all(t.get("status") != "VERIFIED" and t.get("result_state") != "CONFIRMED" for t in ctx.tests)
    assert VULNERABILITY_CLASSES["improper_input_validation"]["can_confirm"] is False


# ----------------------------------------------------------------- end-to-end: result states
def test_vulnerable_fixture_is_reproducible_through_run_scan(lab):
    port = lab("vulnerable")
    result = _scan(port, auth_data={"json_tests": [_spec(port, repeat=True)]})
    ctx = result.context
    tests = _json_tests(ctx)
    assert len(tests) == 1
    t = tests[0]
    assert t["status"] == "EXECUTED" and t["result"] == "REPRODUCIBLE" and t["result_state"] == "REPRODUCIBLE"
    assert [r["result"] for r in t["payload_runs"]] == ["REPRODUCIBLE_UNHANDLED_INPUT"] * 2
    # Differential view (descriptive only): the control is stable, and the probe differs from the control
    # in status and in JSON shape, which is the response difference that the status rule decides on.
    for run in t["payload_runs"]:
        d = run["differential"]
        assert "control_stable_with_baseline" not in d    # no stability claim is made from a different-value control
        assert d["baseline_vs_control"]["status"]["equal"] is True
        assert d["probe_vs_control"]["status"] == {"baseline": 200, "other": 500, "equal": False}
        assert d["probe_vs_control"]["normalized_body_equal"] is False
    # The scan's own exchange log proves the engine ran: baseline and control once (shared), then 2 payloads x (probe, repeat).
    assert len(_json_posts(ctx)) == COST_PER_CANDIDATE_AUTHORIZED
    assert [e.status for e in _json_posts(ctx)] == [200, 200, 500, 500, 500, 500]
    findings = _json_findings(ctx)
    assert len(findings) == 1
    assert findings[0].status == STATUS_LIKELY and findings[0].severity == "medium"
    assert findings[0].endpoint.endswith("/api/item") and findings[0].parameter == "id"
    evidence_ids = set(findings[0].evidence[0].detail["exchange_ids"])
    assert evidence_ids and evidence_ids <= {e.exchange_id for e in ctx.requester.exchanges}
    row = _row(ctx)
    assert row["status"] == "OBSERVATION_ONLY" and row["supported"] is True and row["can_confirm"] is False
    assert row["result_states"] == {"REPRODUCIBLE": 1}
    _assert_never_confirmed(ctx)


def test_patched_fixture_gives_no_signal(lab):
    port = lab("patched")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port)]}).context
    t = _json_tests(ctx)[0]
    assert t["status"] == "EXECUTED" and t["result"] == "NOT_REPRODUCED" and t["result_state"] == "EXECUTED"
    assert [o.status for o in _json_posts(ctx)] == [200, 200, 400, 400]
    assert _json_findings(ctx) == []
    assert _row(ctx)["status"] == "TESTED_CLEAN"
    _assert_never_confirmed(ctx)


def test_always_error_fixture_is_inconclusive_not_a_finding(lab):
    port = lab("always500")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port)]}).context
    t = _json_tests(ctx)[0]
    assert t["status"] == "INCOMPLETE" and t["result"] == "INCONCLUSIVE" and t["result_state"] == "INCONCLUSIVE"
    assert _json_findings(ctx) == []
    assert _row(ctx)["status"] == "INCONCLUSIVE"
    _assert_never_confirmed(ctx)


def test_single_non_repeating_5xx_is_potential_candidate_not_reproducible(lab):
    port = lab("flaky-once")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port)]}).context
    t = _json_tests(ctx)[0]
    assert t["result"] == "POTENTIAL" and t["result_state"] == "POTENTIAL"
    assert [r["result"] for r in t["payload_runs"]] == ["LIKELY_UNHANDLED_INPUT", "NOT_REPRODUCED"]
    findings = _json_findings(ctx)
    assert len(findings) == 1 and findings[0].status == STATUS_CANDIDATE and findings[0].severity == "low"
    _assert_never_confirmed(ctx)


# ----------------------------------------------------------------- store and dashboard interfaces
def test_finding_is_stored_and_served_by_the_dashboard_route(lab, tmp_path, monkeypatch):
    port = lab("vulnerable")
    result = _scan(port, auth_data={"json_tests": [_spec(port, repeat=True)]})
    db = str(tmp_path / "scans.db")
    store = Store(db)
    store.save_scan(result)
    stored = store.get_findings(result.context.scan_id)
    assert any(f["title"] == "Repeatable server error for an unexpected JSON type" for f in stored)
    monkeypatch.setenv("VULNFORGE_SCAN_DB_PATH", db)
    from fastapi.testclient import TestClient
    from vulnforge.dashboard import app
    response = TestClient(app, base_url="http://127.0.0.1").get(
        "/api/vf/findings", params={"scan_id": result.context.scan_id})
    assert response.status_code == 200
    assert "Repeatable server error for an unexpected JSON type" in response.text
    assert "VERIFIED" not in response.text


# ----------------------------------------------------------------- real CLI
def test_normal_cli_scan_invokes_the_json_check(lab, tmp_path):
    port = lab("vulnerable")
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"allowed_hosts": ["127.0.0.1"], "allowed_methods": ["GET", "HEAD", "OPTIONS", "POST"]}))
    auth = tmp_path / "auth.json"
    auth.write_text(json.dumps({"json_tests": [_spec(port, repeat=True)]}))
    out = subprocess.run(
        [sys.executable, "-m", "vulnforge", "scan", f"http://127.0.0.1:{port}/", "--lab", "--yes",
         "--scope", str(scope), "--auth", str(auth), "--db", str(tmp_path / "cli.db"),
         "--out", str(tmp_path / "out"), "--json"],
        cwd=str(REPO), capture_output=True, text=True, timeout=600)
    assert out.returncode == 0, out.stderr[-800:]
    report = json.loads(out.stdout)
    json_tests = [t for t in report["tests"] if t.get("type") == TEST_TYPE]
    assert len(json_tests) == 1 and json_tests[0]["result"] == "REPRODUCIBLE"
    assert report["statistics"]["scope_denied"] == 0
    row = [r for r in report["vulnerability_matrix"] if r["class_id"] == "improper_input_validation"][0]
    assert row["status"] == "OBSERVATION_ONLY"


# ----------------------------------------------------------------- gates, scope, consent, and skips
def test_unsupported_content_type_is_refused_without_a_request(lab):
    port = lab("vulnerable")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port, content_type="text/plain")]}).context
    skipped = [t for t in _json_tests(ctx) if t["status"] == "NOT_RUN"]
    assert skipped and "unsupported content type" in skipped[0]["reason"]
    assert _json_posts(ctx) == []


def test_missing_candidate_sends_no_json_request(lab):
    port = lab("vulnerable")
    ctx = _scan(port, auth_data={}, mode_path="/plain").context
    assert _json_tests(ctx) == []
    assert _json_posts(ctx) == []
    assert _row(ctx)["status"] == "NO_TEST_SURFACE"


def test_out_of_scope_target_is_refused_before_any_request(lab):
    port = lab("vulnerable")
    spec = {"url": "http://10.255.0.1/api/item", "method": "POST", "field": "id", "baseline": 7}
    ctx = _scan(port, auth_data={"json_tests": [spec]}).context
    t = _record_for(ctx, "10.255.0.1")
    assert t["status"] == "NOT_RUN" and "outside the authorized scope" in t["reason"]
    assert _json_posts(ctx) == []
    assert all("10.255.0.1" not in e.url for e in ctx.requester.exchanges)


def test_unselected_registry_class_sends_nothing(lab):
    port = lab("vulnerable")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port)]}, test_profile="low").context
    assert _json_tests(ctx) == []
    assert _json_posts(ctx) == []
    assert _row(ctx)["status"] == "NOT_SELECTED"


def test_active_mode_not_requested_blocks_the_methodology(lab):
    port = lab("vulnerable")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port)]}, active=False).context
    assert _json_posts(ctx) == []
    assert _row(ctx)["status"] == "SKIPPED"


def test_missing_profile_gate_blocks_the_methodology(lab, monkeypatch):
    port = lab("vulnerable")
    base = PROFILES["lab"]
    monkeypatch.setitem(PROFILES, "lab", dataclasses.replace(
        base, active_check_classes=[c for c in base.active_check_classes if c != "json_type_confusion"]))
    ctx = _scan(port, auth_data={"json_tests": [_spec(port)]}).context
    t = _json_tests(ctx)[0]
    assert t["status"] == "BLOCKED"
    assert _json_posts(ctx) == []
    assert _row(ctx)["status"] == "BLOCKED"


def test_requester_failure_is_failed_not_success(lab):
    """Every request fails at transport level (nothing listens). Contract: status FAILED (the check could not be
    executed), result_state INCONCLUSIVE, and no finding. Earlier this asserted INCOMPLETE; that conflated a failed
    execution with a response that could not support a conclusion. INCOMPLETE is kept for the latter (always-5xx)."""
    port = lab("vulnerable")
    dead = _closed_port()
    ctx = _scan(port, auth_data={"json_tests": [_spec(dead)]}, extra_ports=(dead,)).context
    t = _record_for(ctx, f":{dead}/")
    assert t["status"] == "FAILED" and t["result_state"] == "INCONCLUSIVE"
    assert _json_findings(ctx) == []


def test_duplicate_candidates_are_tested_once(lab):
    port = lab("vulnerable")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port), _spec(port)]}).context
    run = [t for t in _json_tests(ctx) if t["status"] != "NOT_RUN"]
    dup = [t for t in _json_tests(ctx) if "duplicate" in t.get("reason", "")]
    assert len(run) == 1 and len(dup) == 1
    assert len(_json_posts(ctx)) == COST_PER_CANDIDATE


def test_request_budget_exhaustion_skips_instead_of_a_partial_run(lab):
    """Unit scope on the real budget object: a partial run would leave an unfinished, misleading result."""
    sent = []
    auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[1], allowed_methods=["POST"],
                                profile_name="lab", allow_private=True, confirmed=True)
    ctx = SimpleNamespace(
        stopped=False, tests=[], test_plan=[], findings=[], authorization=auth,
        config=SimpleNamespace(profile_name="lab", active_requested=True, test_profile="high", check_classes=None,
                               auth_data={"json_tests": [{"url": "http://127.0.0.1:1/api/item", "method": "POST",
                                                          "field": "id", "baseline": 7}]}),
        requester=SimpleNamespace(budget=SimpleNamespace(max_requests=20, sent=20 - (COST_PER_CANDIDATE - 1)),
                                  exchanges=[], send=lambda *a, **k: sent.append(a)),
        parameters={}, emit=lambda *a, **k: None)
    import asyncio
    from vulnforge.engine.json_type_confusion import execute_json_type_confusion_tests
    asyncio.run(execute_json_type_confusion_tests(ctx))
    t = [x for x in ctx.tests if x.get("type") == TEST_TYPE][0]
    assert t["status"] == "NOT_RUN" and "request budget" in t["reason"] and t["result_state"] == "NOT_TESTED"
    assert sent == []


# ----------------------------------------------------------------- discovery (no network)
def _ctx_for_discovery(parameters=(), exchanges=(), auth=None):
    return SimpleNamespace(
        config=SimpleNamespace(auth_data=auth or {}),
        parameters={p.key(): p for p in parameters},
        requester=SimpleNamespace(exchanges=list(exchanges)))


def test_observed_non_numeric_example_is_never_turned_into_a_baseline():
    from vulnforge.core.models import Parameter
    param = Parameter(name="id", location="json", endpoint_url="/api/item/{int}", method="POST",
                      example="abc", request_url="http://127.0.0.1:9/api/item")
    cands, skipped = discover(_ctx_for_discovery([param]))
    assert cands == []
    assert any("no numeric example" in s["reason"] for s in skipped)


def test_recorded_json_body_is_state_changing_and_needs_consent():
    ex = SimpleNamespace(method="POST", url="http://127.0.0.1:9/api/item",
                         request_headers={"Content-Type": "application/json"},
                         request_body='{"id": 5, "name": "x"}')
    cands, skipped = discover(_ctx_for_discovery(exchanges=[ex]))
    assert cands == []
    manual = [s for s in skipped if s["state"] == "MANUAL_VERIFICATION_REQUIRED"]
    assert len(manual) == 1 and manual[0]["parameter"] == "id"
    assert any("not a number" in s["reason"] for s in skipped)   # the string field is skipped with a reason
    cands, _ = discover(_ctx_for_discovery(exchanges=[ex], auth={"json_tests": [
        {"url": "http://127.0.0.1:9/api/item", "method": "POST", "field": "id", "baseline": 5}]}))
    assert len(cands) == 1 and cands[0].consent is True and cands[0].source == "explicit-spec"


def test_explicit_spec_validation_rejects_bad_entries_with_reasons():
    from vulnforge.research.json_candidates import parse_explicit_specs
    bad = [
        {"url": "ftp://127.0.0.1/x", "method": "POST", "field": "id", "baseline": 1},
        {"url": "http://127.0.0.1/x", "method": "GET", "field": "id", "baseline": 1},
        {"url": "http://127.0.0.1/x", "method": "POST", "field": "", "baseline": 1},
        {"url": "http://127.0.0.1/x", "method": "POST", "field": "id", "baseline": "1"},
        {"url": "http://127.0.0.1/x", "method": "POST", "field": "id", "baseline": True},
    ]
    accepted, rejected = parse_explicit_specs({"json_tests": bad})
    assert accepted == [] and len(rejected) == len(bad)
    assert all(r["reason"] for r in rejected)


# ----------------------------------------------------------------- registry, documentation, and methodology
def test_registry_represents_the_methodology_under_the_existing_input_validation_class():
    row = VULNERABILITY_CLASSES["improper_input_validation"]
    assert row["registry_source"] == "core"
    assert row["implementation_status"] == "PARTIALLY_IMPLEMENTED"
    assert row["supported"] is True and row["can_confirm"] is False
    assert row["module"] == "json_type_confusion"
    from vulnforge.engine.coverage_roadmap import ROADMAP
    items = [i for i in ROADMAP if i.item_id == "improper_input_validation"]
    assert len(items) == 1 and items[0].mapped_to == "improper_input_validation"
    from vulnforge.engine.methodology import build_test_methodology
    card = build_test_methodology(TEST_TYPE, "http://127.0.0.1/x")
    assert card["methodology_id"] == "VF-METHOD-JSON-TYPE-1" and "consent" in json.dumps(card).lower()


def test_candidate_result_rules_are_conservative():
    from vulnforge.engine.json_type_confusion import _candidate_result
    assert _candidate_result([{"result": "REPRODUCIBLE_UNHANDLED_INPUT"}]) == "REPRODUCIBLE"
    assert _candidate_result([{"result": "LIKELY_UNHANDLED_INPUT"}, {"result": "NOT_REPRODUCED"}]) == "POTENTIAL"
    assert _candidate_result([{"result": "NOT_REPRODUCED"}, {"result": "NOT_REPRODUCED"}]) == "NOT_REPRODUCED"
    assert _candidate_result([{"result": "NOT_REPRODUCED"}, {"result": "INCONCLUSIVE"}]) == "INCONCLUSIVE"
    assert _candidate_result([]) == "INCONCLUSIVE"


def test_runner_repeat_distinguishes_reproducible_from_potential():
    import asyncio
    from vulnforge.research.corpus import FAMILIES
    payload = FAMILIES["json-type-confusion"][0]
    seq = iter([200, 200, 500, 500])
    async def send(method, url, headers, body):
        return {"status": next(seq), "content_type": "application/json", "body": "", "error": None}
    rec = asyncio.run(R.run_json_type_confusion(send, "http://127.0.0.1:9/api/item", "id", "7", payload, repeat=True))
    assert rec["result"] == R.RESULT_REPRODUCIBLE and len(rec["observations"]) == 4
    seq = iter([200, 200, 500, 400])
    rec = asyncio.run(R.run_json_type_confusion(send, "http://127.0.0.1:9/api/item", "id", "7", payload, repeat=True))
    assert rec["result"] == R.RESULT_LIKELY_UNHANDLED
