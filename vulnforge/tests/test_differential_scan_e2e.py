"""Differential and stability through the NORMAL scan path (run_scan, store, dashboard route, CLI).

Each fixture mode is deterministic. POST counts come from the scan's own exchange log (module json-type-confusion).
Expected values were fixed before the tests were written; they are not read back from the implementation.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from labs.research_fixture import create_research_server
from vulnforge.core.authorization import AuthorizationContext
from vulnforge.core.models import STATUS_LIKELY, STATUS_VERIFIED
from vulnforge.core.store import Store
from vulnforge.engine.orchestrator import ScanConfig, run_scan

REPO = Path(__file__).resolve().parents[2]
TYPE = "json-type-confusion"
SECRET_HEADER_VALUE = "lab-token"


def _spec(port, *, samples=None, field="id", baseline=7, repeat=False):
    spec = {"url": f"http://127.0.0.1:{port}/api/item", "method": "POST", "field": field, "baseline": baseline,
            "content_type": "application/json"}
    if repeat:
        spec["repeat_state_changing"] = True   # operator authorizes repeated POSTs (needed for REPRODUCIBLE)
    if samples is not None:
        spec["stability_samples"] = samples
        if samples > 1:
            # Repeated POSTs are state-changing repeats: the operator authorizes them explicitly. The refusal without
            # this authorization is tested separately (test_repeats_without_authorization_are_refused_before_any_post).
            spec["repeat_state_changing"] = True
    return spec


def _scan(port, *, auth_data, extra_headers=None, request_timeout=3.0, budget=300):
    authorization = AuthorizationContext(
        allowed_hosts=["127.0.0.1"], allowed_ports=[port], allowed_methods=["GET", "HEAD", "OPTIONS", "POST"],
        profile_name="lab", allow_private=True, confirmed=True)
    config = ScanConfig(
        target=f"http://127.0.0.1:{port}/", profile_name="lab", allowed_hosts=["127.0.0.1"], allowed_ports=[port],
        allow_private=True, authorization_confirmed=True, active_requested=True, test_profile="high",
        test_profile_explicit=True, request_rate=50, request_budget=budget, request_timeout=request_timeout,
        auth_data=auth_data, extra_headers=dict(extra_headers or {}))
    return run_scan(config, authorization)


@pytest.fixture
def lab():
    servers = []

    def start(mode):
        server = create_research_server(mode)
        servers.append(server)
        return server.server_address[1]

    yield start
    for server in servers:
        server.shutdown()


def _tests(ctx):
    return [t for t in ctx.tests if t.get("type") == TYPE]


def _one(ctx):
    tests = _tests(ctx)
    assert len(tests) == 1, [(t.get("status"), t.get("reason")) for t in tests]
    return tests[0]


def _posts(ctx):
    return [e for e in ctx.requester.exchanges if e.module == TYPE and e.method == "POST"]


def _findings(ctx):
    return [f for f in ctx.findings if f.category == "input validation"]


def _categories(run, key="probe_vs_control"):
    return {d["category"]: d["security_relevant"] for d in run["differential"][key]["differences"]}


def _assert_layers_clean(t):
    assert t.get("layer_violations") == []
    assert set(t["layers"]) == {"raw_observation", "fingerprint", "differential", "hypothesis", "reproduction",
                                "validated_finding", "verdict"}
    assert t["layers"]["differential"]["decision_use"] == "none"


# ------------------------------------------------------------------ vulnerable, patched, always-error
def test_vulnerable_with_three_samples_is_deterministic_and_reproducible(lab):
    port = lab("vulnerable")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port, samples=3)]}).context
    t = _one(ctx)
    assert t["status"] == "EXECUTED" and t["result"] == "REPRODUCIBLE" and t["result_state"] == "REPRODUCIBLE"
    assert t["summary"]["baseline_stability"] == "DETERMINISTIC" and t["summary"]["baseline_confidence"] == "MODERATE"
    assert t["summary"]["control_stability"] == "DETERMINISTIC"
    # 3 baseline + 3 control (shared) + 2 payloads x (probe, repeat) = 10 POSTs
    assert [e.status for e in _posts(ctx)] == [200, 200, 200, 200, 200, 200, 500, 500, 500, 500]
    assert len(_findings(ctx)) == 1 and _findings(ctx)[0].status == STATUS_LIKELY
    _assert_layers_clean(t)
    assert all(f.status != STATUS_VERIFIED for f in ctx.findings)


def test_vulnerable_probe_difference_is_described_and_not_the_verdict(lab):
    port = lab("vulnerable")
    t = _one(_scan(port, auth_data={"json_tests": [_spec(port, samples=3)]}).context)
    run = t["payload_runs"][0]
    assert run["result"] == "REPRODUCIBLE_UNHANDLED_INPUT"
    assert _categories(run)["STATUS_CHANGED"] is True          # 200 -> 500 is recorded as a status change
    assert t["layers"]["differential"]["decision_use"] == "none"


def test_patched_gives_no_signal_and_no_finding(lab):
    port = lab("patched")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port, samples=3)]}).context
    t = _one(ctx)
    assert t["result"] == "NOT_REPRODUCED" and t["result_state"] == "EXECUTED"
    assert [e.status for e in _posts(ctx)] == [200, 200, 200, 200, 200, 200, 400, 400]   # no repeat: not a 5xx
    assert _findings(ctx) == []
    _assert_layers_clean(t)


def test_always_error_is_inconclusive_and_probes_are_not_sent_after_a_failed_baseline(lab):
    port = lab("always500")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port, samples=2)]}).context
    t = _one(ctx)
    assert t["status"] == "INCOMPLETE" and t["result"] == "INCONCLUSIVE" and t["result_state"] == "INCONCLUSIVE"
    assert _findings(ctx) == []
    # 2 baseline + 2 control, then no probe: the baseline and control are not 2xx, so nothing can be decided.
    assert [e.status for e in _posts(ctx)] == [500, 500, 500, 500]
    assert "did not return 2xx" in t["payload_runs"][0]["reason"]
    _assert_layers_clean(t)


# ------------------------------------------------------------------ dynamic and unstable responses
def test_dynamic_counter_field_is_named_and_excluded_from_value_comparison(lab):
    port = lab("dynamic")
    t = _one(_scan(port, auth_data={"json_tests": [_spec(port, samples=3)]}).context)
    assert t["summary"]["baseline_stability"] == "DYNAMIC_FIELDS"
    assert t["stability"]["baseline"]["dynamic_paths"] == ["$.seq"]
    assert t["result"] == "REPRODUCIBLE"                       # dynamic fields do not change the status rule
    run = t["payload_runs"][0]
    assert "$.seq" in run["differential"]["dynamic_paths_excluded"]
    # baseline vs control: the counter differs (excluded as dynamic, so DYNAMIC_FIELD_VALUE, not security-relevant),
    # and the probed field differs by design (7 vs 2), which is a plain value change.
    base_cmp = {(d["category"], d["detail"]): d["security_relevant"]
                for d in run["differential"]["baseline_vs_control"]["differences"]}
    assert base_cmp[("DYNAMIC_FIELD_VALUE", "$.seq")] is False
    assert base_cmp[("JSON_VALUE_CHANGED", "$.item")] is False
    assert ("JSON_VALUE_CHANGED", "$.seq") not in base_cmp


def test_intermittent_baseline_blocks_every_probe(lab):
    port = lab("intermittent-baseline")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port, samples=2)]}).context
    t = _one(ctx)
    assert t["summary"]["baseline_stability"] == "STATUS_UNSTABLE" and t["summary"]["baseline_confidence"] == "NONE"
    assert t["result"] == "INCONCLUSIVE" and _findings(ctx) == []
    assert all(e.status != 500 for e in _posts(ctx))          # no probe was sent
    assert len(_posts(ctx)) == 4                              # 2 baseline + 2 control
    _assert_layers_clean(t)


def test_shape_instability_is_recorded_with_reduced_confidence_and_the_status_rule_still_decides(lab):
    port = lab("drift-shape")
    t = _one(_scan(port, auth_data={"json_tests": [_spec(port, samples=2)]}).context)
    assert t["summary"]["baseline_stability"] == "SHAPE_UNSTABLE"
    assert t["summary"]["baseline_confidence"] == "NONE"
    assert t["result"] == "REPRODUCIBLE"                      # not blocked: status and content type were stable
    _assert_layers_clean(t)


def test_redirect_change_is_recorded_and_is_not_a_finding(lab):
    port = lab("redirect-on-error")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port)]}).context
    t = _one(ctx)
    run = t["payload_runs"][0]
    assert t["result"] == "NOT_REPRODUCED" and _findings(ctx) == []
    cats = _categories(run)
    assert cats["REDIRECT_CHANGED"] is True and cats["CONTENT_TYPE_CHANGED"] is True
    _assert_layers_clean(t)


def test_missing_field_is_recorded_as_a_removed_path_and_is_not_a_finding(lab):
    port = lab("partial-shape")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port)]}).context
    t = _one(ctx)
    run = t["payload_runs"][0]
    details = [(d["category"], d["detail"]) for d in run["differential"]["probe_vs_control"]["differences"]]
    assert ("JSON_PATH_REMOVED", "$.item") in details and ("JSON_PATH_ADDED", "$.error") in details
    assert t["result"] == "NOT_REPRODUCED" and _findings(ctx) == []


def test_header_change_is_recorded_as_security_relevant_and_is_not_a_finding(lab):
    port = lab("header-drift")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port)]}).context
    t = _one(ctx)
    run = t["payload_runs"][0]
    assert ("SECURITY_HEADER_CHANGED" in _categories(run)) and _categories(run)["SECURITY_HEADER_CHANGED"] is True
    assert t["result"] == "NOT_REPRODUCED" and _findings(ctx) == []


# ------------------------------------------------------------------ authentication and timeouts
def test_auth_dependent_endpoint_without_the_header_is_inconclusive(lab):
    port = lab("auth-gated")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port)]}).context
    t = _one(ctx)
    assert t["result"] == "INCONCLUSIVE" and _findings(ctx) == []
    assert all(e.status == 401 for e in _posts(ctx))          # baseline and control were refused, nothing else sent
    assert "did not return 2xx" in t["payload_runs"][0]["reason"]


def test_auth_dependent_endpoint_with_the_header_is_reproducible(lab):
    port = lab("auth-gated")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port, repeat=True)]},
                extra_headers={"X-Lab-Auth": SECRET_HEADER_VALUE}).context
    t = _one(ctx)
    assert t["result"] == "REPRODUCIBLE" and len(_findings(ctx)) == 1


def test_probe_timeout_is_recorded_as_an_error_and_is_inconclusive(lab):
    port = lab("slow")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port)]}, request_timeout=0.5).context
    t = _one(ctx)
    probes = [o for o in t["observations"] if o.get("payload_id") and o.get("kind") == "type-confusion-probe"]
    assert probes and all(o.get("error") for o in probes)     # the timeout is an error, not a 5xx or a success
    assert t["result"] == "INCONCLUSIVE" and _findings(ctx) == []


# ------------------------------------------------------------------ configuration and budgets
def test_invalid_stability_samples_are_refused_with_a_reason_and_no_request(lab):
    port = lab("vulnerable")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port, samples=9)]}).context
    skipped = [t for t in ctx.tests if t.get("type") == TYPE and t.get("status") == "NOT_RUN"]
    assert any("stability samples must be an integer from 1 to 4" in t.get("reason", "") for t in skipped)
    assert _posts(ctx) == []


def test_request_budget_is_checked_with_the_sample_count(lab):
    from vulnforge.engine.json_type_confusion import _cost
    from vulnforge.engine.json_type_confusion import execute_json_type_confusion_tests
    import asyncio
    from types import SimpleNamespace as NS
    def c(**kw):
        base = dict(stability_samples=1, timing_samples=0, repeat_state_changing=False)
        return NS(**{**base, **kw})
    assert _cost(c()) == 4                                       # 2 shared + 1 probe per payload (2 payloads)
    assert _cost(c(stability_samples=4)) == 10                   # refused without repeat authorization in practice
    assert _cost(c(stability_samples=4, repeat_state_changing=True)) == 12   # 8 shared + 2 probes + 2 repeats
    assert _cost(c(timing_samples=5, repeat_state_changing=True)) == 22      # 10 shared + 2*(5 probes + 1 repeat)
    sent = []
    auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[1], allowed_methods=["POST"],
                                profile_name="lab", allow_private=True, confirmed=True)
    ctx = SimpleNamespace(
        stopped=False, tests=[], test_plan=[], findings=[], authorization=auth,
        config=SimpleNamespace(profile_name="lab", active_requested=True, test_profile="high", check_classes=None,
                               auth_data={"json_tests": [{"url": "http://127.0.0.1:1/api/item", "method": "POST",
                                                          "field": "id", "baseline": 7, "stability_samples": 4,
                                                          "repeat_state_changing": True}]}),
        requester=SimpleNamespace(budget=SimpleNamespace(max_requests=20, sent=20 - 11),
                                  exchanges=[], send=lambda *a, **k: sent.append(a)),
        parameters={}, emit=lambda *a, **k: None)
    asyncio.run(execute_json_type_confusion_tests(ctx))
    t = [x for x in ctx.tests if x.get("type") == TYPE][0]
    assert t["status"] == "NOT_RUN" and "request budget: 12 needed, 11 remaining" in t["reason"]
    assert sent == []


def test_repeats_without_authorization_are_refused_before_any_post(lab):
    """Repeated samples of a POST need repeat_state_changing. Without it the candidate is refused with zero POSTs."""
    port = lab("vulnerable")
    spec = _spec(port, samples=3)
    spec.pop("repeat_state_changing", None)
    ctx = _scan(port, auth_data={"json_tests": [spec]}).context
    refused = [t for t in ctx.tests if t.get("type") == "json-type-confusion" and "repeat_state_changing" in (t.get("reason") or "")]
    assert len(refused) == 1 and refused[0]["status"] == "NOT_RUN"
    assert "above 1 repeat a state-changing request" in refused[0]["reason"]
    assert _posts(ctx) == [] and _findings(ctx) == []


def test_scan_budget_too_small_for_the_sample_count_skips_before_any_probe(lab):
    """The crawl leaves too little budget for 4 samples (12 requests). The candidate is skipped, not partly run."""
    port = lab("vulnerable")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port, samples=4)]}, budget=8).context
    t = _one(ctx)
    assert t["status"] == "NOT_RUN" and "request budget" in t["reason"]
    assert _posts(ctx) == [] and _findings(ctx) == []


# ------------------------------------------------------------------ store, dashboard, redaction
def test_differential_and_stability_are_served_by_the_dashboard_objects_route(lab, tmp_path, monkeypatch):
    port = lab("vulnerable")
    result = _scan(port, auth_data={"json_tests": [_spec(port, samples=3)]})
    db = str(tmp_path / "scans.db")
    store = Store(db)
    store.save_scan(result)
    monkeypatch.setenv("VULNFORGE_SCAN_DB_PATH", db)
    from fastapi.testclient import TestClient
    from vulnforge.dashboard import app
    client = TestClient(app, base_url="http://127.0.0.1")
    scan_id = result.context.scan_id
    response = client.get(f"/api/vf/scans/{scan_id}/objects/differentials")
    assert response.status_code == 200
    body = response.text
    assert "baseline_vs_control" in body and "probe_vs_control" in body
    assert "security_relevant" in body
    tests = client.get(f"/api/vf/scans/{scan_id}/objects/tests")
    assert tests.status_code == 200 and "baseline_stability" in tests.text


def test_auth_header_value_never_appears_in_stored_or_served_research_output(lab, tmp_path, monkeypatch):
    port = lab("auth-gated")
    result = _scan(port, auth_data={"json_tests": [_spec(port, samples=2)]},
                   extra_headers={"X-Lab-Auth": SECRET_HEADER_VALUE})
    db = str(tmp_path / "scans.db")
    Store(db).save_scan(result)
    monkeypatch.setenv("VULNFORGE_SCAN_DB_PATH", db)
    from fastapi.testclient import TestClient
    from vulnforge.dashboard import app
    client = TestClient(app, base_url="http://127.0.0.1")
    scan_id = result.context.scan_id
    served = ""
    for kind in ("tests", "differentials", "controls", "evidence"):
        r = client.get(f"/api/vf/scans/{scan_id}/objects/{kind}")
        assert r.status_code == 200
        served += r.text
    assert SECRET_HEADER_VALUE not in served
    assert SECRET_HEADER_VALUE not in json.dumps([t for t in result.context.tests if t.get("type") == TYPE], default=str)


def test_normal_cli_scan_reports_stability_and_layers(lab, tmp_path):
    port = lab("vulnerable")
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"allowed_hosts": ["127.0.0.1"], "allowed_methods": ["GET", "HEAD", "OPTIONS", "POST"]}))
    auth = tmp_path / "auth.json"
    auth.write_text(json.dumps({"json_tests": [_spec(port, samples=2)]}))
    out = subprocess.run(
        [sys.executable, "-m", "vulnforge", "scan", f"http://127.0.0.1:{port}/", "--lab", "--yes",
         "--scope", str(scope), "--auth", str(auth), "--db", str(tmp_path / "cli.db"),
         "--out", str(tmp_path / "out"), "--json"],
        cwd=str(REPO), capture_output=True, text=True, timeout=600)
    assert out.returncode == 0, out.stderr[-800:]
    report = json.loads(out.stdout)
    rows = [t for t in report["tests"] if t.get("type") == TYPE]
    assert len(rows) == 1 and rows[0]["result"] == "REPRODUCIBLE"
    assert rows[0]["summary"]["baseline_stability"] == "DETERMINISTIC"
    assert rows[0]["summary"]["baseline_confidence"] == "LOW"
    assert rows[0]["layers"]["differential"]["decision_use"] == "none"
