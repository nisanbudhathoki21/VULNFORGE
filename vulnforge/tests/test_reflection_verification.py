"""Batch 4: reflected-input verifier. Runs against the real loopback medium lab (unpatched and patched)."""
import asyncio
import json
from types import SimpleNamespace
import threading

import pytest

from vulnforge.core.authorization import AuthorizationContext
from vulnforge.core.models import Parameter, PlannedTest, ScanContext
from vulnforge.core.profiles import get_profile
from vulnforge.engine import reflection_verification as RV
from vulnforge.http.client import Requester
from labs.runtime import create_server


@pytest.fixture()
def lab_server():
    servers = []

    def start(patched=False):
        server = create_server("medium", port=0, patched=patched)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"

    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def _ctx(base, path, *, active=True, profile="lab", param="q"):
    host = "127.0.0.1"
    port = int(base.rsplit(":", 1)[1])
    auth = AuthorizationContext(allowed_hosts=[host], allowed_ports=[port], allowed_methods=["GET"],
                                profile_name=profile, allow_private=True, confirmed=True)
    config = SimpleNamespace(profile_name=profile, active_requested=active)
    ctx = ScanContext("scan-reflect", config, auth)
    ctx.requester = Requester(auth, get_profile(profile), timeout=3)
    url = base + path
    ctx.parameters = {"p": Parameter(name=param, location="query", endpoint_url=url, method="GET")}
    return ctx


def _run(ctx):
    async def go():
        try:
            await RV.execute_reflection_tests(ctx)
            RV.verify_reflection_tests(ctx)
        finally:
            await ctx.requester.close()
    asyncio.run(go())


def test_unpatched_search_reflects_markup_unencoded_and_is_likely_not_verified(lab_server):
    ctx = _ctx(lab_server(patched=False), "/search?q=hello")
    _run(ctx)
    record = ctx.tests[0]
    assert record["status"] == "EXECUTED"
    assert record["reproduction_status"] == "LIKELY"
    assert [o["kind"] for o in record["observations"]] == ["plain-canary-control", "markup-probe"]
    assert record["observations"][1]["raw_markup_reflected"] is True
    assert len(ctx.findings) == 1
    finding = ctx.findings[0]
    assert finding.status == "REPRODUCED" and finding.state == "REPRODUCED"   # LIKELY, never VERIFIED
    assert finding.cwe == "CWE-79"
    assert "Script execution was not tested" in finding.description


def test_patched_search_encodes_markup_and_is_not_reproduced(lab_server):
    ctx = _ctx(lab_server(patched=True), "/search?q=hello")
    _run(ctx)
    record = ctx.tests[0]
    assert record["observations"][0]["canary_reflected"] is True      # control still reflects
    assert record["observations"][1]["raw_markup_reflected"] is False
    assert record["observations"][1]["markup_encoded"] is True        # &lt;vf-probe&gt; present
    assert record["reproduction_status"] == "NOT_REPRODUCED"
    assert ctx.findings == []


def test_non_reflecting_endpoint_fails_control_and_produces_no_finding(lab_server):
    ctx = _ctx(lab_server(patched=False), "/api/public?q=hello")              # ignores the parameter
    _run(ctx)
    assert ctx.tests[0]["reproduction_status"] == "NOT_REPRODUCED"
    assert ctx.findings == []


def test_blocked_without_active_mode_sends_no_request(lab_server):
    ctx = _ctx(lab_server(), "/search?q=hello", active=False)
    _run(ctx)
    assert ctx.requester.exchanges == []
    assert ctx.tests == []
    assert ctx.test_plan[0].status == "BLOCKED"


def test_passive_profile_is_blocked_even_when_active_is_requested(lab_server):
    ctx = _ctx(lab_server(), "/search?q=hello", active=True, profile="passive")
    _run(ctx)
    assert ctx.requester.exchanges == []
    assert ctx.tests == []
    assert ctx.test_plan[0].status == "BLOCKED"


def test_non_search_parameter_names_are_not_tested(lab_server):
    ctx = _ctx(lab_server(), "/search?colour=hello", param="colour")
    _run(ctx)
    assert ctx.tests == [] and ctx.requester.exchanges == []


def test_request_failure_is_incomplete_not_a_finding(lab_server):
    ctx = _ctx("http://127.0.0.1:9", "/search?q=hello")                      # nothing listens here
    _run(ctx)
    record = ctx.tests[0]
    assert record["status"] == "INCOMPLETE"
    assert record["reproduction_status"] == "INCONCLUSIVE"
    assert ctx.findings == []


def _obs(status=200, canary=True, raw=False, ctype="text/html", error=None):
    return {"status": status, "canary_reflected": canary, "raw_markup_reflected": raw,
            "content_type": ctype, "error": error}


@pytest.mark.parametrize("record,expected", [
    ({"observations": []}, "INCONCLUSIVE"),
    ({"observations": [_obs(), _obs(error="timeout", status=0)]}, "INCONCLUSIVE"),
    ({"observations": [_obs(status=500), _obs(raw=True)]}, "INCONCLUSIVE"),
    ({"observations": [_obs(canary=False), _obs(raw=True)]}, "NOT_REPRODUCED"),
    ({"observations": [_obs(), _obs(raw=False)]}, "NOT_REPRODUCED"),
    ({"observations": [_obs(), _obs(raw=True, ctype="application/json")]}, "NOT_REPRODUCED"),
    ({"observations": [_obs(), _obs(raw=True, ctype="text/html; charset=utf-8")]}, "LIKELY"),
])
def test_decision_function_edge_cases(record, expected):
    assert RV.reflection_result(record) == expected


def test_evidence_never_stores_response_bodies_or_probe_value(lab_server):
    ctx = _ctx(lab_server(), "/search?q=hello")
    _run(ctx)
    dumped = json.dumps([f.to_dict() for f in ctx.findings]) + json.dumps(ctx.tests, default=str)
    assert "<vf-probe>" not in dumped
    assert "Search results for" not in dumped


def test_bare_url_parameter_record_is_skipped_and_observed_form_is_tested_once(lab_server):
    base = lab_server()
    ctx = _ctx(base, "/search?q=hello")
    # The crawler can record the same parameter against the bare URL as well; that entry is not an observation.
    ctx.parameters["bare"] = Parameter(name="q", location="query", endpoint_url=base + "/search", method="GET")
    _run(ctx)
    assert len(ctx.tests) == 1
    assert ctx.tests[0]["status"] == "EXECUTED"
    assert ctx.tests[0]["endpoint"] == base + "/search"
    assert not any("?" not in e.url for e in ctx.requester.exchanges)  # no request to the bare URL


def _xss_row(ctx):
    from vulnforge.engine.vulnerability_registry import build_vulnerability_matrix
    rows = {row["class_id"]: row for row in build_vulnerability_matrix(ctx, "medium")}
    return rows["xss"]


def test_matrix_xss_states_are_honest(lab_server):
    # LIKELY from the unpatched lab: observation only, never confirmed.
    ctx = _ctx(lab_server(patched=False), "/search?q=hello")
    _run(ctx)
    row = _xss_row(ctx)
    assert row["status"] == "OBSERVATION_ONLY" and row["can_confirm"] is False
    assert row["executed"] == 1 and row["verified"] == 0

    # Negative result from the patched lab: scoped TESTED_CLEAN, not PLANNED and not CONFIRMED.
    ctx = _ctx(lab_server(patched=True), "/search?q=hello")
    _run(ctx)
    row = _xss_row(ctx)
    assert row["status"] == "TESTED_CLEAN"
    assert "DOM, attribute and script contexts were not tested" in row["reason"]

    # Failed request: INCONCLUSIVE, never a clean result.
    ctx = _ctx("http://127.0.0.1:9", "/search?q=hello")
    _run(ctx)
    assert _xss_row(ctx)["status"] == "INCONCLUSIVE"

    # Active mode not requested: SKIPPED, no request sent.
    ctx = _ctx(lab_server(), "/search?q=hello", active=False)
    _run(ctx)
    assert _xss_row(ctx)["status"] == "SKIPPED"
