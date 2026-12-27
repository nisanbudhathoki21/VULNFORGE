"""Batch 5: identity-override authentication probe, tested against the real loopback high lab."""
import asyncio
import threading
from types import SimpleNamespace

import pytest

from vulnforge.core.authorization import AuthorizationContext
from vulnforge.core.models import HttpExchange, ScanContext
from vulnforge.core.profiles import get_profile
from vulnforge.engine import auth_session_checks as AS
from vulnforge.engine.vulnerability_registry import build_vulnerability_matrix
from vulnforge.http.client import Requester
from labs.runtime import create_server


@pytest.fixture()
def high_lab():
    servers = []

    def start(patched=False):
        server = create_server("high", port=0, patched=patched)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"

    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def _ctx(base, *, profile="lab", active=True, observe_dashboard=True):
    port = int(base.rsplit(":", 1)[1])
    auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port], allowed_methods=["GET"],
                                profile_name=profile, allow_private=True, confirmed=True)
    ctx = ScanContext("scan-identity", SimpleNamespace(profile_name=profile, active_requested=active), auth)
    ctx.requester = Requester(auth, get_profile(profile), timeout=3)
    ctx.pages = [HttpExchange(method="GET", url=base + "/", status=200, response_body="<html></html>")]
    if observe_dashboard:
        ctx.pages.append(HttpExchange(method="GET", url=base + "/dashboard", status=200, response_body="<html></html>"))
    return ctx


def _run(ctx):
    async def go():
        try:
            await AS.execute_identity_probes(ctx)
            AS.verify_identity_checks(ctx)
        finally:
            await ctx.requester.close()
    asyncio.run(go())


def _record(ctx):
    return next(t for t in ctx.tests if t["type"] == AS.IDENTITY_TEST)


def _obs(status=200, principal=None, length=100, error=""):
    return {"status": status, "principal": principal, "body_length": length, "error": error}


# ---------------------------------------------------------------- decision function (pure)

def _rec(anon, claim, control):
    return {"observations": [anon, claim, control]}


def test_claimed_principal_rendered_only_for_the_claim_is_verified():
    rec = _rec(_obs(), _obs(principal="admin", length=140), _obs())
    assert AS.identity_result(rec) == "VERIFIED"


def test_principal_shown_anonymously_is_not_specific():
    assert AS.identity_result(_rec(_obs(principal="admin"), _obs(principal="admin"), _obs())) == "INCONCLUSIVE"


def test_control_that_changes_the_response_is_inconclusive():
    assert AS.identity_result(_rec(_obs(), _obs(length=140), _obs(length=120))) == "INCONCLUSIVE"


def test_difference_without_marker_is_only_likely():
    assert AS.identity_result(_rec(_obs(), _obs(length=140), _obs())) == "LIKELY"


def test_identical_responses_are_tested_clean():
    assert AS.identity_result(_rec(_obs(), _obs(), _obs())) == "TESTED_CLEAN"


def test_errors_or_missing_observations_are_inconclusive():
    assert AS.identity_result(_rec(_obs(error="timeout"), _obs(principal="admin"), _obs())) == "INCONCLUSIVE"
    assert AS.identity_result({"observations": [_obs()]}) == "INCONCLUSIVE"


def test_principal_marker_captures_only_the_name():
    body = "<p>Signed in as <b>admin</b> in tenant <b>acme</b>.</p>"
    resp = HttpExchange(method="GET", url="http://x/dashboard", status=200, response_body=body)
    assert AS._principal(resp) == "admin"
    resp.status = 401
    assert AS._principal(resp) is None


# ---------------------------------------------------------------- live lab

def test_unpatched_dashboard_accepts_claimed_identity_and_is_verified(high_lab):
    ctx = _ctx(high_lab(), profile="lab")
    _run(ctx)
    rec = _record(ctx)
    assert rec["status"] == "VERIFIED" and rec["reproduction_status"] == "VERIFIED"
    findings = [f for f in ctx.findings if f.cwe == "CWE-290"]
    assert len(findings) == 1 and findings[0].status == "VERIFIED" and findings[0].severity == "critical"
    # The evidence names the principal; it does not store the rendered page.
    detail = str(findings[0].evidence[0].detail)
    assert "Anonymous view" not in detail and "Signed in as" not in detail


def test_patched_dashboard_ignores_claimed_identity_and_produces_no_finding(high_lab):
    ctx = _ctx(high_lab(patched=True), profile="lab")
    _run(ctx)
    assert _record(ctx)["reproduction_status"] == "TESTED_CLEAN"
    assert not any(f.cwe == "CWE-290" for f in ctx.findings)


def test_safe_active_plans_but_sends_no_identity_header(high_lab):
    ctx = _ctx(high_lab(), profile="safe-active")
    _run(ctx)
    assert not any(t["type"] == AS.IDENTITY_TEST for t in ctx.tests)
    assert all(p.status == "BLOCKED" for p in ctx.test_plan if p.test_type == AS.IDENTITY_TEST)
    for exchange in ctx.requester.exchanges:
        assert "x-lab-user" not in {k.lower() for k in (exchange.request_headers or {})}


def test_no_observed_dashboard_means_no_test(high_lab):
    ctx = _ctx(high_lab(), profile="lab", observe_dashboard=False)
    _run(ctx)
    assert not any(t["type"] == AS.IDENTITY_TEST for t in ctx.tests)
    assert not any(p.test_type == AS.IDENTITY_TEST for p in ctx.test_plan)


def test_inactive_run_sends_nothing(high_lab):
    ctx = _ctx(high_lab(), profile="lab", active=False)
    _run(ctx)
    assert not ctx.requester.exchanges


def test_matrix_states_for_identity_check(high_lab):
    def rows(ctx):
        return {r["class_id"]: r for r in build_vulnerability_matrix(ctx, "high")}
    ctx = _ctx(high_lab(), profile="lab")
    _run(ctx)
    row = rows(ctx)["authentication_bypass"]
    assert row["status"] == "CONFIRMED" and row["can_confirm"] is True
    ctx = _ctx(high_lab(patched=True), profile="lab")
    _run(ctx)
    assert rows(ctx)["authentication_bypass"]["status"] == "TESTED_CLEAN"
