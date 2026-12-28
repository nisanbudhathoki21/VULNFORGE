"""Batch 4 (completion): path traversal and exposed-file probes against the real loopback high lab."""
import asyncio
import json
import threading
from types import SimpleNamespace

import pytest

from vulnforge.core.authorization import AuthorizationContext
from vulnforge.core.models import HttpExchange, Parameter, ScanContext
from vulnforge.core.profiles import get_profile
from vulnforge.engine import active_file_checks as AF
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


def _ctx(base, *, profile="lab", active=True, param_name="name", path="/api/attachment?name=guide.txt"):
    port = int(base.rsplit(":", 1)[1])
    auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port], allowed_methods=["GET"],
                                profile_name=profile, allow_private=True, confirmed=True)
    ctx = ScanContext("scan-files", SimpleNamespace(profile_name=profile, active_requested=active), auth)
    ctx.requester = Requester(auth, get_profile(profile), timeout=3)
    url = base + path
    ctx.parameters = {"p": Parameter(name=param_name, location="query", endpoint_url=url, method="GET")}
    ctx.pages = [HttpExchange(method="GET", url=base + "/", status=200, response_body="<html></html>")]
    return ctx


def _run(ctx):
    async def go():
        try:
            await AF.execute_traversal_tests(ctx)
            await AF.execute_exposure_probes(ctx)
            AF.verify_file_checks(ctx)
        finally:
            await ctx.requester.close()
    asyncio.run(go())


def _record(ctx, typ):
    return next(t for t in ctx.tests if t["type"] == typ)


# ---------------------------------------------------------------- path traversal

def test_unpatched_attachment_traversal_is_verified_with_control(high_lab):
    ctx = _ctx(high_lab(), profile="lab")
    _run(ctx)
    rec = _record(ctx, AF.TRAVERSAL_TEST)
    assert rec["reproduction_status"] == "VERIFIED" and rec["status"] == "VERIFIED"
    assert [o["kind"] for o in rec["observations"]] == ["traversal-probe", "nonexistent-control"]
    assert rec["observations"][0]["signature_matched"] is True and rec["observations"][1]["signature_matched"] is False
    finding = next(f for f in ctx.findings if f.cwe == "CWE-22")
    assert finding.status == "VERIFIED" and finding.evidence[0].detail["test_id"] == rec["test_id"]


def test_patched_attachment_rejects_traversal_and_produces_no_finding(high_lab):
    ctx = _ctx(high_lab(patched=True), profile="lab")
    _run(ctx)
    rec = _record(ctx, AF.TRAVERSAL_TEST)
    assert rec["observations"][0]["status"] == 403
    assert rec["reproduction_status"] == "NOT_REPRODUCED"
    assert not any(f.cwe == "CWE-22" for f in ctx.findings)


def test_traversal_is_blocked_outside_controlled_modes_and_sends_no_traversal(high_lab):
    ctx = _ctx(high_lab(), profile="safe-active")   # safe-active does not allow path traversal
    _run(ctx)
    traversal_plans = [p for p in ctx.test_plan if p.test_type == AF.TRAVERSAL_TEST]
    assert traversal_plans and all(p.status == "BLOCKED" for p in traversal_plans)
    assert not any("etc/passwd" in e.url or "../" in e.url for e in ctx.requester.exchanges)
    assert not any(t["type"] == AF.TRAVERSAL_TEST for t in ctx.tests)
    # Exposed-file probes are allowed in safe-active by design; they are not traversal requests.
    assert any(e.url.endswith("/.git/HEAD") for e in ctx.requester.exchanges)


def test_traversal_without_active_request_sends_nothing(high_lab):
    ctx = _ctx(high_lab(), profile="lab", active=False)
    _run(ctx)
    assert ctx.requester.exchanges == [] and ctx.tests == []


def test_non_file_parameter_is_not_tested(high_lab):
    ctx = _ctx(high_lab(), profile="lab", param_name="colour", path="/api/attachment?colour=x")
    _run(ctx)
    assert not any(t["type"] == AF.TRAVERSAL_TEST for t in ctx.tests)


def test_traversal_decision_edge_cases():
    def obs(status=200, matched=False, error=None):
        return {"status": status, "signature_matched": matched, "error": error}
    assert AF.traversal_result({"observations": [obs(matched=True), obs()]}) == "VERIFIED"
    assert AF.traversal_result({"observations": [obs(matched=True), obs(matched=True)]}) == "INCONCLUSIVE"
    assert AF.traversal_result({"observations": [obs(status=403), obs()]}) == "NOT_REPRODUCED"
    assert AF.traversal_result({"observations": [obs(status=0, error="timeout"), obs()]}) == "INCONCLUSIVE"
    assert AF.traversal_result({"observations": [obs()]}) == "INCONCLUSIVE"


def test_passwd_signature_requires_root_entry_not_just_the_word():
    assert AF.PASSWD_RE.search("root:x:0:0:root:/root:/bin/sh")
    assert not AF.PASSWD_RE.search("the root user is documented here")
    assert not AF.PASSWD_RE.search("root:x:1000:1000::/home/u:/bin/sh")


# ---------------------------------------------------------------- exposed files

def test_unpatched_high_lab_exposes_git_head_verified_and_env_likely(high_lab):
    ctx = _ctx(high_lab(), profile="lab")
    _run(ctx)
    git = next(t for t in ctx.tests if t["endpoint"].endswith("/.git/HEAD"))
    env = next(t for t in ctx.tests if t["endpoint"].endswith("/.env"))
    assert git["reproduction_status"] == "VERIFIED" and git["status"] == "VERIFIED"
    assert env["reproduction_status"] == "LIKELY" and env["status"] == "EXECUTED"
    assert env["observations"][0]["dotenv_key_lines"] == 3
    git_f = next(f for f in ctx.findings if "/.git/HEAD" in f.title or "Version-control" in f.title)
    env_f = next(f for f in ctx.findings if "Environment-style" in f.title)
    assert git_f.status == "VERIFIED" and env_f.status == "REPRODUCED"


def test_patched_high_lab_exposes_nothing(high_lab):
    ctx = _ctx(high_lab(patched=True), profile="lab")
    _run(ctx)
    assert all(t["reproduction_status"] == "NOT_REPRODUCED" for t in ctx.tests if t["type"] == AF.EXPOSURE_TEST)
    assert not any("Version-control" in f.title or "Environment-style" in f.title for f in ctx.findings)


def test_exposure_runs_in_safe_active_but_not_passive(high_lab):
    ctx = _ctx(high_lab(), profile="safe-active")
    _run(ctx)
    assert any(t["type"] == AF.EXPOSURE_TEST and t["reproduction_status"] == "VERIFIED" for t in ctx.tests)
    ctx2 = _ctx(high_lab(), profile="passive", active=True)
    _run(ctx2)
    assert ctx2.requester.exchanges == []


def test_exposure_stores_no_values_or_bodies(high_lab):
    ctx = _ctx(high_lab(), profile="lab")
    _run(ctx)
    dumped = json.dumps([f.to_dict() for f in ctx.findings]) + json.dumps(ctx.tests, default=str)
    assert "FEATURE_FLAG" not in dumped and "DB_HOST" not in dumped and "ref: refs/heads" not in dumped
    assert "root:x:0:0" not in dumped and "Fictional attachment guide" not in dumped


def test_exposure_decision_edge_cases():
    def ex(status=200, body=""):
        return SimpleNamespace(status=status, response_body=body, error=None, exchange_id="e")
    assert AF._classify_exposure(ex(body="ref: refs/heads/main\n"), "/.git/HEAD") == ("git-HEAD", 0)
    assert AF._classify_exposure(ex(status=404, body="ref: refs/heads/main\n"), "/.git/HEAD") == (None, 0)
    assert AF._classify_exposure(ex(body="<html>catch-all</html>"), "/.git/HEAD") == (None, 0)
    assert AF._classify_exposure(ex(body="APP=1\n"), "/.env") == (None, 0)           # one line is not enough
    assert AF._classify_exposure(ex(body="A=1\nB=2\n"), "/.env") == (None, 0)       # one-letter keys are not dotenv
    assert AF._classify_exposure(ex(body="DB_HOST=1\nAB_KEY=2\n"), "/.env") == ("dotenv-key-lines", 2)
    obs = lambda sig=None, status=200: {"signature": sig, "status": status, "error": None}
    assert AF.exposure_result({"observations": [obs("git-HEAD"), obs("git-HEAD")]}) == "INCONCLUSIVE"
    assert AF.exposure_result({"observations": [obs(), obs()]}) == "NOT_REPRODUCED"


def test_matrix_states_for_file_checks(high_lab):
    def rows(ctx):
        return {r["class_id"]: r for r in build_vulnerability_matrix(ctx, "full")}
    ctx = _ctx(high_lab(), profile="lab"); _run(ctx)
    r = rows(ctx)
    assert r["path_traversal"]["status"] == "CONFIRMED" and r["path_traversal"]["can_confirm"] is True
    assert r["configuration"]["status"] == "CONFIRMED"
    ctx = _ctx(high_lab(patched=True), profile="lab"); _run(ctx)
    assert rows(ctx)["path_traversal"]["status"] == "TESTED_CLEAN"
    ctx = _ctx(high_lab(), profile="safe-active"); _run(ctx)
    assert rows(ctx)["path_traversal"]["status"] == "BLOCKED"
    assert rows(ctx)["configuration"]["status"] == "CONFIRMED"   # exposure runs in safe-active


def test_exposed_file_probe_does_not_run_outside_selected_portfolio(high_lab):
    # configuration is a medium-portfolio class; a high-portfolio run must not probe it (matrix and execution agree).
    ctx = _ctx(high_lab(), profile="lab")
    ctx.config.test_profile = "high"
    _run(ctx)
    assert not any(e.url.endswith(("/.git/HEAD", "/.env")) for e in ctx.requester.exchanges)
    assert all(p.status == "BLOCKED" for p in ctx.test_plan if p.test_type == AF.EXPOSURE_TEST)
    assert not any(f.cwe == "CWE-538" for f in ctx.findings)
    rows = {r["class_id"]: r for r in build_vulnerability_matrix(ctx, "high")}
    assert rows["configuration"]["status"] == "NOT_SELECTED"


def test_sql_candidates_rank_query_like_parameters_before_the_cap():
    from types import SimpleNamespace as NS
    from vulnforge.core.authorization import AuthorizationContext
    from vulnforge.engine import sql_injection_verification as SQ
    from vulnforge.core.models import Endpoint, Parameter
    port = 19999
    auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port], allowed_methods=["GET"],
                                profile_name="lab", allow_private=True, confirmed=True)
    endpoints = {}
    # Alphabetical order puts the generic attachment/file routes ahead of search; the cap must not decide that.
    for path, name in (("/api/attachment", "name"), ("/api/file", "name"), ("/api/orders", "id"), ("/api/search", "q")):
        full = f"http://127.0.0.1:{port}{path}?{name}=1"
        endpoints[full] = Endpoint(url=full, normalized=full, method="GET", status=200, scope_status="IN_SCOPE", params=[
            Parameter(name=name, location="query", endpoint_url=full, method="GET")])
    ctx = NS(endpoints=endpoints, authorization=auth)
    picked = [c["url"].split("/")[-1].split("?")[0] + ":" + c["parameter"] for c in SQ.collect_sql_injection_candidates(ctx)]
    assert len(picked) == min(SQ.MAX_SQLI_SURFACES, 4), picked
    assert "search:q" in picked, picked                 # query-like lead survives the cap
    assert picked[0] in ("search:q", "orders:id"), picked
