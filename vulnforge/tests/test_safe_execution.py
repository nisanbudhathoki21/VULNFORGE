"""P6 safe execution: no POST retries, cancellation at an exact request, scope before transmission, budget accounting,
interrupted-scan records, and separation of skipped, failed, inconclusive and executed tests.

Local controlled fixtures only. The out-of-scope target uses a documentation address (TEST-NET-3); the scope check
refuses it before any connection is attempted.
"""
from __future__ import annotations

import asyncio
import sqlite3

from labs.research_fixture import create_research_server
from vulnforge.core.authorization import AuthorizationContext
from vulnforge.core.store import Store
from vulnforge.engine.orchestrator import ScanConfig, _run_async
from vulnforge.research import stability as S
from vulnforge.tests.test_differential_scan_e2e import _scan, _spec, lab  # noqa: F401  (lab fixture)

TYPE = "json-type-confusion"


def _json_tests(ctx):
    return [t for t in ctx.tests if t.get("type") == TYPE]


def _item_posts(ctx):
    return [e for e in ctx.exchanges if e.method == "POST" and e.url.endswith("/api/item")]


def test_post_is_sent_once_even_when_retries_are_requested():
    """Stability collection retries only idempotent methods after a transport error. A POST is never retried."""
    calls = []

    async def failing(method, url, headers, body):
        calls.append(method)
        return {"status": 0, "error": "ConnectError: refused", "body": "", "headers": {}, "content_type": ""}

    out = []
    asyncio.run(S.collect(failing, "POST", "http://127.0.0.1:1/api/item", {}, b"{}", kind="baseline", n=1,
                          out=out, retries=3))
    assert calls == ["POST"] and len(out) == 1 and out[0]["error"]

    calls.clear()
    out.clear()
    asyncio.run(S.collect(failing, "GET", "http://127.0.0.1:1/", {}, None, kind="baseline", n=1, out=out, retries=2))
    assert calls == ["GET", "GET", "GET"]                 # idempotent: the configured retries are used


def test_cancellation_stops_transmission_at_the_exact_request_and_the_record_is_aborted(lab, tmp_path):  # noqa: F811
    """An operator stop after the 2nd POST: no further request leaves the scanner, the scan is aborted, and the store
    keeps an aborted record with the requests actually sent."""
    stopped_at = {"count": 0}
    holder = {}

    def on_post(count):
        # Runs in the lab thread after the 2nd request has been received and before it is answered.
        if count == 2 and not holder["auth"].stopped:
            stopped_at["count"] = count
            holder["auth"].stop("test: operator stop after two POSTs")

    server = create_research_server("vulnerable", on_post=on_post)
    try:
        port = server.server_address[1]
        auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port],
                                    allowed_methods=["GET", "HEAD", "OPTIONS", "POST"],
                                    profile_name="lab", allow_private=True, confirmed=True)
        holder["auth"] = auth
        config = ScanConfig(
            target=f"http://127.0.0.1:{port}/", profile_name="lab", allowed_hosts=["127.0.0.1"], allowed_ports=[port],
            allow_private=True, authorization_confirmed=True, active_requested=True, test_profile="high",
            test_profile_explicit=True, request_rate=50, request_budget=300, request_timeout=3.0,
            auth_data={"json_tests": [_spec(port, samples=2, repeat=True)]})
        result = asyncio.run(_run_async(config, auth))
        posts = server.hits["POST"]
        received_total = sum(server.hits.values())               # every request the server received (GET and POST)
    finally:
        server.shutdown()

    assert stopped_at["count"] == 2
    assert posts == 2, f"the scanner transmitted {posts} POSTs after an operator stop at 2"
    assert result.aborted is True
    assert result.context.stats.requests_sent == received_total   # accounting equals what the server received
    interrupted = [t for t in _json_tests(result.context) if t["status"] == "INTERRUPTED"]
    assert len(interrupted) == 1 and interrupted[0]["result_state"] == "INCONCLUSIVE"   # interruption is not a result
    store = Store(str(tmp_path / "interrupted.db"))
    store.save_scan(result)
    with sqlite3.connect(str(tmp_path / "interrupted.db")) as con:
        status = con.execute("SELECT status FROM scans").fetchone()[0]
    assert status == "aborted"


def test_out_of_scope_json_target_is_refused_before_any_connection(lab):  # noqa: F811
    """203.0.113.5 (documentation range) is outside the lab scope. The scan must not raise, must record the refusal,
    and must send nothing to that host. Observed reason: the lab profile is restricted to loopback targets."""
    port = lab("vulnerable")
    spec = _spec(port)
    spec["url"] = "http://203.0.113.5:80/api/item"
    result = _scan(port, auth_data={"json_tests": [spec]})          # must not raise
    refused = [t for t in _json_tests(result.context) if t.get("endpoint") == "http://203.0.113.5:80/api/item"]
    assert len(refused) == 1 and refused[0]["status"] == "NOT_RUN"
    assert refused[0]["reason"].startswith("outside the authorized scope")
    assert [e.url for e in result.context.exchanges if "203.0.113.5" in e.url] == []


def test_state_changing_candidate_without_explicit_consent_sends_no_json_request(lab):  # noqa: F811
    """Discovered state-changing JSON fields need a json_tests entry. Without one, nothing is sent to /api/item."""
    port = lab("vulnerable")
    result = _scan(port, auth_data={})
    assert _item_posts(result.context) == []
    assert all(t.get("status") != "EXECUTED" for t in _json_tests(result.context))


def test_skipped_failed_inconclusive_and_executed_are_distinct_states(lab):  # noqa: F811
    port = lab("vulnerable")
    executed = _json_tests(_scan(port, auth_data={"json_tests": [_spec(port, repeat=True)]}).context)[0]
    skipped_ctx = _scan(port, auth_data={"json_tests": [_spec(port, samples=4, repeat=True)]}, budget=8).context
    skipped = _json_tests(skipped_ctx)[0]
    inc_port = lab("always500")
    inconclusive = _json_tests(_scan(inc_port, auth_data={"json_tests": [_spec(inc_port)]}).context)[0]
    import socket
    s = socket.socket()  # a port that was free a moment ago: connections to it are refused
    s.bind(("127.0.0.1", 0))
    dead = s.getsockname()[1]
    s.close()
    failed_ctx = _scan(dead, auth_data={"json_tests": [_spec(dead)]}).context   # nothing listens on this port
    failed = _json_tests(failed_ctx)[0]

    assert executed["status"] == "EXECUTED" and executed["result"] == "REPRODUCIBLE"
    assert skipped["status"] == "NOT_RUN" and "request budget" in skipped["reason"]
    assert skipped.get("sent", 0) == 0 and _item_posts(skipped_ctx) == []
    assert inconclusive["status"] == "INCOMPLETE" and inconclusive["result_state"] == "INCONCLUSIVE"
    # Contract (explicit): a candidate whose every request failed at transport level is FAILED, not INCOMPLETE.
    # INCOMPLETE remains the status for responses that were obtained but could not support a conclusion (e.g. always500).
    assert failed["status"] == "FAILED" and failed["result_state"] == "INCONCLUSIVE"   # failure is not a success
    assert failed.get("result") not in ("REPRODUCIBLE", "POTENTIAL", "NOT_REPRODUCED")
    assert len({executed["status"], skipped["status"], inconclusive["status"], failed["status"]}) == 4
