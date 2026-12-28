"""P6 transport guards: no automatic retry of state-changing methods, redirects and rate-limit waits cannot bypass
scope or budget, refused requests are not counted as sent, and requests_sent equals what a local server received.

Every server here is a loopback fixture started by the test. No external host is contacted; out-of-scope targets
are refused by the authorization gate before any socket is opened.
"""
from __future__ import annotations

import asyncio
import http.server
import socket
import threading
import time
from collections import Counter
from dataclasses import replace

import pytest

from labs.research_fixture import create_research_server
from vulnforge.core.authorization import AuthorizationContext
from vulnforge.core.profiles import get_profile
from vulnforge.engine.orchestrator import ScanConfig, _run_async
from vulnforge.http.client import Requester, ScanAborted
from vulnforge.tests.test_differential_scan_e2e import _spec

ALL_METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")


# ---------------------------------------------------------------- local counting server
class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):   # dropped connections are expected in these tests
        pass


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        srv = self.server
        with srv.lock:
            srv.hits[self.command] += 1
            srv.seen.append((self.command, self.path, body))
        route = srv.routes.get(self.path, srv.default)
        route(self, body)

    do_GET = do_HEAD = do_OPTIONS = do_POST = do_PUT = do_PATCH = do_DELETE = _handle


def drop(handler, body):
    """Read the request, then close the connection without a response (a transport failure for the client)."""
    handler.close_connection = True
    try:
        handler.connection.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def reply(status=200, body=b"ok", headers=()):
    def route(handler, _body):
        handler.send_response(status)
        for name, value in headers:
            handler.send_header(name, value)
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Content-Type", "text/plain")
        handler.end_headers()
        handler.wfile.write(body)
    return route


@pytest.fixture
def start_server():
    servers = []

    def start(routes=None, default=None):
        srv = _Server(("127.0.0.1", 0), _Handler)
        srv.hits = Counter()
        srv.seen = []
        srv.lock = threading.Lock()
        srv.routes = dict(routes or {})
        srv.default = default or reply(200)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return srv

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def _drive(req, coro):
    """Run one coroutine and close the client inside the same event loop (httpx binds to the loop it was used on)."""
    async def wrapper():
        try:
            return await coro
        finally:
            await req.close()
    return asyncio.run(wrapper())


def _requester(ports, *, budget=50, rate=50.0, methods=ALL_METHODS):
    auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=list(ports),
                                allowed_methods=list(methods), profile_name="lab", allow_private=True, confirmed=True)
    profile = replace(get_profile("lab"), requests_per_second=rate, max_requests=budget, max_concurrency=4)
    return auth, Requester(auth, profile, timeout=3.0)


# ---------------------------------------------------------------- no automatic retry
def test_no_state_changing_method_is_retried_after_a_transport_failure(start_server):
    srv = start_server(default=drop)
    port = srv.server_address[1]
    auth, req = _requester([port], budget=50)

    async def main():
        sent = 0
        for method in ("POST", "PUT", "PATCH", "DELETE", "GET"):
            for _ in range(2):
                ex = await req.send(method, f"http://127.0.0.1:{port}/api/item", body="{}" if method != "GET" else None)
                sent += 1
                assert ex.error and ex.status == 0, (method, ex.error)
        return sent
    sent = _drive(req, main())
    # each send produced exactly one wire attempt, for every method, including the idempotent GET
    assert {m: srv.hits[m] for m in ("POST", "PUT", "PATCH", "DELETE", "GET")} == {"POST": 2, "PUT": 2, "PATCH": 2,
                                                                                  "DELETE": 2, "GET": 2}
    assert sum(srv.hits.values()) == sent == req.budget.sent


def test_refused_method_is_never_transmitted(start_server):
    """DELETE is outside allowed_methods: refused before any socket, and not counted as sent."""
    srv = start_server()
    port = srv.server_address[1]
    auth, req = _requester([port], methods=("GET",))
    ex = _drive(req, req.send("DELETE", f"http://127.0.0.1:{port}/api/item"))
    assert ex.error.startswith("scope-denied")
    assert sum(srv.hits.values()) == 0 and req.budget.sent == 0


def test_out_of_scope_port_is_refused_before_any_connection_and_not_counted(start_server):
    srv = start_server()
    allowed_port = srv.server_address[1]
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    other = s.getsockname()[1]
    s.close()                                  # nothing listens here; a connection would fail, not succeed
    auth, req = _requester([allowed_port])
    ex = _drive(req, req.send("GET", f"http://127.0.0.1:{other}/"))
    assert ex.error.startswith("scope-denied") and req.budget.sent == 0 and sum(srv.hits.values()) == 0


# ---------------------------------------------------------------- redirects
def test_redirect_to_an_out_of_scope_port_is_blocked_and_never_contacted(start_server):
    other = start_server(default=reply(200, b"should not be reached"))
    other_port = other.server_address[1]
    origin = start_server(routes={"/go": reply(302, headers=[("Location", f"http://127.0.0.1:{other_port}/x")])})
    origin_port = origin.server_address[1]
    auth, req = _requester([origin_port])
    ex = _drive(req, req.send("GET", f"http://127.0.0.1:{origin_port}/go"))
    assert ex.error and ex.error.startswith("redirect blocked")
    assert sum(other.hits.values()) == 0                       # the out-of-scope destination received nothing
    assert req.budget.sent == 1 and origin.hits["GET"] == 1
    assert any(hop.get("scope_status", "").startswith("BLOCKED") for hop in ex.redirect_chain or [])


def test_in_scope_307_post_redirect_resends_the_body_and_counts_each_hop(start_server):
    srv = start_server(routes={"/a": reply(307, headers=[("Location", "/b")]), "/b": reply(200)})
    port = srv.server_address[1]
    auth, req = _requester([port])
    ex = _drive(req, req.send("POST", f"http://127.0.0.1:{port}/a", body='{"id": 1}'))
    assert ex.status == 200
    assert [(m, p) for m, p, _ in srv.seen] == [("POST", "/a"), ("POST", "/b")]
    assert all(body == b'{"id": 1}' for _, _, body in srv.seen)  # the state-changing body is only re-sent in scope
    assert req.budget.sent == 2 == sum(srv.hits.values())


def test_a_redirect_hop_counts_against_the_budget_and_is_refused_when_exhausted(start_server):
    srv = start_server(routes={"/a": reply(307, headers=[("Location", "/b")]), "/b": reply(200)})
    port = srv.server_address[1]
    auth, req = _requester([port], budget=1)
    with pytest.raises(ScanAborted):
        _drive(req, req.send("POST", f"http://127.0.0.1:{port}/a", body="{}"))
    assert [p for _, p, _ in srv.seen] == ["/a"]              # the second hop was never transmitted
    assert req.budget.sent == 1 == sum(srv.hits.values())


# ---------------------------------------------------------------- rate-limiter waits
def _retry_after_then_ok(srv_seen):
    def route(handler, body):
        srv_seen.append(1)
        if len(srv_seen) == 1:
            reply(503, b"busy", headers=[("Retry-After", "2")])(handler, body)
        else:
            reply(200)(handler, body)
    return route


def test_operator_stop_during_a_retry_after_wait_sends_nothing_further(start_server):
    calls = []
    srv = start_server(routes={"/slow": _retry_after_then_ok(calls)})
    port = srv.server_address[1]
    auth, req = _requester([port])

    async def main():
        first = await req.send("GET", f"http://127.0.0.1:{port}/slow")
        assert first.status == 503

        async def stop_soon():
            await asyncio.sleep(0.3)
            auth.stop("test: operator stop during the rate-limit wait")
        stopper = asyncio.create_task(stop_soon())
        started = time.monotonic()
        with pytest.raises(ScanAborted):
            await req.send("GET", f"http://127.0.0.1:{port}/slow")
        waited = time.monotonic() - started
        await stopper
        return waited
    waited = _drive(req, main())
    assert waited >= 0.25                       # the wait really happened (the penalty was honoured)
    assert sum(srv.hits.values()) == 1 and req.budget.sent == 1


def test_scope_window_closing_during_a_retry_after_wait_refuses_the_request(start_server):
    calls = []
    srv = start_server(routes={"/slow": _retry_after_then_ok(calls)})
    port = srv.server_address[1]
    auth, req = _requester([port])

    async def main():
        first = await req.send("GET", f"http://127.0.0.1:{port}/slow")
        assert first.status == 503
        auth.expires_at = time.time() + 0.3     # the authorization window ends while the limiter waits (2 s)
        return await req.send("GET", f"http://127.0.0.1:{port}/slow")
    ex = _drive(req, main())
    assert ex.error and ex.error.startswith("scope-denied")
    assert sum(srv.hits.values()) == 1 and req.budget.sent == 1


# ---------------------------------------------------------------- budget
def test_budget_allows_exactly_the_configured_number_of_sends(start_server):
    srv = start_server()
    port = srv.server_address[1]
    auth, req = _requester([port], budget=3)

    async def main():
        ok = 0
        for _ in range(3):
            await req.send("POST", f"http://127.0.0.1:{port}/api/item", body="{}")
            ok += 1
        with pytest.raises(ScanAborted):
            await req.send("POST", f"http://127.0.0.1:{port}/api/item", body="{}")
        return ok
    ok = _drive(req, main())
    assert ok == 3 and req.budget.sent == 3 == sum(srv.hits.values())


# ---------------------------------------------------------------- end-to-end accounting through run_scan
def _config(port, budget, json_specs):
    return ScanConfig(
        target=f"http://127.0.0.1:{port}/", profile_name="lab", allowed_hosts=["127.0.0.1"], allowed_ports=[port],
        allow_private=True, authorization_confirmed=True, active_requested=True, test_profile="high",
        test_profile_explicit=True, request_rate=50, request_budget=budget, request_timeout=3.0,
        auth_data={"json_tests": json_specs} if json_specs else {})


def test_completed_scan_requests_sent_equals_what_the_lab_received():
    server = create_research_server("vulnerable")
    try:
        port = server.server_address[1]
        auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port],
                                    allowed_methods=["GET", "HEAD", "OPTIONS", "POST"],
                                    profile_name="lab", allow_private=True, confirmed=True)
        result = asyncio.run(_run_async(_config(port, 300, [_spec(port, samples=2, repeat=True)]), auth))
        received = sum(server.hits.values())
    finally:
        server.shutdown()
    assert result.aborted is False
    assert result.context.stats.requests_sent == received > 0


def test_candidate_that_exceeds_the_remaining_budget_is_skipped_before_any_post():
    """The candidate needs more requests than the budget still allows after the crawl. It is recorded as NOT_RUN
    with the budget reason and no POST is transmitted. The scan is not aborted by this: it is a planning refusal."""
    server = create_research_server("vulnerable")
    try:
        port = server.server_address[1]
        auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port],
                                    allowed_methods=["GET", "HEAD", "OPTIONS", "POST"],
                                    profile_name="lab", allow_private=True, confirmed=True)
        result = asyncio.run(_run_async(_config(port, 6, [_spec(port, samples=2, repeat=True)]), auth))
        received = sum(server.hits.values())
        posts = server.hits["POST"]
    finally:
        server.shutdown()
    json_tests = [t for t in result.context.tests if t.get("type") == "json-type-confusion"]
    assert posts == 0, f"{posts} POSTs were sent for a candidate that did not fit the budget"
    assert received == result.context.stats.requests_sent <= 6
    assert len(json_tests) == 1 and json_tests[0]["status"] == "NOT_RUN"
    assert "request budget" in json_tests[0]["reason"]
    assert result.aborted is False
