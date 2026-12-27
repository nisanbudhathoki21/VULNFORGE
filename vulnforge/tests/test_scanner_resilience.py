"""Batch 7: scanner self-tests. Rate and budget enforcement, and crash safety against hostile responses."""
import asyncio
import dataclasses
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.authorization import AuthorizationContext
from vulnforge.core.profiles import get_profile
from vulnforge.core.ratelimit import RateLimiter
from vulnforge.http.client import Requester
from vulnforge.engine.crawler import Crawler


# ---------------------------------------------------------------- rate limiting

def test_rate_limiter_paces_requests_to_the_configured_rate():
    async def go():
        limiter = RateLimiter(requests_per_second=20.0, max_concurrency=1)
        start = time.monotonic()
        for _ in range(30):          # 20 are available immediately (bucket capacity), 10 must wait ~0.5 s
            await limiter.acquire()
            limiter.release()
        return time.monotonic() - start
    elapsed = asyncio.run(go())
    assert elapsed >= 0.4, f"30 requests at 20 rps finished in {elapsed:.2f}s; pacing is not enforced"


def test_request_budget_stops_the_scan_at_the_ceiling():
    port_server = _hostile_server()
    base = port_server[0]
    port = int(base.rsplit(":", 1)[1])
    profile = dataclasses.replace(get_profile("lab"), max_requests=3)
    auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port], allowed_methods=["GET"],
                                profile_name="lab", allow_private=True, confirmed=True)
    requester = Requester(auth, profile, timeout=3)

    async def go():
        try:
            for _ in range(3):
                await requester.send("GET", base + "/ok", module="budget-test")
            with pytest.raises(Exception, match="budget"):
                await requester.send("GET", base + "/ok", module="budget-test")
        finally:
            await requester.close()
    try:
        asyncio.run(go())
        assert auth.stopped, "the budget ceiling must stop the scope, not just one request"
    finally:
        port_server[1]()


# ---------------------------------------------------------------- crash safety

class _Hostile(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_a):
        pass

    def _send(self, status, body=b"", headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            links = "".join(f'<a href="{p}">x</a>' for p in ("/huge", "/binary", "/loop", "/reset", "/badlen", "/ok"))
            return self._send(200, f"<html><body>{links}</body></html>".encode(), {"Content-Type": "text/html"})
        if path == "/ok":
            return self._send(200, b"ok", {"Content-Type": "text/plain"})
        if path == "/huge":
            chunk = b"A" * 65536
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                for _ in range(400):      # ~26 MB, well past max_response_bytes
                    self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if path == "/binary":
            return self._send(200, b"\xff\xfe\x00\x81bad-utf8\xc3(", {"Content-Type": "text/html"})
        if path == "/loop":
            return self._send(302, b"", {"Location": "/loop"})
        if path == "/reset":
            self.send_response(200)
            self.send_header("Content-Length", "1000")
            self.end_headers()
            self.wfile.write(b"partial")
            self.wfile.flush()
            self.close_connection = True
            return
        if path == "/badlen":
            self.send_response(200)
            self.send_header("Content-Length", "not-a-number")
            self.end_headers()
            self.wfile.write(b"x")
            self.close_connection = True
            return
        self._send(404)


def _hostile_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Hostile)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def stop():
        server.shutdown()
        server.server_close()
    return (f"http://127.0.0.1:{server.server_address[1]}", stop)


@pytest.fixture()
def hostile():
    base, stop = _hostile_server()
    yield base
    stop()


def _requester(base, timeout=2):
    port = int(base.rsplit(":", 1)[1])
    auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port], allowed_methods=["GET"],
                                profile_name="lab", allow_private=True, confirmed=True)
    profile = get_profile("lab")
    return auth, profile, Requester(auth, profile, timeout=timeout)


def test_oversized_body_is_capped_not_buffered(hostile):
    auth, profile, requester = _requester(hostile)

    async def go():
        try:
            return await requester.send("GET", hostile + "/huge", module="crash-test")
        finally:
            await requester.close()
    ex = asyncio.run(go())
    body = ex.response_body or ""
    cap = profile.max_response_bytes
    # The stored body is the cap plus an explicit truncation marker, never the full ~26 MB stream.
    assert body.endswith(f"[response body truncated at {cap} bytes]")
    assert len(body) <= cap + 100


@pytest.mark.parametrize("path", ["/binary", "/loop", "/reset", "/badlen"])
def test_hostile_responses_return_an_exchange_and_never_raise(hostile, path):
    auth, profile, requester = _requester(hostile)

    async def go():
        try:
            return await requester.send("GET", hostile + path, module="crash-test")
        finally:
            await requester.close()
    started = time.monotonic()
    ex = asyncio.run(go())
    assert ex is not None and time.monotonic() - started < 15
    assert ex.status == 0 or ex.status >= 100 or ex.error


def test_crawl_of_hostile_site_completes_and_observes_the_good_page(hostile):
    auth, profile, requester = _requester(hostile)

    async def go():
        try:
            return await Crawler(requester, auth, profile).run([hostile + "/"])
        finally:
            await requester.close()
    result = asyncio.run(go())
    assert any(p.url.endswith("/") and p.ok for p in result.pages)
