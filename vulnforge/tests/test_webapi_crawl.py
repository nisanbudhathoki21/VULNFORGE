"""HTML discovery for applications without OpenAPI: forms, links, parameters, and non-destructive limits.

The test site is a small in-process server on loopback that is written for these tests, not an existing
lab. It records every request so the tests can check what discovery did and did not send.
"""
import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from vulnforge.core.profiles import get_profile
from vulnforge.webapi import crawl as crawl_mod
from vulnforge.webapi import xss as xss_mod
from vulnforge.webapi.xss_suite import _authorization

from vulnforge.tests._optional import unavailable  # noqa: E402


class _Site(BaseHTTPRequestHandler):
    def log_message(self, *a):  # keep test output quiet
        pass

    def _record(self, method):
        self.server.hits.append((method, self.path))

    def do_GET(self):
        self._record("GET")
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/":
            body = ('<html><body><a href="/search?q=hello">search</a>'
                    '<a href="/about?name=ann">about</a><a href="/logout">log out</a>'
                    '<a href="http://127.0.0.2:%d/x">partner</a>'
                    '<a href="/contact">contact</a></body></html>' % self.server.server_address[1])
        elif u.path == "/search":
            # Unsafe: the query is written into the HTML body unescaped.
            body = "<html><body><p>Results for: %s</p></body></html>" % q.get("q", [""])[0]
        elif u.path == "/about":
            # Safe: the same kind of value is escaped.
            body = "<html><body><p>About %s</p></body></html>" % html.escape(q.get("name", [""])[0])
        elif u.path == "/contact":
            body = ('<html><body><form method="post" action="/contact">'
                    '<input name="name"><textarea name="message"></textarea>'
                    '<input type="submit"></form></body></html>')
        elif u.path == "/logout":
            body = "<html><body>bye</body></html>"
        else:
            self.send_response(404)
            self.end_headers()
            return
        self._send(body)

    def do_POST(self):
        self._record("POST")
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self._send("<html><body>thanks</body></html>")

    def _send(self, body):
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture()
def site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    server.hits = []
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    yield server, base
    server.shutdown()
    server.server_close()


def _requester_for(base, port, max_pages=None):
    import dataclasses
    prof = get_profile("lab")
    if max_pages is not None:
        prof = dataclasses.replace(prof, max_pages=max_pages)
    from vulnforge.http.client import Requester
    auth = _authorization(port)
    return Requester(auth, prof)


def _loop():
    return xss_mod.LoopThread()


def test_crawl_finds_links_forms_and_parameters_without_openapi(site):
    server, base = site
    port = server.server_address[1]
    loop = _loop()
    req = _requester_for(base, port)
    try:
        result = crawl_mod.crawl(loop, req, base, ["/"])
        eps = {(e["method"], e["path"]): e for e in result.endpoints}
        assert [n for n, loc in eps[("GET", "/search")]["params"]] == ["q"]
        assert [n for n, loc in eps[("GET", "/about")]["params"]] == ["name"]
        assert sorted(eps[("POST", "/contact")]["params"]) == [("message", "body"), ("name", "body")]
        assert f"{base}/search?q=hello" in result.pages   # followed link, fetched as a page
    finally:
        loop.run(req.close())
        loop.close()


def test_crawl_never_submits_forms_or_requests_state_changing_paths(site):
    server, base = site
    port = server.server_address[1]
    loop = _loop()
    req = _requester_for(base, port)
    try:
        result = crawl_mod.crawl(loop, req, base, ["/"])
    finally:
        loop.run(req.close())
        loop.close()
    assert all(method == "GET" for method, _ in server.hits), server.hits
    assert not any(path.startswith("/logout") for _, path in server.hits)
    reasons = {s["reason"] for s in result.skipped}
    assert any("state-changing" in r for r in reasons)
    assert any("different origin" in r for r in reasons)


def test_crawl_respects_page_budget(site):
    server, base = site
    port = server.server_address[1]
    loop = _loop()
    req = _requester_for(base, port, max_pages=2)
    try:
        result = crawl_mod.crawl(loop, req, base, ["/"])
    finally:
        loop.run(req.close())
        loop.close()
    assert len(result.pages) <= 2
    assert len(server.hits) <= 2


def test_crawl_reports_script_use_as_unsupported_not_silently(tmp_path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    server.hits = []

    class Scripted(_Site):
        def do_GET(self):
            self._record("GET")
            self._send('<html><body><script>fetch("/api/x")</script><a href="/search?q=a">s</a></body></html>')
    server.RequestHandlerClass = Scripted
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    loop = _loop()
    req = _requester_for(base, port)
    try:
        result = crawl_mod.crawl(loop, req, base, ["/"])
    finally:
        loop.run(req.close())
        loop.close()
        server.shutdown()
        server.server_close()
    assert any("scripts" in u for u in result.unsupported)
    assert [e["path"] for e in result.endpoints] == ["/search"]


def test_xss_investigation_runs_on_crawled_surface_when_openapi_is_absent(site, browser_ready_or_skip, tmp_path):
    server, base = site
    port = server.server_address[1]
    from vulnforge.webapi.browser import ExecutionValidator
    loop = _loop()
    req = _requester_for(base, port)
    try:
        inv = xss_mod.XssInvestigator(base_url=base, requester=req, evidence_dir=tmp_path / "evidence",
                                      source_path=None, loop=loop, crawl_start=["/"])
        with ExecutionValidator() as v:
            summary = inv.investigate(v)
    finally:
        loop.run(req.close())
        loop.close()
    assert summary["discovery"]["mode"] == "crawl"
    by_param = {(r["endpoint"], r["parameter"]): r["classification"] for r in summary["results"]}
    assert by_param[("/search", "q")] == "Confirmed"
    assert by_param[("/about", "name")] == "Rejected"
    # Active POST probes are sent only to the form endpoint under the lab profile; nothing else is posted to.
    assert {p for m, p in server.hits if m == "POST"} <= {"/contact"}
    assert not any(p.startswith("/logout") for _, p in server.hits)


@pytest.fixture()
def browser_ready_or_skip():
    try:
        from vulnforge.webapi.browser import ExecutionValidator
        with ExecutionValidator():
            pass
    except Exception as exc:  # environment without Chromium
        unavailable(f"chromium not available for crawl-based XSS validation ({exc})")

