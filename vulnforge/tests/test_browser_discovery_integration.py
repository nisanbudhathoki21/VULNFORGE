import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.authorization import AuthorizationContext
from vulnforge.core.profiles import get_profile
from vulnforge.engine.browser_discovery import GovernedBrowserDiscovery
from vulnforge.http.client import Requester


class SpaFixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            body = b"<!doctype html><html><body><script>fetch('/api/profile').then(r => r.json()).then(x => document.body.dataset.loaded = x.ok)</script></body></html>"
            ctype = "text/html; charset=utf-8"
        elif self.path == "/api/profile":
            body = json.dumps({"ok": True, "user": "synthetic"}).encode()
            ctype = "application/json"
        else:
            body = b"not found"
            ctype = "text/plain"
        self.send_response(200 if self.path in {"/", "/api/profile"} else 404)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def test_live_spa_fetch_is_captured_through_governed_requester():
    try:
        server = ThreadingHTTPServer(("127.0.0.1", 0), SpaFixtureHandler)
    except OSError as exc:
        pytest.skip(f"local HTTP fixture unavailable: {type(exc).__name__}")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    target = f"http://127.0.0.1:{server.server_port}/"
    authorization = AuthorizationContext(
        allowed_hosts=["127.0.0.1"], allowed_ports=[server.server_port],
        profile_name="lab", allow_private=True, confirmed=True,
    )
    async def execute():
        requester = Requester(authorization, get_profile("lab"))
        try:
            runner = GovernedBrowserDiscovery(requester, authorization, target, max_requests=12, max_pages=1, settle_ms=500)
            record = await runner.run()
            exchanges = list(requester.exchanges)
            return record, exchanges
        finally:
            await requester.close()

    try:
        try:
            record, exchanges = asyncio.run(execute())
        except RuntimeError as exc:
            if "executable" in str(exc).lower() or "chromium" in str(exc).lower():
                pytest.skip(f"Chromium is unavailable: {type(exc).__name__}")
            raise
        assert record["status"] == "OBSERVED"
        assert any(item["path_template"] == "/api/profile" for item in record["discovered_endpoints"])
        assert record["finding_promoted"] is False
        assert all(exchange.module == "browser-workflow" for exchange in exchanges)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
