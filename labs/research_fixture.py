"""Local research fixture (loopback only). Modes:

- vulnerable: /search reflects the query after NFKC normalization, without encoding (normalization bug).
              /api/item crashes (HTTP 500) on a JSON array or object in the `id` field.
- patched:    /search escapes after normalization. /api/item returns 400 for an unexpected JSON type.
- always500:  /api/item and /search return 500 for every request (ambiguous endpoint).

Also: "/" is an HTML page with one JSON-encoded form (POST /api/item, numeric field `id`, example value 7).
flaky-once: the first unexpected-type probe returns 500 and later ones return 400 (a single, non-repeating 5xx).
/plain ignores the query (not reflected); /echo-json reflects the query into JSON, not HTML.
"""
import html
import json
import threading
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


def create_research_server(mode: str, port: int = 0):
    if mode not in {"vulnerable", "patched", "always500", "flaky-once"}:
        raise ValueError(mode)
    probes = {"unexpected": 0}  # flaky-once: counts unexpected-type probes only

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep test output quiet
            pass

        def _send(self, status, ctype, body):
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            parts = urlsplit(self.path)
            q = parse_qs(parts.query, keep_blank_values=True).get("q", [""])[0]
            if parts.path == "/search":
                if mode == "always500":
                    return self._send(500, "text/html", "<h1>error</h1>")
                if mode == "vulnerable":
                    shown = unicodedata.normalize("NFKC", q)
                else:
                    shown = html.escape(unicodedata.normalize("NFKC", q))
                return self._send(200, "text/html; charset=utf-8",
                                  f"<html><body><p>Results for {shown}</p></body></html>")
            if parts.path == "/":
                page = ('<html><body><a href="/plain">plain</a>'
                        '<form method="post" action="/api/item" enctype="application/json">'
                        '<input name="id" value="7"></form></body></html>')
                return self._send(200, "text/html; charset=utf-8", page)
            if parts.path == "/plain":
                return self._send(200, "text/html", "<html><body><p>Static page</p></body></html>")
            if parts.path == "/echo-json":
                return self._send(200, "application/json", json.dumps({"echo": q}))
            return self._send(404, "text/plain", "not found")

        def do_POST(self):
            parts = urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", "replace")
            if parts.path != "/api/item":
                return self._send(404, "text/plain", "not found")
            if mode == "always500":
                return self._send(500, "application/json", '{"error":"internal"}')
            try:
                value = json.loads(raw).get("id")
            except (ValueError, AttributeError):
                return self._send(400, "application/json", '{"error":"bad json"}')
            if isinstance(value, bool) or not isinstance(value, (int, str)):
                if mode == "flaky-once":
                    probes["unexpected"] += 1
                    if probes["unexpected"] == 1:
                        return self._send(500, "application/json", '{"error":"internal"}')
                    return self._send(400, "application/json", '{"error":"id must be a number"}')
                if mode == "patched":
                    return self._send(400, "application/json", '{"error":"id must be a number"}')
                # vulnerable: unhandled type in the lookup code path
                return self._send(500, "application/json", '{"error":"internal"}')
            return self._send(200, "application/json", json.dumps({"item": value}))

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
