"""Synthetic reflected-XSS lab (loopback only, no real data, no outbound network).

Each route reflects one input location into one output context. Some routes are
deliberately vulnerable, some are bypassable, and some are secure. The ground truth
for every (endpoint, parameter) pair is in ``expected.json`` next to this file.

Layout:
* ``layout()`` is a shared rendering helper. It inserts its ``content`` argument
  without escaping. Three routes pass user input to it directly (root cause: layout).
* ``/api/v1/encoded`` escapes before calling ``layout()``, so no unsafe path reaches it.
* ``/api/v1/sanitized`` removes only ``<script>`` blocks, which leaves event-handler
  breakouts intact.
* ``/api/v1/strong`` removes ``<``, ``>``, and quotes, so the text context is inert.
* ``/api/v1/json-embed`` escapes ``<`` inside a JSON data block that is never executed.
* ``/api/v1/csp`` is unsafe but sends a ``script-src 'self'`` policy. Its execution is blocked.
* ``/api/v1/plain`` is unsafe but served as text/plain, so it is never rendered as HTML.
"""
from __future__ import annotations

import html
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

CSP_STRICT = "script-src 'self'"


def layout(title, content):
    """Shared rendering helper. VULNERABLE: content is inserted as trusted HTML."""
    return ("<!doctype html><html><head><meta charset=utf-8><title>" + title + "</title></head>"
            "<body><main>" + content + "</main></body></html>")


class MiniApp:
    def __init__(self):
        self.routes = []

    def _add(self, method, path, params, headers=None):
        def deco(fn):
            self.routes.append({"method": method, "path": path, "handler": fn.__name__,
                                "fn": fn, "params": params, "headers": headers or {}})
            return fn
        return deco

    def get(self, path, params=(), headers=None):
        return self._add("GET", path, list(params), headers)

    def post(self, path, params=(), headers=None):
        return self._add("POST", path, list(params), headers)


app = MiniApp()
HTML = "text/html; charset=utf-8"


@app.get("/api/v1/search", params=[("q", "query")])
def search_v1(p):
    return 200, HTML, layout("Search", p["q"])


@app.get("/api/v1/profile/{name}", params=[("name", "path")])
def profile_v1(p):
    return 200, HTML, layout("Profile", p["name"])


@app.get("/api/v1/news/{slug}", params=[("slug", "path")])
def news_v1(p):
    return 200, HTML, layout("News", p["slug"])


@app.get("/api/v1/greet", params=[("name", "query")])
def greet_v1(p):
    return 200, HTML, f'<!doctype html><html><body><input value="{p["name"]}"></body></html>'


@app.get("/api/v1/link", params=[("next", "query")])
def link_v1(p):
    return 200, HTML, f'<!doctype html><html><body><a href="{p["next"]}">continue</a></body></html>'


@app.get("/api/v1/js", params=[("cb", "query")])
def js_v1(p):
    return 200, HTML, f'<!doctype html><html><body><script>var cb = "{p["cb"]}";</script></body></html>'


@app.get("/api/v1/note", params=[("note", "query")])
def note_v1(p):
    return 200, HTML, f"<!doctype html><html><body><textarea>{p['note']}</textarea></body></html>"


@app.get("/api/v1/style", params=[("c", "query")])
def style_v1(p):
    return 200, HTML, f"<!doctype html><html><head><style>p {{ color: {p['c']}; }}</style></head><body></body></html>"


@app.get("/api/v1/comment", params=[("c", "query")])
def comment_v1(p):
    return 200, HTML, f"<!doctype html><html><body><!-- note: {p['c']} --></body></html>"


@app.get("/api/v1/event", params=[("h", "query")])
def event_v1(p):
    return 200, HTML, f'<!doctype html><html><body><button onclick="{p["h"]}">go</button></body></html>'


@app.get("/api/v1/ua", params=[("X-Display-Name", "header")])
def ua_v1(p):
    return 200, HTML, f"<!doctype html><html><body><span>{p['X-Display-Name']}</span></body></html>"


@app.post("/api/v1/feedback", params=[("message", "body")])
def feedback_v1(p):
    return 200, HTML, f'<!doctype html><html><body><p class="thanks">Thanks, you wrote: {p["message"]}</p></body></html>'


@app.get("/api/v1/encoded", params=[("q", "query")])
def encoded_v1(p):
    return 200, HTML, layout("Search", html.escape(p["q"]))


@app.get("/api/v1/sanitized", params=[("q", "query")])
def sanitized_v1(p):
    cleaned = re.sub(r"(?is)<script.*?>.*?</script>", "", p["q"])
    return 200, HTML, layout("Search", cleaned)


@app.get("/api/v1/strong", params=[("q", "query")])
def strong_v1(p):
    cleaned = re.sub(r"[<>\"'`]", "", p["q"])
    return 200, HTML, layout("Search", cleaned)


@app.get("/api/v1/echo", params=[("q", "query")])
def echo_v1(p):
    return 200, HTML, layout("Echo", p["q"].replace("<", "&lt;").replace(">", "&gt;"))


@app.get("/api/v1/json-embed", params=[("q", "query")])
def json_v1(p):
    payload = json.dumps({"q": p["q"]}).replace("<", "\\u003c")
    return 200, HTML, f'<!doctype html><html><body><script type="application/json" id="cfg">{payload}</script></body></html>'


@app.get("/api/v1/csp", params=[("q", "query")], headers={"Content-Security-Policy": CSP_STRICT})
def csp_v1(p):
    return 200, HTML, layout("Search", p["q"])


@app.get("/api/v1/plain", params=[("q", "query")])
def plain_v1(p):
    return 200, "text/plain; charset=utf-8", "You searched for: " + p["q"]


@app.get("/api/v1/mixed", params=[("q", "query")])
def mixed_v1(p):
    return 200, HTML, f'<p data-safe="{html.escape(p["q"])}">x</p><main>{p["q"]}</main>'


@app.get("/api/v1/sq-attr", params=[("v", "query")])
def sq_v1(p):
    return 200, HTML, f"<!doctype html><html><body><input value='{p['v'].replace(chr(34), '&quot;')}'></body></html>"


@app.get("/api/v1/uq-attr", params=[("v", "query")])
def uq_v1(p):
    return 200, HTML, f"<!doctype html><html><body><input value={p['v']}></body></html>"


@app.get("/api/v1/word-filter", params=[("q", "query")])
def filter_v1(p):
    filtered = re.sub(r"(?i)onload|onerror|onmouseover|<script", "", p["q"])
    return 200, HTML, f"<!doctype html><html><body><main>{filtered}</main></body></html>"


@app.get("/api/v1/csp-unsafe", params=[("q", "query")], headers={"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"})
def cspu_v1(p):
    return 200, HTML, layout("Search", p["q"])


@app.get("/api/v1/json-api", params=[("q", "query")])
def jsonapi_v1(p):
    return 200, "application/json", '{"q": "' + p["q"] + '"}'


@app.get("/api/v1/template", params=[("q", "query")])
def tpl_v1(p):
    return 200, HTML, f"<!doctype html><html><body><script>var t = `{p['q']}`;</script></body></html>"


@app.get("/api/v1/line-comment", params=[("q", "query")])
def lc_v1(p):
    return 200, HTML, f"<!doctype html><html><body><script>\n// note {p['q']}\n</script></body></html>"


def openapi_doc():
    paths = {}
    for r in app.routes:
        op = {"parameters": []}
        form = {}
        for name, loc in r["params"]:
            if loc == "body":
                form[name] = {"type": "string"}
            else:
                op["parameters"].append({"name": name, "in": loc, "required": loc == "path",
                                         "schema": {"type": "string"}})
        if form:
            op["requestBody"] = {"content": {"application/x-www-form-urlencoded": {
                "schema": {"type": "object", "properties": form}}}}
        paths.setdefault(r["path"], {})[r["method"].lower()] = op
    return {"openapi": "3.0.0", "info": {"title": "Synthetic XSS lab", "version": "1"}, "paths": paths}


_TEMPLATE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _match(method, path):
    parts = path.strip("/").split("/")
    for r in app.routes:
        if r["method"] != method:
            continue
        pparts = r["path"].strip("/").split("/")
        if len(pparts) != len(parts):
            continue
        values, ok = {}, True
        for tpl, actual in zip(pparts, parts):
            actual = unquote(actual)
            m = _TEMPLATE.fullmatch(tpl)
            if m:
                values[m.group(1)] = actual
            elif tpl != actual:
                ok = False
                break
        if ok:
            return r, values
    return None, None


class _Handler(BaseHTTPRequestHandler):
    server_version = "XssLab/1"

    def log_message(self, fmt, *args):
        return

    def _send(self, status, ctype, body, extra=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _dispatch(self, method):
        parts = urlsplit(self.path)
        if method == "GET" and parts.path == "/api/openapi.json":
            return self._send(200, "application/json", json.dumps(openapi_doc()))
        r, values = _match(method, parts.path)
        if r is None:
            return self._send(404, "text/plain", "no route")
        query = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        form = {}
        if method == "POST":
            length = min(int(self.headers.get("Content-Length", "0") or 0), 4096)
            form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace"),
                                                 keep_blank_values=True).items()}
        inputs = {}
        for name, loc in r["params"]:
            if loc == "path":
                inputs[name] = values.get(name, "")
            elif loc == "query":
                inputs[name] = query.get(name, "")
            elif loc == "header":
                inputs[name] = self.headers.get(name, "")
            elif loc == "body":
                inputs[name] = form.get(name, "")
        status, ctype, body = r["fn"](inputs)
        return self._send(status, ctype, body, r["headers"])

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


def start(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("the lab binds to loopback only")
    server = ThreadingHTTPServer((host, port), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


if __name__ == "__main__":
    import sys
    srv = start("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 0)
    print(f"xss lab listening on http://127.0.0.1:{srv.server_port}", flush=True)
    threading.Event().wait()
