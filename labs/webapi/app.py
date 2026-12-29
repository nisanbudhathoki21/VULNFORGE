"""Synthetic Web/API lab for authorization testing.

Loopback only, in-memory data, fictional accounts. Nothing here reaches the
network beyond the socket it binds, and nothing is a real credential.

Layout (documented so the source-intelligence tests can check it):

* ``/api/v1/users/{id}/profile`` and ``/api/v1/orders/{id}`` are VULNERABLE.
  Both call the shared helper ``_load_object``, which never checks ownership.
* ``/api/v2/users/{id}/profile`` and ``/api/v2/invoices/{id}`` are SECURE.
  Each checks that the caller owns the object or is an admin.
* ``/api/openapi.json`` documents the routes. ``/health`` is public.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

USERS = {
    1: {"id": 1, "username": "alice", "password": "alice-lab-pw", "role": "user"},
    2: {"id": 2, "username": "bob", "password": "bob-lab-pw", "role": "user"},
    3: {"id": 3, "username": "admin", "password": "admin-lab-pw", "role": "admin"},
}

OBJECTS = {
    "users": {
        1: {"id": 1, "owner_id": 1, "email": "alice@lab.invalid", "note": "alice-private-note"},
        2: {"id": 2, "owner_id": 2, "email": "bob@lab.invalid", "note": "bob-private-note"},
    },
    "orders": {
        101: {"id": 101, "owner_id": 1, "item": "alice order"},
        102: {"id": 102, "owner_id": 2, "item": "bob order"},
    },
    "invoices": {
        201: {"id": 201, "owner_id": 1, "amount_cents": 1200},
        202: {"id": 202, "owner_id": 2, "amount_cents": 3400},
    },
}

OPENAPI = {
    "openapi": "3.0.0",
    "info": {"title": "Synthetic lab API", "version": "1"},
    "paths": {
        "/api/v1/users/{id}/profile": {"get": {"security": [{"bearer": []}]}},
        "/api/v1/orders/{id}": {"get": {"security": [{"bearer": []}]}},
        "/api/v2/users/{id}/profile": {"get": {"security": [{"bearer": []}]}},
        "/api/v2/invoices/{id}": {"get": {"security": [{"bearer": []}]}},
        "/health": {"get": {}},
    },
}

# Route table: (path pattern, handler name, object kind). The source-intelligence
# module reads this table and the handler functions from this file.
ROUTES = [
    ("/api/v1/users/{id}/profile", "get_user_profile_v1", "users"),
    ("/api/v1/orders/{id}", "get_order_v1", "orders"),
    ("/api/v2/users/{id}/profile", "get_user_profile_v2", "users"),
    ("/api/v2/invoices/{id}", "get_invoice_v2", "invoices"),
]


def _load_object(kind: str, object_id: int):
    """Shared helper. It returns the record without any authorization check."""
    return OBJECTS[kind].get(object_id)


def get_user_profile_v1(caller, object_id):
    obj = _load_object("users", object_id)
    return (200, obj) if obj else (404, {"error": "not found"})


def get_order_v1(caller, object_id):
    obj = _load_object("orders", object_id)
    return (200, obj) if obj else (404, {"error": "not found"})


def get_user_profile_v2(caller, object_id):
    obj = _load_object("users", object_id)
    if not obj:
        return 404, {"error": "not found"}
    if caller["role"] != "admin" and obj["owner_id"] != caller["id"]:
        return 403, {"error": "forbidden"}
    return 200, obj


def get_invoice_v2(caller, object_id):
    obj = _load_object("invoices", object_id)
    if not obj:
        return 404, {"error": "not found"}
    if caller["role"] != "admin" and obj["owner_id"] != caller["id"]:
        return 403, {"error": "forbidden"}
    return 200, obj


HANDLERS = {
    "get_user_profile_v1": get_user_profile_v1,
    "get_order_v1": get_order_v1,
    "get_user_profile_v2": get_user_profile_v2,
    "get_invoice_v2": get_invoice_v2,
}


def _match(path: str):
    parts = path.strip("/").split("/")
    for pattern, handler, kind in ROUTES:
        pparts = pattern.strip("/").split("/")
        if len(pparts) != len(parts):
            continue
        params = {}
        ok = True
        for p, a in zip(pparts, parts):
            if p.startswith("{") and p.endswith("}"):
                if not a.isdigit():
                    ok = False
                    break
                params[p[1:-1]] = int(a)
            elif p != a:
                ok = False
                break
        if ok:
            return handler, kind, params
    return None


class _Handler(BaseHTTPRequestHandler):
    server_version = "LabAPI/1"

    def log_message(self, fmt, *args):  # keep test output quiet
        return

    def _send(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _caller(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer tok-"):
            return None
        try:
            uid = int(auth[len("Bearer tok-"):])
        except ValueError:
            return None
        return USERS.get(uid)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/health":
            return self._send(200, {"status": "ok"})
        if path == "/api/openapi.json":
            return self._send(200, OPENAPI)
        matched = _match(path)
        if matched is None:
            return self._send(404, {"error": "no route"})
        handler_name, _kind, params = matched
        caller = self._caller()
        if caller is None:
            return self._send(401, {"error": "unauthorized"})
        status, payload = HANDLERS[handler_name](caller, params["id"])
        return self._send(status, payload)

    def do_POST(self):
        path = urlsplit(self.path).path
        if path != "/api/v1/login":
            return self._send(404, {"error": "no route"})
        length = int(self.headers.get("Content-Length", "0") or 0)
        try:
            data = json.loads(self.rfile.read(min(length, 4096)) or b"{}")
        except ValueError:
            return self._send(400, {"error": "bad json"})
        for user in USERS.values():
            if data.get("username") == user["username"] and data.get("password") == user["password"]:
                return self._send(200, {"token": f"tok-{user['id']}"})
        return self._send(401, {"error": "bad credentials"})


def start(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """Start the lab on a loopback address. Port 0 picks a free port (use server.server_port)."""
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("the lab binds to loopback only")
    server = ThreadingHTTPServer((host, port), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


if __name__ == "__main__":
    import sys
    srv = start("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 0)
    print(f"lab listening on http://127.0.0.1:{srv.server_port}", flush=True)
    threading.Event().wait()
