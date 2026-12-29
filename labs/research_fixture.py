"""Local research fixture (loopback only). Modes:

Original modes (unchanged behaviour):
- vulnerable: /search reflects the query after NFKC normalization, without encoding (normalization bug).
              /api/item crashes (HTTP 500) on a JSON array or object in the `id` field.
- patched:    /search escapes after normalization. /api/item returns 400 for an unexpected JSON type.
- always500:  /api/item and /search return 500 for every request (ambiguous endpoint).
- flaky-once: the first unexpected-type probe returns 500 and later ones return 400 (a single, non-repeating 5xx).

Differential and stability modes (all deterministic; counters, not random numbers):
- dynamic:              valid responses carry a request counter `seq` (not normalized), a timestamp and a UUID.
                        Unexpected types return 500, as in vulnerable.
- intermittent-baseline every second valid request returns 503 (status instability on identical requests).
- drift-shape:          every second valid response has one extra key (shape instability, status stable).
- redirect-on-error:    an unexpected type returns 302 to /login (handled; redirect and content type change).
- partial-shape:        an unexpected type returns 200 without the `item` key (removed path, no status change).
- auth-gated:           every request without `X-Lab-Auth: lab-token` returns 401. With it, behaves like vulnerable.
- slow:                 an unexpected type sleeps 1.5 s before returning 500 (exceeds a 0.5 s client timeout).
- header-drift:         valid responses set Content-Security-Policy; unexpected types return 400 without it.

/ is an HTML page with one JSON-encoded form (POST /api/item, numeric field `id`, example value 7).
/plain ignores the query (not reflected); /echo-json reflects the query into JSON, not HTML; /login is a plain page.
"""
import datetime
import html
import json
import random
import threading
import time
import unicodedata
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MODES = {"vulnerable", "patched", "always500", "flaky-once",
         "dynamic", "intermittent-baseline", "drift-shape", "redirect-on-error", "partial-shape",
         "auth-gated", "slow", "header-drift",
         # Randomized behaviour. Each uses a seeded generator when `seed` is given, and the operating system's
         # entropy (random.SystemRandom) when it is not, so unseeded runs really differ.
         "randomized", "intermittent-random", "variable-size",
         # Timing behaviour. Durations come from the server side only.
         "timing-leak", "timing-noise",
         # Deterministic timing and transport modes for the sampling-policy and safe-execution tests.
         "timing-spike",      # the first unexpected-type probe is slow (400 ms); the rest are fast
         "timing-only",       # unexpected-type probes are slow (250 ms) but handled with 400 (no 5xx)
         "drop-every-third"}  # every third POST /api/item closes the connection without a response
INTERMITTENT_503_PROBABILITY = 0.3
CSP = "default-src 'self'"


def create_research_server(mode: str, port: int = 0, seed=None, on_post=None):
    """Start a loopback fixture. `server.hits` counts requests RECEIVED (the ground truth for transmission tests).

    `on_post(count)` runs after each POST body is read and before it is answered; `count` is the 1-based number of
    POST /api/item requests received so far. Tests use it to stop a scan at an exact request.
    """
    if mode not in MODES:
        raise ValueError(mode)
    counters = {"unexpected": 0, "valid": 0, "posts": 0}
    hits = {"GET": 0, "POST": 0}
    lock = threading.Lock()
    rng = random.Random(seed) if seed is not None else random.SystemRandom()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep test output quiet
            pass

        def _send(self, status, ctype, body, extra=None):
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for name, value in (extra or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            with lock:
                hits["GET"] += 1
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
            if parts.path == "/login":
                return self._send(200, "text/html", "<html><body><p>Sign in</p></body></html>")
            if parts.path == "/echo-json":
                return self._send(200, "application/json", json.dumps({"echo": q}))
            return self._send(404, "text/plain", "not found")

        def do_POST(self):
            parts = urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", "replace")
            with lock:
                hits["POST"] += 1
            if parts.path != "/api/item":
                return self._send(404, "text/plain", "not found")
            with lock:
                counters["posts"] += 1
                post_count = counters["posts"]
            if on_post is not None:
                on_post(post_count)
            if mode == "drop-every-third" and post_count % 3 == 0:
                self.close_connection = True          # no response: the client sees a transport error
                return
            if mode == "timing-noise":
                with lock:
                    delay = rng.uniform(0.0, 0.06)
                time.sleep(delay)                      # symmetric server-side jitter, all requests
            if mode == "timing-leak":
                with lock:
                    delay = 0.020 + rng.uniform(0.0, 0.004)
                time.sleep(delay)                      # fixed 20 ms base + small jitter on every request (control noise fix)
            if mode == "always500":
                return self._send(500, "application/json", '{"error":"internal"}')
            if mode == "auth-gated" and self.headers.get("X-Lab-Auth") != "lab-token":
                return self._send(401, "application/json", '{"error":"unauthorized"}')
            try:
                value = json.loads(raw).get("id")
            except (ValueError, AttributeError):
                return self._send(400, "application/json", '{"error":"bad json"}')
            if isinstance(value, bool) or not isinstance(value, (int, str)):
                return self._unexpected(value)
            with lock:
                counters["valid"] += 1
                n = counters["valid"]
                roll = rng.random()
            if mode == "intermittent-baseline" and n % 2 == 0:
                return self._send(503, "application/json", '{"error":"busy"}')
            if mode == "intermittent-random" and roll < INTERMITTENT_503_PROBABILITY:
                return self._send(503, "application/json", '{"error":"busy"}')
            body = {"item": value}
            extra = {}
            if mode == "randomized":
                with lock:
                    ident = uuid.UUID(int=rng.getrandbits(128), version=4)
                    score = rng.random()
                    items = [rng.randint(0, 999) for _ in range(rng.randint(1, 6))]
                body.update({"id": str(ident), "score": round(score, 6), "items": items,
                             "at": datetime.datetime.now(datetime.timezone.utc).isoformat()})
            if mode == "variable-size":
                with lock:
                    pad = "x" * rng.randint(0, 400)
                body["pad"] = pad
            if mode == "dynamic":
                body.update({"seq": n, "at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                             "req": str(uuid.uuid4())})
            if mode == "drift-shape" and n % 2 == 0:
                body["extra"] = 1
            if mode == "header-drift":
                extra["Content-Security-Policy"] = CSP
            return self._send(200, "application/json", json.dumps(body), extra)

        def _unexpected(self, value):
            if mode == "flaky-once":
                with lock:
                    counters["unexpected"] += 1
                    first = counters["unexpected"] == 1
                if first:
                    return self._send(500, "application/json", '{"error":"internal"}')
                return self._send(400, "application/json", '{"error":"id must be a number"}')
            if mode == "patched":
                return self._send(400, "application/json", '{"error":"id must be a number"}')
            if mode == "partial-shape":
                return self._send(200, "application/json", '{"error":"id must be a number"}')
            if mode == "redirect-on-error":
                return self._send(302, "text/plain", "", {"Location": "/login"})
            if mode == "slow":
                time.sleep(1.5)
                return self._send(500, "application/json", '{"error":"internal"}')
            if mode == "timing-leak":
                time.sleep(0.25)                       # the unexpected-type path is slow (the leak)
                return self._send(500, "application/json", '{"error":"internal"}')
            if mode == "timing-spike":
                with lock:
                    counters["unexpected"] += 1
                    first = counters["unexpected"] == 1
                if first:
                    time.sleep(0.4)                    # one slow observation among fast ones
                return self._send(500, "application/json", '{"error":"internal"}')
            if mode == "timing-only":
                time.sleep(0.25)                       # slow, but handled: a 400, not a 5xx
                return self._send(400, "application/json", '{"error":"id must be a number"}')
            if mode == "timing-noise":
                return self._send(500, "application/json", '{"error":"internal"}')
            if mode == "header-drift":
                return self._send(400, "application/json", '{"error":"id must be a number"}')
            # vulnerable, dynamic, intermittent-baseline, drift-shape, auth-gated: unhandled type in the lookup path
            return self._send(500, "application/json", '{"error":"internal"}')

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.hits = hits
    server.counters = counters
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
