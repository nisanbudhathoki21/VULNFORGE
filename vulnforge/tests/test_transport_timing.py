"""Transport timing and POST accounting against a real local lab server (no mocked transport).

* wire_ms measures only the outbound attempt. limiter_wait_ms holds the scanner's own pacing and penalty wait.
  Before this fix, duration_ms included the penalty wait, so a probe after two 5xx responses looked slow for reasons
  that had nothing to do with the target.
* A POST whose connection is dropped is sent exactly once. The budget counts exactly the attempts the server received.
"""
import asyncio
import time

from labs.research_fixture import create_research_server
from vulnforge.core.authorization import AuthorizationContext
from vulnforge.core.profiles import get_profile
from vulnforge.http.client import Requester


def _requester(port, methods=("GET", "POST")):
    auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port], allowed_methods=list(methods),
                                profile_name="lab", allow_private=True, confirmed=True)
    return Requester(auth, get_profile("lab"), timeout=5)


def test_wire_time_excludes_the_scanners_own_penalty_wait():
    server = create_research_server("vulnerable")
    try:
        port = server.server_address[1]
        req = _requester(port)
        # Simulate the rate limiter's penalty after server errors: the next attempt must wait ~0.6 s before sending.
        req.limiter._penalty_until = time.monotonic() + 0.6
        ex = asyncio.run(req.send("POST", f"http://127.0.0.1:{port}/api/item", body='{"id": [1]}',
                                  headers={"Content-Type": "application/json"}, module="transport-test"))
        assert ex.error is None and ex.status == 500
        assert ex.limiter_wait_ms >= 500, ex.limiter_wait_ms          # the penalty was observed and recorded
        assert ex.wire_ms is not None and ex.wire_ms < 300, ex.wire_ms  # the server took only a few milliseconds
        assert ex.duration_ms >= ex.limiter_wait_ms                    # duration_ms keeps its old, end-to-end meaning
    finally:
        server.shutdown()


def test_post_with_dropped_connection_is_sent_once_and_counted_once():
    server = create_research_server("drop-every-third")
    try:
        port = server.server_address[1]
        req = _requester(port)
        results = [asyncio.run(req.send("POST", f"http://127.0.0.1:{port}/api/item", body='{"id": %d}' % i,
                                        headers={"Content-Type": "application/json"}, module="transport-test"))
                   for i in range(1, 4)]
        assert [r.error is None for r in results] == [True, True, False]   # the third connection was dropped
        assert results[2].wire_ms is not None                               # the attempt was timed even though it failed
        assert server.hits["POST"] == 3, server.hits                        # one receive per send: no POST retry
        assert req.budget.sent == 3                                         # the budget counts real attempts only
    finally:
        server.shutdown()
