"""Runner: repeated probe samples, timing and pairwise attachments, and exact transmission counts.

Fake senders only. Every count below is taken from the fake's own log of requests, not from the runner's report.
"""
import asyncio
import json

from vulnforge.research import runner as R
from vulnforge.research.corpus import FAMILIES

PAYLOADS = list(FAMILIES["json-type-confusion"])
JSON = "application/json"


def _resp(status=200, body='{"item": 7}', duration=3.0):
    return {"status": status, "body": body, "content_type": JSON, "error": None, "exchange_id": "ex",
            "duration_ms": duration, "headers": {}, "redirects": []}


class Fake:
    def __init__(self, pick):
        self.pick = pick
        self.log = []

    async def __call__(self, method, url, headers, body):
        text = body.decode() if body else ""
        self.log.append(text)
        return self.pick(text, len(self.log))


def _kind(text):
    v = json.loads(text)["id"]
    return "control" if v == 2 else "baseline" if v == 7 else "probe"


def _run(fake, **kw):
    kw.setdefault("repeat", True)     # every multi-request test here is an authorized repeat of a POST
    record = {}
    asyncio.run(R.run_json_candidate(fake, "http://lab/api/item", "id", "7", PAYLOADS, record, **kw))
    return record


def test_default_transmission_count_is_unchanged_and_equals_the_logged_requests():
    # Default (no repeat authorization): one probe per payload, no repeat, even when the probe is a 5xx.
    fake = Fake(lambda t, n: _resp(500, '{"error":"x"}') if _kind(t) == "probe" else _resp(200))
    rec = _run(fake, repeat=False)
    assert rec["sent"] == len(fake.log)
    assert len(fake.log) == 2 + 1 * len(PAYLOADS)
    assert all(r["repeat"] == "NOT_AUTHORIZED" for r in rec["payload_runs"] if r["result"] == R.RESULT_LIKELY_UNHANDLED)


def test_authorized_repeat_adds_one_request_per_5xx_payload():
    fake = Fake(lambda t, n: _resp(500, '{"error":"x"}') if _kind(t) == "probe" else _resp(200))
    rec = _run(fake, repeat=True)
    assert rec["sent"] == len(fake.log)
    assert len(fake.log) == 2 + 2 * len(PAYLOADS)


def test_probe_samples_add_exactly_that_many_requests_per_payload():
    fake = Fake(lambda t, n: _resp(500, '{"error":"x"}') if _kind(t) == "probe" else _resp(200))
    rec = _run(fake, probe_samples=3)
    # 2 shared + per payload: probe (1) + repeat (1) + 2 extra samples = 4
    assert len(fake.log) == 2 + 4 * len(PAYLOADS)
    assert rec["sent"] == len(fake.log)
    for run in rec["payload_runs"]:
        assert run["requests"] == 4
        assert run["result"] == R.RESULT_REPRODUCIBLE


def test_intermittent_5xx_across_probe_samples_is_not_reproducible():
    counter = {"n": 0}

    def pick(t, n):
        if _kind(t) != "probe":
            return _resp(200)
        counter["n"] += 1
        return _resp(500 if counter["n"] % 2 else 200, '{"error":"x"}')
    rec = _run(Fake(pick), probe_samples=3, repeat=True)
    for run in rec["payload_runs"]:
        assert run["result"] != R.RESULT_REPRODUCIBLE


def test_probe_timing_and_pairwise_are_attached_and_descriptive():
    fake = Fake(lambda t, n: _resp(500, '{"error":"x"}', 250.0) if _kind(t) == "probe" else _resp(200, duration=3.0))
    rec = _run(fake, timing_samples=5)                  # timing needs its own explicit policy (P1)
    run = rec["payload_runs"][0]
    assert run["timing"]["decision_use"] == "none"
    assert run["pairwise"]["pairs_total"] >= 1
    # 5 probe samples plus the authorized repeat of the 5xx: the repeat is a real timed observation, so it is counted.
    assert run["timing"]["counts"]["control_usable"] == 5 and run["timing"]["counts"]["probe_usable"] == 6
    assert run["timing"]["label"] == "TIMING_SHIFT_CANDIDATE"   # 250 ms probes vs 3 ms control: a candidate, not proof
    assert run["result"] == R.RESULT_REPRODUCIBLE            # the timing label never changed the status-code result


def test_timing_never_changes_the_result():
    # Identical status and body, very different durations: the result must be NOT_REPRODUCIBLE-equivalent.
    fast = Fake(lambda t, n: _resp(200, duration=3.0))
    slow_probe = Fake(lambda t, n: _resp(200, duration=900.0 if _kind(t) == "probe" else 3.0))
    a = _run(fast, probe_samples=2)
    b = _run(slow_probe, probe_samples=2)
    assert [r["result"] for r in a["payload_runs"]] == [r["result"] for r in b["payload_runs"]]
    assert a["payload_runs"] and all(r["result"] == R.RESULT_NOT_REPRODUCED for r in a["payload_runs"])


def test_timing_policy_never_changes_the_result_even_when_it_is_measured():
    # Same status and body everywhere; only durations differ. Timing is measured here, and the result must not move.
    fast = Fake(lambda t, n: _resp(200, duration=3.0))
    slow_probe = Fake(lambda t, n: _resp(200, duration=900.0 if _kind(t) == "probe" else 3.0))
    a = _run(fast, timing_samples=5)
    b = _run(slow_probe, timing_samples=5)
    assert b["payload_runs"][0]["timing"]["label"] == "TIMING_SHIFT_CANDIDATE"
    assert [r["result"] for r in a["payload_runs"]] == [r["result"] for r in b["payload_runs"]]
    assert all(r["result"] == R.RESULT_NOT_REPRODUCED for r in b["payload_runs"])


def test_unstable_control_blocks_all_probes_and_counts_only_shared_requests():
    flip = {"n": 0}

    def pick(t, n):
        if _kind(t) == "control":
            flip["n"] += 1
            return _resp(200 if flip["n"] % 2 else 503)
        return _resp(200)
    fake = Fake(pick)
    rec = _run(fake, samples=3)
    assert all(r["result"] == R.RESULT_INCONCLUSIVE for r in rec["payload_runs"])
    assert not any(_kind(t) == "probe" for t in fake.log)
    assert rec["sent"] == len(fake.log)
