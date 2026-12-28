"""Runner stage: shared baseline, request counts, blocking, and the boundary between differences and verdicts.

Fake senders only. Each test counts the requests it made, so the budget claims are checked, not assumed.
"""
import asyncio
import json

import pytest

from vulnforge.research import runner as R
from vulnforge.research.corpus import FAMILIES
from vulnforge.research.layers import build_layers, check_layers
from vulnforge.research.stability import ConfigError

PAYLOADS = list(FAMILIES["json-type-confusion"])
JSON = "application/json"


def _resp(status=200, body='{"item": 7}', ctype=JSON, error=None, headers=None, redirects=None):
    return {"status": status, "body": body, "content_type": ctype, "error": error, "exchange_id": "ex",
            "duration_ms": 3.0, "headers": headers or {}, "redirects": redirects or []}


class Fake:
    """Returns responses chosen by the request body. Records every request it receives."""

    def __init__(self, pick, limit=None):
        self.pick = pick
        self.calls = []
        self.limit = limit

    async def __call__(self, method, url, headers, body):
        if self.limit is not None and len(self.calls) >= self.limit:
            raise RuntimeError("request budget exhausted")
        self.calls.append((method, body.decode() if body else None))
        return self.pick(body.decode(), len([c for c in self.calls]))


def _kind(body):
    v = json.loads(body)["id"]
    return "control" if v == 2 else "baseline" if v == 7 else "probe"


def _run(fake, *, samples=1, repeat=True, payloads=None):
    record = R._record("json-type-confusion", PAYLOADS[0], "http://x/api/item", "id")
    asyncio.run(R.run_json_candidate(fake, "http://x/api/item", "id", "7", payloads or PAYLOADS, record,
                                     samples=samples, repeat=repeat))
    return record


def _probe_status_pick(probe_status, probe_body='{"error":"x"}'):
    def pick(body, _):
        kind = _kind(body)
        if kind == "probe":
            return _resp(probe_status, probe_body)
        return _resp(200)
    return pick


# -------------------------------------------------------------- request counts and sharing
def test_default_candidate_sends_six_requests_for_two_payloads():
    fake = Fake(_probe_status_pick(500))
    rec = _run(fake, samples=1, repeat=True)
    assert len(fake.calls) == 6                      # baseline, control, then (probe, repeat) x 2
    assert rec["sent"] == 6
    assert [r["result"] for r in rec["payload_runs"]] == ["REPRODUCIBLE_UNHANDLED_INPUT"] * 2


def test_baseline_and_control_are_sent_once_not_once_per_payload():
    fake = Fake(_probe_status_pick(400))
    _run(fake, samples=1, repeat=False)
    bodies = [b for _, b in fake.calls]
    assert sum(1 for b in bodies if _kind(b) == "baseline") == 1
    assert sum(1 for b in bodies if _kind(b) == "control") == 1


def test_request_count_scales_with_samples():
    # Repeated samples of a POST are repeated state-changing requests: refused without the operator's opt-in.
    refused = Fake(_probe_status_pick(400))
    try:
        _run(refused, samples=3, repeat=False)
        raise AssertionError("3 samples without repeat_authorized must be refused")
    except ConfigError:
        pass
    assert refused.calls == []                                # nothing transmitted
    authorized = Fake(_probe_status_pick(400))
    _run(authorized, samples=3, repeat=True)
    # 3 baseline + 3 control + 1 probe per payload. A repeat is sent only after a 5xx probe, and this probe is a 400.
    assert len(authorized.calls) == 2 * 3 + 2 * 1


def test_probes_are_not_sent_when_the_baseline_is_unstable():
    seq = iter([200, 503, 200])

    def pick(body, _):
        kind = _kind(body)
        if kind == "baseline":
            return _resp(next(seq))
        return _resp(200) if kind == "control" else _resp(500)

    fake = Fake(pick)
    rec = _run(fake, samples=3, repeat=True)
    assert all(_kind(b) != "probe" for _, b in fake.calls)   # no probe was sent
    assert len(fake.calls) == 6
    assert rec["stability"]["baseline"]["verdict"] == "STATUS_UNSTABLE"
    assert all(r["result"] == "INCONCLUSIVE" for r in rec["payload_runs"])
    assert all("STATUS_UNSTABLE" in r["reason"] for r in rec["payload_runs"])


def test_baseline_error_blocks_probes_and_is_recorded_not_converted():
    def pick(body, _):
        if _kind(body) == "baseline":
            return _resp(status=0, body="", error="timeout", ctype="")
        return _resp(200) if _kind(body) == "control" else _resp(500)

    fake = Fake(pick)
    rec = _run(fake, samples=1, repeat=True)
    assert all(_kind(b) != "probe" for _, b in fake.calls)
    assert all(r["result"] == "INCONCLUSIVE" for r in rec["payload_runs"])
    assert rec["baseline_samples"][0]["error"] == "timeout"


def test_probe_error_is_inconclusive_not_a_5xx_result():
    def pick(body, _):
        return _resp(status=0, body="", error="timeout", ctype="") if _kind(body) == "probe" else _resp(200)

    rec = _run(Fake(pick), samples=1, repeat=True)
    assert all(r["result"] == "INCONCLUSIVE" for r in rec["payload_runs"])
    assert all(r["requests"] == 1 for r in rec["payload_runs"])     # no repeat after an errored probe


def test_single_5xx_that_does_not_repeat_is_potential_not_reproducible():
    seq = iter([500, 400])

    def pick(body, _):
        return _resp(next(seq)) if _kind(body) == "probe" else _resp(200)

    rec = _run(Fake(pick), samples=1, repeat=True, payloads=PAYLOADS[:1])
    assert rec["payload_runs"][0]["result"] == "LIKELY_UNHANDLED_INPUT"


def test_budget_exhaustion_keeps_every_observation_made_so_far():
    fake = Fake(_probe_status_pick(500), limit=3)
    record = R._record("json-type-confusion", PAYLOADS[0], "http://x/api/item", "id")
    with pytest.raises(RuntimeError):
        asyncio.run(R.run_json_candidate(fake, "http://x/api/item", "id", "7", PAYLOADS, record, samples=1))
    assert len(record["baseline_samples"]) == 1 and len(record["control_samples"]) == 1
    assert len(fake.calls) == 3                               # the scan stops; nothing is invented after it


# -------------------------------------------------------------- differences never decide
def test_shape_change_on_probe_with_handled_status_is_not_reproducible():
    rec = _run(Fake(_probe_status_pick(200, '{"error": "x"}')), samples=1, repeat=True)
    run = rec["payload_runs"][0]
    assert run["result"] == "NOT_REPRODUCED"
    cats = {d["category"] for d in run["differential"]["probe_vs_control"]["differences"]}
    assert {"JSON_PATH_REMOVED", "JSON_PATH_ADDED"} <= cats      # the difference is recorded...
    assert run["differential"]["probe_vs_control"]["security_relevant"] is True


def test_redirect_and_content_type_change_is_recorded_and_not_a_verdict():
    hop = [{"status_code": 302, "destination": "http://x/login", "host_change": False}]

    def pick(body, _):
        if _kind(body) == "probe":
            return _resp(200, "<html>login</html>", ctype="text/html", redirects=hop)
        return _resp(200)

    rec = _run(Fake(pick), samples=1, repeat=True)
    run = rec["payload_runs"][0]
    assert run["result"] == "NOT_REPRODUCED"
    cats = {d["category"] for d in run["differential"]["probe_vs_control"]["differences"]}
    assert {"REDIRECT_CHANGED", "CONTENT_TYPE_CHANGED"} <= cats


def test_status_difference_without_5xx_never_yields_an_unhandled_result():
    rec = _run(Fake(_probe_status_pick(400)), samples=1, repeat=True)
    assert all(r["result"] == "NOT_REPRODUCED" for r in rec["payload_runs"])


# -------------------------------------------------------------- layers and invariants
def _good_record():
    rec = _run(Fake(_probe_status_pick(500)), samples=1, repeat=True)
    return rec


def test_consistent_record_has_no_layer_violations():
    rec = _good_record()
    assert check_layers(rec) == []


def test_layers_state_that_differentials_do_not_decide():
    rec = _good_record()
    layers = build_layers(rec)
    assert layers["differential"]["decision_use"] == "none"
    assert layers["raw_observation"]["bodies_stored"] is False
    assert layers["reproduction"]["basis"].startswith("HTTP status codes")


def test_invariant_flags_unhandled_result_without_a_5xx():
    rec = _good_record()
    rec["payload_runs"][0]["observations"] = [o for o in rec["payload_runs"][0]["observations"]
                                              if int(o.get("status") or 0) < 500]
    problems = check_layers(rec)
    assert any("without a 5xx" in p for p in problems)


def test_invariant_flags_stored_bodies_and_confirmed():
    rec = _good_record()
    rec["observations"] = [{**rec["observations"][0], "body": "secret page"}]
    rec["result_state"] = "CONFIRMED"
    problems = check_layers(rec)
    assert "CONFIRMED was produced" in problems
    assert any("body is stored" in p for p in problems)


def test_records_carry_no_response_body_text():
    rec = _run(Fake(_probe_status_pick(500, '{"email": "person@example.com"}')), samples=2, repeat=True)
    assert "person@example.com" not in json.dumps(rec)


def test_sample_counts_are_recorded_for_stability():
    rec = _run(Fake(_probe_status_pick(500)), samples=2, repeat=True)
    assert rec["stability"]["baseline"]["requested"] == 2
    assert rec["stability"]["baseline"]["usable"] == 2
