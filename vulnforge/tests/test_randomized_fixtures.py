"""Randomized fixtures: expected dynamics must not look security-relevant, and real changes must.

Two kinds of randomness are used on purpose:
  * SEEDED: `create_research_server(mode, seed=N)` gives the same values on every run (reproducible tests).
  * UNSEEDED: `seed=None` uses random.SystemRandom (operating-system entropy). Tests that use it assert properties
    that hold for every draw, and one test demonstrates that unseeded runs really differ.
Live requests go through the real Requester against loopback fixtures. Nothing here reaches another host.
"""
import asyncio
import json
import random
from types import SimpleNamespace

import pytest

from labs.research_fixture import create_research_server
from vulnforge.core.authorization import AuthorizationContext
from vulnforge.core.profiles import get_profile
from vulnforge.http.client import Requester
from vulnforge.research import runner as R
from vulnforge.research.corpus import FAMILIES
from vulnforge.research.differential import compare, fingerprint
from vulnforge.research.live import requester_sender
from vulnforge.research.stability import assess, collect
from vulnforge.research.timing import analyse as timing_analyse

JSON = {"Content-Type": "application/json"}


def _req(port):
    auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port], allowed_methods=["GET", "POST"],
                                profile_name="lab", allow_private=True, confirmed=True)
    return Requester(auth, get_profile("lab"), timeout=5)


async def _samples(mode, seed, body=b'{"id": 1}', n=4):
    server = create_research_server(mode, seed=seed)
    try:
        port = server.server_address[1]
        out = []
        await collect(requester_sender(_req(port), "rand"), "POST", f"http://127.0.0.1:{port}/api/item", JSON,
                      body, kind="baseline", n=n, out=out)
        return out
    finally:
        server.shutdown()


async def _candidate(mode, seed=None, payload_id="JT-01", samples=3):
    server = create_research_server(mode, seed=seed)
    try:
        port = server.server_address[1]
        payload = next(p for p in FAMILIES["json-type-confusion"] if p.payload_id == payload_id)
        return await R.run_json_candidate(requester_sender(_req(port), "rand"), f"http://127.0.0.1:{port}/api/item",
                                          "id", "1", [payload], {}, samples=samples, repeat=True)
    finally:
        server.shutdown()


def _bodies(mode, seed, n):
    """Response bodies from one server, in order (live, through the Requester)."""
    async def go():
        server = create_research_server(mode, seed=seed)
        try:
            port = server.server_address[1]
            send = requester_sender(_req(port), "rand")
            out = []
            for _ in range(n):
                out.append(await send("POST", f"http://127.0.0.1:{port}/api/item", JSON, b'{"id": 1}'))
            return out
        finally:
            server.shutdown()
    return asyncio.run(go())


# ---------------------------------------------------------------- randomness is real, and reproducible when seeded

def test_unseeded_fixture_really_randomizes_values_between_servers():
    a = _bodies("randomized", None, 1)[0]["body"]
    b = _bodies("randomized", None, 1)[0]["body"]
    da, db = json.loads(a), json.loads(b)
    assert da["id"] != db["id"]                       # two independent unseeded draws
    assert da["score"] != db["score"]
    assert "at" in da and "at" in db


def test_unseeded_fixture_changes_between_requests_on_one_server():
    server = create_research_server("randomized", seed=None)
    try:
        port = server.server_address[1]
        send = requester_sender(_req(port), "rand")

        async def go():
            return [json.loads((await send("POST", f"http://127.0.0.1:{port}/api/item", JSON, b'{"id": 1}'))["body"])
                    for _ in range(3)]
        seq = asyncio.run(go())
    finally:
        server.shutdown()
    assert len({d["id"] for d in seq}) == 3


def test_seeded_fixture_is_reproducible_across_servers():
    a = [json.loads(x["body"]) for x in _bodies("randomized", 3, 2)]
    b = [json.loads(x["body"]) for x in _bodies("randomized", 3, 2)]
    for x, y in zip(a, b):
        assert x["id"] == y["id"] and x["score"] == y["score"] and x["items"] == y["items"]


def test_different_seeds_give_different_values():
    a = json.loads(_bodies("randomized", 3, 1)[0]["body"])
    b = json.loads(_bodies("randomized", 4, 1)[0]["body"])
    assert a["id"] != b["id"]


# ---------------------------------------------------- the classifier separates expected dynamics from real changes

def test_randomized_values_are_classified_as_dynamic_not_as_deterministic_or_blocking():
    obs = asyncio.run(_samples("randomized", 3))
    verdict = assess(obs, requested=4)
    assert verdict["verdict"] == "DYNAMIC_FIELDS"
    assert verdict["decision_blocked"] is False
    assert "$.score" in verdict["dynamic_paths"]


def test_variable_size_padding_is_classified_as_dynamic_and_not_blocking():
    obs = asyncio.run(_samples("variable-size", None))
    verdict = assess(obs, requested=4)
    assert verdict["verdict"] == "DYNAMIC_FIELDS"
    assert "$.pad" in verdict["dynamic_paths"]
    assert verdict["decision_blocked"] is False


def test_dynamic_only_differences_between_control_and_baseline_are_not_security_relevant():
    rec = asyncio.run(_candidate("randomized", seed=3))
    bvc = rec["payload_runs"][0]["differential"]["baseline_vs_control"]
    assert bvc["comparable"] is True
    assert [d for d in bvc["differences"] if d["security_relevant"]] == []


def test_real_status_change_is_security_relevant_even_when_the_body_is_randomized():
    rec = asyncio.run(_candidate("randomized", seed=3))
    run = rec["payload_runs"][0]
    assert run["result"] == R.RESULT_REPRODUCIBLE
    pvc = run["differential"]["probe_vs_control"]["differences"]
    status = [d for d in pvc if d["category"] == "STATUS_CHANGED"]
    assert status and status[0]["security_relevant"] is True
    assert [d for d in pvc if d["category"] == "DYNAMIC_FIELD_VALUE" and d["security_relevant"]] == []


def test_intermittent_status_blocks_the_probe_with_an_exact_request_count():
    # Seed 1 gives baseline statuses [503, 200, 200, ...]: the baseline is unstable and no probe may be sent.
    rec = asyncio.run(_candidate("intermittent-random", seed=1, samples=3))
    stab = rec["stability"]["baseline"]
    assert stab["verdict"] == "STATUS_UNSTABLE" and stab["decision_blocked"] is True
    run = rec["payload_runs"][0]
    assert run["result"] == R.RESULT_INCONCLUSIVE
    assert run["observations"] == [] and run["requests"] == 0
    assert rec["sent"] == 2 * 3                                    # baseline + control only, all counted


def test_intermittent_status_is_not_reported_as_a_finding_even_for_a_vulnerable_style_probe():
    rec = asyncio.run(_candidate("intermittent-random", seed=2, samples=3))
    assert rec["payload_runs"][0]["result"] != R.RESULT_REPRODUCIBLE
    assert rec["payload_runs"][0]["result"] != R.RESULT_LIKELY_UNHANDLED


# ------------------------------------------------ randomized generators at the unit level (seeded and unseeded)

def _random_document(rng, *, token=None, status_seed=None):
    """A JSON body with dynamic fields drawn from `rng`. Security-relevant fields are fixed unless passed in."""
    doc = {"item": 7, "name": "widget", "tags": ["a", "b"][: rng.randint(1, 2)],
           "id": "%08x-%04x-4%03x-8%03x-%012x" % (rng.getrandbits(32), rng.getrandbits(16), rng.getrandbits(12),
                                                  rng.getrandbits(12), rng.getrandbits(48)),
           "at": "2026-12-%02dT%02d:%02d:%02dZ" % (rng.randint(1, 28), rng.randint(0, 23), rng.randint(0, 59),
                                                   rng.randint(0, 59)),
           "seq": rng.randint(0, 10 ** 6), "pad": "x" * rng.randint(0, 300)}
    if token is not None:
        doc["session"] = token
    return doc


@pytest.mark.parametrize("source", ["seeded", "unseeded"])
def test_random_dynamic_documents_produce_no_security_relevant_difference(source):
    rng = random.Random(1234) if source == "seeded" else random.SystemRandom()
    docs = [json.dumps(_random_document(rng)) for _ in range(12)]
    fps = [fingerprint(200, "application/json", d, {}) for d in docs]
    dyn = ["$.seq", "$.id", "$.at", "$.pad"]
    for fp in fps[1:]:
        diffs = compare(fps[0], fp, dyn)["differences"]
        assert [d for d in diffs if d["security_relevant"]] == []


@pytest.mark.parametrize("source", ["seeded", "unseeded"])
def test_random_documents_with_a_changed_token_are_security_relevant(source):
    rng = random.Random(99) if source == "seeded" else random.SystemRandom()
    a = json.dumps(_random_document(rng, token="sess=AAAA1111BBBB2222CCCC3333"))
    b = json.dumps(_random_document(rng, token="sess=ZZZZ9999YYYY8888XXXX7777"))
    diffs = compare(fingerprint(200, "application/json", a, {}), fingerprint(200, "application/json", b, {}),
                    ["$.seq", "$.id", "$.at", "$.pad"])["differences"]
    assert any(d["category"] == "TOKEN_LIKE_VALUE_CHANGED" and d["security_relevant"] for d in diffs)


@pytest.mark.parametrize("source", ["seeded", "unseeded"])
def test_random_documents_with_a_changed_status_are_security_relevant(source):
    rng = random.Random(5) if source == "seeded" else random.SystemRandom()
    d = json.dumps(_random_document(rng))
    diffs = compare(fingerprint(200, "application/json", d, {}), fingerprint(500, "application/json", d, {}),
                    ["$.seq", "$.id", "$.at", "$.pad"])["differences"]
    assert any(x["category"] == "STATUS_CHANGED" and x["security_relevant"] for x in diffs)


# ------------------------------------------------------------------------------------------ timing with live noise

def _timed_live(mode, n):
    async def go():
        server = create_research_server(mode)
        try:
            port = server.server_address[1]
            send = requester_sender(_req(port), "timing")
            out = []
            for i in range(n):
                ex = await send("POST", f"http://127.0.0.1:{port}/api/item", JSON, b'{"id": 1}')
                out.append((float(ex["duration_ms"]), f"{mode}-{i}"))
            return out
        finally:
            server.shutdown()
    return asyncio.run(go())


def test_slow_unhandled_path_is_a_timing_candidate_only_and_never_a_verdict():
    # timing-leak: every probe-type body takes about 250 ms longer than the control. Timing is descriptive only.
    rnd = _timed_live("timing-leak", 6)
    server = create_research_server("timing-leak")
    try:
        port = server.server_address[1]
        send = requester_sender(_req(port), "timing")

        async def go():
            ctrl, probe = [], []
            for i in range(6):
                c = await send("POST", f"http://127.0.0.1:{port}/api/item", JSON, b'{"id": 2}')
                ctrl.append((float(c["duration_ms"]), f"c{i}"))
                p = await send("POST", f"http://127.0.0.1:{port}/api/item", JSON, b'{"id": [1]}')
                probe.append((float(p["duration_ms"]), f"p{i}"))
            return ctrl, probe
        ctrl, probe = asyncio.run(go())
    finally:
        server.shutdown()
    assert rnd
    result = timing_analyse(ctrl, probe)
    assert result["label"] == "TIMING_SHIFT_CANDIDATE"
    assert result["decision_use"] == "none"
    assert "result" not in result and "verdict" not in result


def test_symmetric_timing_noise_is_not_reported_as_a_shift():
    server = create_research_server("timing-noise")
    try:
        port = server.server_address[1]
        send = requester_sender(_req(port), "timing")

        async def go():
            ctrl, probe = [], []
            for i in range(8):
                c = await send("POST", f"http://127.0.0.1:{port}/api/item", JSON, b'{"id": 2}')
                ctrl.append((float(c["duration_ms"]), f"c{i}"))
                p = await send("POST", f"http://127.0.0.1:{port}/api/item", JSON, b'{"id": [1]}')
                probe.append((float(p["duration_ms"]), f"p{i}"))
            return ctrl, probe
        ctrl, probe = asyncio.run(go())
    finally:
        server.shutdown()
    result = timing_analyse(ctrl, probe)
    assert result["label"] != "TIMING_SHIFT_CANDIDATE"
