"""Pairwise analysis: consistent vs intermittent differences, status instability, drift, and attribution."""
import json

from vulnforge.research.differential import fingerprint
from vulnforge.research.pairwise import input_specific, pairwise


def _o(status, body, idx, eid, ctype="application/json"):
    return {"status": status, "sample_index": idx, "exchange_id": eid,
            "fingerprint": fingerprint(status, ctype, body, {})}


def test_consistent_difference_is_present_in_every_pair():
    controls = [_o(200, '{"item": 2}', i, f"c{i}") for i in range(3)]
    probes = [_o(500, '{"error": "x"}', i, f"p{i}") for i in range(2)]
    r = pairwise(controls, probes)
    status = [d for d in r["differences"] if d["category"] == "STATUS_CHANGED"]
    assert status and status[0]["classification"] == "CONSISTENT" and status[0]["pairs_with"] == 6


def test_intermittent_difference_is_present_in_some_pairs_only():
    controls = [_o(200, '{"item": 2}', i, f"c{i}") for i in range(2)]
    probes = [_o(500, '{"error": "x"}', 0, "p0"), _o(200, '{"item": 2}', 1, "p1")]
    r = pairwise(controls, probes)
    status = [d for d in r["differences"] if d["category"] == "STATUS_CHANGED"][0]
    assert status["classification"] == "INTERMITTENT" and status["pairs_with"] == 2 and status["pairs_total"] == 4


def test_probe_status_instability_is_flagged():
    controls = [_o(200, '{"a":1}', i, f"c{i}") for i in range(2)]
    probes = [_o(500, '{"a":1}', 0, "p0"), _o(400, '{"a":1}', 1, "p1")]
    assert "PROBE_STATUS_UNSTABLE" in pairwise(controls, probes)["status_flags"]


def test_control_status_instability_is_flagged():
    controls = [_o(200, '{"a":1}', 0, "c0"), _o(503, '{"a":1}', 1, "c1")]
    probes = [_o(500, '{"a":1}', 0, "p0")]
    assert "CONTROL_STATUS_UNSTABLE" in pairwise(controls, probes)["status_flags"]


def test_response_drift_is_detected_only_over_enough_monotonic_samples():
    growing = [_o(200, "x" * (10 + 5 * i), i, f"c{i}", "text/plain") for i in range(4)]
    r = pairwise(growing, [_o(200, "x", 0, "p0", "text/plain")])
    assert r["drift"].get("control") == "RESPONSE_DRIFT_INCREASING"
    short = growing[:3]
    assert pairwise(short, [_o(200, "x", 0, "p0", "text/plain")])["drift"].get("control") is None


def test_no_drift_for_a_stationary_group():
    flat = [_o(200, "x" * 20, i, f"c{i}", "text/plain") for i in range(5)]
    assert pairwise(flat, [_o(200, "x" * 20, 0, "p0", "text/plain")])["drift"] == {}


def test_dynamic_values_are_reported_and_are_not_security_relevant():
    controls = [_o(200, '{"seq": %d}' % i, i, f"c{i}") for i in range(2)]
    probes = [_o(200, '{"seq": %d}' % (i + 10), i, f"p{i}") for i in range(2)]
    r = pairwise(controls, probes, dynamic_paths=["$.seq"])
    assert r["dynamic_values"] is True
    dyn = [d for d in r["differences"] if d["category"] == "DYNAMIC_FIELD_VALUE"]
    assert dyn and dyn[0]["security_relevant"] is False


def test_attribution_names_exact_exchange_ids_and_context_without_secret_values():
    controls = [_o(200, '{"a":1}', 0, "exchange-c0")]
    probes = [_o(500, '{"a":1}', 0, "exchange-p0")]
    ctx = {"method": "POST", "endpoint": "http://x/api", "parameter": "id", "payload_id": "JT-01",
           "auth_header_names": ["X-Lab-Auth"]}
    r = pairwise(controls, probes, context=ctx)
    pair = r["pair_index"][0]
    assert pair["control_exchange_id"] == "exchange-c0" and pair["probe_exchange_id"] == "exchange-p0"
    assert r["context"]["auth_header_names"] == ["X-Lab-Auth"]
    assert "lab-token" not in json.dumps(r)


def test_unusable_observations_are_excluded_from_pairs():
    controls = [_o(200, '{"a":1}', 0, "c0"), {"status": 0, "sample_index": 1, "exchange_id": "c1", "fingerprint": None}]
    r = pairwise(controls, [_o(200, '{"a":1}', 0, "p0")])
    assert r["pairs_total"] == 1 and r["control_samples"] == 1


def test_input_specific_difference_appears_for_some_payloads_only():
    def res(cats):
        return {"differences": [{"category": c, "detail": d, "classification": "CONSISTENT"} for c, d in cats]}
    out = input_specific({"JT-01": res([("STATUS_CHANGED", "200 -> 500")]),
                          "JT-02": res([])})
    assert out == [{"category": "STATUS_CHANGED", "detail": "200 -> 500",
                    "payloads_with": ["JT-01"], "payloads_total": 2}]
    assert input_specific({"JT-01": res([("STATUS_CHANGED", "200 -> 500")]),
                           "JT-02": res([("STATUS_CHANGED", "200 -> 500")])}) == []
