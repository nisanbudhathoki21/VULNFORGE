"""Baseline stability: sampling, retry policy, and assessment labels. Fake senders only; no network."""
import asyncio
import json

import pytest

from vulnforge.research import stability as S


def _ex(status=200, body='{"item": 7}', ctype="application/json", error=None, duration=5.0, headers=None, redirects=None):
    return {"status": status, "body": body, "content_type": ctype, "error": error, "exchange_id": "ex-1",
            "duration_ms": duration, "headers": headers or {}, "redirects": redirects or []}


def _run(responses, n, method="GET", retries=0):
    queue = list(responses)
    calls = []

    async def send(m, url, headers, body):
        calls.append(m)
        return queue.pop(0) if queue else _ex()

    out = []
    asyncio.run(S.collect(send, method, "http://x/", {}, None, kind="baseline", n=n, out=out, retries=retries))
    return out, calls


def _assess(responses, n=None):
    out, _ = _run(responses, n or len(responses))
    return S.assess(out, requested=n or len(responses))


# ------------------------------------------------------------ sampling
def test_collect_sends_exactly_n_requests():
    out, calls = _run([_ex(), _ex(), _ex()], 3)
    assert len(out) == 3 and len(calls) == 3


def test_samples_are_bounded():
    with pytest.raises(S.ConfigError):
        S.validate_samples(0)
    with pytest.raises(S.ConfigError):
        S.validate_samples(S.MAX_SAMPLES + 1)
    with pytest.raises(S.ConfigError):
        S.validate_samples(True)            # bool is not an integer count
    assert S.validate_samples(S.MAX_SAMPLES) == S.MAX_SAMPLES


def test_timeout_is_an_error_observation_not_a_usable_sample():
    out, _ = _run([_ex(status=0, body="", error="timeout", ctype="")], 1)
    assert out[0]["error"] == "timeout" and out[0]["fingerprint"] is None


def test_retry_allowed_for_idempotent_transport_error():
    out, calls = _run([_ex(status=0, body="", error="timeout", ctype=""), _ex()], 1, method="GET", retries=1)
    assert len(calls) == 2 and [o["attempt"] for o in out] == [0, 1]
    assert out[1]["fingerprint"] is not None


def test_no_retry_for_state_changing_method_even_after_transport_error():
    out, calls = _run([_ex(status=0, body="", error="timeout", ctype=""), _ex()], 1, method="POST", retries=3)
    assert len(calls) == 1 and out[0]["error"] == "timeout"


def test_no_retry_after_a_5xx_response_because_it_is_data():
    out, calls = _run([_ex(status=500, body="{}")], 1, method="GET", retries=2)
    assert len(calls) == 1 and out[0]["status"] == 500


def test_interrupted_collection_keeps_partial_observations():
    queue = [_ex(), _ex()]
    out = []

    async def send(m, url, headers, body):
        if not queue:
            raise RuntimeError("budget exhausted")
        return queue.pop(0)

    with pytest.raises(RuntimeError):
        asyncio.run(S.collect(send, "GET", "http://x/", {}, None, kind="baseline", n=3, out=out))
    assert len(out) == 2                    # what was done is kept; nothing is invented


# ------------------------------------------------------------ assessment labels
def test_one_sample_is_not_measured():
    r = _assess([_ex()], n=1)
    assert r["verdict"] == "NOT_MEASURED" and r["confidence"] == "NONE" and r["decision_blocked"] is False


def test_identical_samples_are_deterministic_with_moderate_confidence_at_three():
    r = _assess([_ex(), _ex(), _ex()])
    assert r["verdict"] == "DETERMINISTIC" and r["confidence"] == "MODERATE" and r["decision_blocked"] is False


def test_two_identical_samples_are_low_confidence():
    r = _assess([_ex(), _ex()])
    assert r["verdict"] == "DETERMINISTIC" and r["confidence"] == "LOW"


def test_high_confidence_is_never_produced():
    labels = set()
    for responses in ([_ex()] * 4, [_ex(body='{"a":1}'), _ex(body='{"a":2}')]):
        labels.add(_assess(responses)["confidence"])
    assert "HIGH" not in labels


def test_status_instability_blocks_decisions():
    r = _assess([_ex(), _ex(status=503, body="{}"), _ex()])
    assert r["verdict"] == "STATUS_UNSTABLE" and r["decision_blocked"] is True and r["confidence"] == "NONE"


def test_content_type_instability():
    r = _assess([_ex(ctype="application/json"), _ex(ctype="text/html", body="<p>x</p>")])
    assert r["verdict"] == "CONTENT_TYPE_UNSTABLE" and r["decision_blocked"] is True


def test_shape_instability_is_recorded_but_does_not_block_the_status_rule():
    r = _assess([_ex(body='{"item": 7}'), _ex(body='{"item": 7, "extra": 1}')])
    assert r["verdict"] == "SHAPE_UNSTABLE" and r["decision_blocked"] is False and r["confidence"] == "NONE"


def test_header_instability_is_recorded():
    r = _assess([_ex(headers={"Content-Security-Policy": "a"}), _ex(headers={})])
    assert r["verdict"] == "HEADER_UNSTABLE" and r["decision_blocked"] is False


def test_redirect_instability_is_recorded():
    hop = [{"status_code": 302, "destination": "https://a/login", "host_change": False}]
    r = _assess([_ex(redirects=hop), _ex(redirects=[])])
    assert r["verdict"] == "REDIRECT_UNSTABLE"


def test_token_like_change_blocks_and_is_security_relevant():
    r = _assess([_ex(body="session=aaaaaaaa1 ok"), _ex(body="session=bbbbbbbb2 ok")])
    assert r["verdict"] == "TOKEN_LIKE_VALUE_UNSTABLE" and r["decision_blocked"] is True


def test_uuid_only_variance_is_dynamic_pattern_only():
    r = _assess([_ex(body="id 1b4e28ba-2fa1-11d2-883f-0016d3cca427"),
                 _ex(body="id 9f0c1e22-7d7a-4a1b-b0f1-0e4f3b7c1a2d")])
    assert r["verdict"] == "DYNAMIC_PATTERN_ONLY" and r["decision_blocked"] is False


def test_counter_field_is_named_as_dynamic_path():
    r = _assess([_ex(body='{"item": 7, "seq": 1}'), _ex(body='{"item": 7, "seq": 2}'),
                 _ex(body='{"item": 7, "seq": 3}')])
    assert r["verdict"] == "DYNAMIC_FIELDS" and r["dynamic_paths"] == ["$.seq"]
    assert r["confidence"] == "MODERATE"


def test_non_json_variance_is_body_unstable_with_no_named_fields():
    r = _assess([_ex(body="<p>a</p>", ctype="text/html"), _ex(body="<p>b</p>", ctype="text/html")])
    assert r["verdict"] == "BODY_UNSTABLE" and r["dynamic_paths"] == []


def test_errors_reduce_usable_samples_and_block():
    r = _assess([_ex(), _ex(status=0, body="", error="timeout", ctype=""), _ex(status=0, body="", error="timeout", ctype="")])
    assert r["verdict"] == "INSUFFICIENT_SAMPLES" and r["decision_blocked"] is True
    assert len(r["errors"]) == 2 and r["usable"] == 1


def test_interrupted_assessment_is_insufficient_and_blocked():
    out, _ = _run([_ex()], 1)
    r = S.assess(out, requested=3, interrupted=True)
    assert r["verdict"] == "INSUFFICIENT_SAMPLES" and r["interrupted"] is True and r["decision_blocked"] is True


def test_timing_is_information_only():
    r = _assess([_ex(duration=10.0), _ex(duration=12.0), _ex(duration=11.0)])
    assert r["timing"]["decision_use"] == "none"


def test_assessment_output_contains_no_response_text():
    r = _assess([_ex(body='{"email": "person@example.com"}'), _ex(body='{"email": "other@example.com"}')])
    assert "example.com" not in json.dumps(r)
