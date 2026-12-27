"""Payload research engine: corpus, variants, selection, decisions, budgets and fixture-backed execution.

Positive, negative and ambiguous cases run against loopback fixtures (labs/research_fixture.py).
The sender used here refuses any non-loopback URL.
"""
import asyncio
import json
import urllib.error
import urllib.request
from urllib.parse import urlsplit

import pytest

from labs.research_fixture import create_research_server
from vulnforge.research import runner as R
from vulnforge.research import selection as S
from vulnforge.research.corpus import (EXECUTABLE_FAMILIES, FAMILIES, Payload, PROVENANCE, SAFETY_LOW,
                                        generate_variants)


def _run(fn, *args, **kwargs):
    """The runner is async (it awaits an awaitable sender). Tests use a sync sender through this helper."""
    return asyncio.run(fn(*args, **kwargs))


def make_sender(log):
    def send(method, url, headers, body):
        host = urlsplit(url).hostname
        assert host in ("127.0.0.1", "localhost"), f"out-of-scope host {host}"   # scope guard for tests
        log.append((method, url))
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                status, ctype, text = resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            status, ctype, text = exc.code, exc.headers.get("Content-Type", ""), exc.read().decode("utf-8", "replace")
        except OSError as exc:
            return {"status": 0, "content_type": "", "body": "", "error": type(exc).__name__}
        return {"status": status, "content_type": ctype, "body": text, "error": None}
    return send


@pytest.fixture
def servers():
    started = {}

    def start(mode):
        if mode not in started:
            started[mode] = create_research_server(mode, port=0)
        return f"http://127.0.0.1:{started[mode].server_address[1]}"
    yield start
    for s in started.values():
        s.shutdown()
        s.server_close()


# ---------------------------------------------------------------- corpus and variants
def test_every_payload_has_provenance_safety_purpose_and_expected_observable():
    for family, payloads in FAMILIES.items():
        assert payloads, family
        for p in payloads:
            assert p.provenance == PROVENANCE
            assert p.safety == SAFETY_LOW
            assert p.purpose and p.expected_observable and p.context
            assert p.requires_canary is True


def test_only_families_with_decision_logic_are_registered():
    R.assert_registry_consistent()
    assert set(FAMILIES) == EXECUTABLE_FAMILIES == {"reflected-markup", "json-type-confusion"}


def test_variant_generation_is_deterministic_and_unique():
    p = FAMILIES["reflected-markup"][0]
    first = [v.value for v in generate_variants(p)]
    assert first == [v.value for v in generate_variants(p)]
    assert len(first) == len(set(first)) == 5


def test_variants_dedupe_equal_final_values():
    p = Payload("T-1", "reflected-markup", "plain", "d", "html-body", "e")   # every transform leaves "plain" unchanged
    assert [v.transform for v in generate_variants(p)] == ["identity"]


def test_json_family_is_not_percent_encoded():
    for p in FAMILIES["json-type-confusion"]:
        assert [v.transform for v in generate_variants(p)] == ["identity"]


def test_replace_param_keeps_other_parameters_and_places_value_once():
    url = "http://127.0.0.1:9/search?lang=en&q=old&sort=asc"
    out = R._replace_param(url, "q", "a%3Cb")
    assert out == "http://127.0.0.1:9/search?lang=en&sort=asc&q=a%3Cb"   # no double encoding of %XX


# ---------------------------------------------------------------- selection
def test_selection_chooses_reflection_only_for_html_get_query_parameters():
    ctx = S.EndpointContext("http://127.0.0.1/search?q=x", "GET", "q", "query", "x", "text/html; charset=utf-8")
    sel = S.select_families(ctx)
    assert "reflected-markup" in sel.selected
    no_html = S.EndpointContext("http://127.0.0.1/echo-json?q=x", "GET", "q", "query", "x", "application/json")
    sel2 = S.select_families(no_html)
    assert "reflected-markup" not in sel2.selected
    assert "HTML" in sel2.skipped["reflected-markup"]


def test_selection_chooses_type_confusion_for_numeric_or_identifier_json_fields_only():
    numeric = S.EndpointContext("http://127.0.0.1/api/item", "POST", "id", "json", "1", "application/json")
    assert "json-type-confusion" in S.select_families(numeric).selected
    text = S.EndpointContext("http://127.0.0.1/api/comment", "POST", "comment", "json", "hello", "application/json")
    sel = S.select_families(text)
    assert "json-type-confusion" not in sel.selected
    assert "numeric" in sel.skipped["json-type-confusion"]


# ---------------------------------------------------------------- pure decisions
def _obs(**kw):
    base = {"status": 200, "error": None, "content_type": "text/html", "canary_present": True,
            "raw_markup_present": False, "encoded_markup_present": False, "variant_id": "v", "kind": "k"}
    base.update(kw)
    return base


def test_reflection_decision_requires_raw_markup_in_html_only():
    control = _obs(kind="plain-canary-control")
    assert R.decide_reflection(control, [_obs(raw_markup_present=True)]) == ("LIKELY", "v")
    assert R.decide_reflection(control, [_obs(raw_markup_present=True, content_type="text/plain")])[0] == "NOT_REPRODUCED"
    assert R.decide_reflection(control, [_obs(encoded_markup_present=True)])[0] == "NOT_REPRODUCED"
    assert R.decide_reflection(_obs(canary_present=False), [_obs(raw_markup_present=True)])[0] == "NOT_REPRODUCED"
    assert R.decide_reflection(_obs(status=500), [_obs(raw_markup_present=True)])[0] == "INCONCLUSIVE"
    assert R.decide_reflection(control, [_obs(status=500)])[0] == "INCONCLUSIVE"


def test_type_confusion_decision_branches():
    ok = _obs(status=200)
    assert R.decide_type_confusion(ok, ok, _obs(status=500)) == "LIKELY_UNHANDLED_INPUT"
    assert R.decide_type_confusion(ok, ok, _obs(status=400)) == "NOT_REPRODUCED"
    assert R.decide_type_confusion(ok, ok, _obs(status=200)) == "NOT_REPRODUCED"
    assert R.decide_type_confusion(_obs(status=500), ok, _obs(status=500)) == "INCONCLUSIVE"   # baseline broken
    assert R.decide_type_confusion(ok, _obs(status=500), _obs(status=500)) == "INCONCLUSIVE"   # control unstable
    assert R.decide_type_confusion(ok, ok, _obs(error="timeout", status=0)) == "INCONCLUSIVE"


# ---------------------------------------------------------------- fixture execution (positive, negative, ambiguous)
def test_reflection_vulnerable_fixture_is_likely_with_raw_identity_or_normalized_variant(servers):
    log = []
    rec = _run(R.run_reflected_markup, make_sender(log), servers("vulnerable") + "/search?q=start",
                                 "q", FAMILIES["reflected-markup"][0], budget=6)
    assert rec["result"] == "LIKELY"
    assert rec["matched_variant"] == "RM-01/identity"
    assert rec["verification"] == "NOT_VERIFIED"


def test_reflection_patched_fixture_is_not_reproduced_and_shows_encoding(servers):
    log = []
    rec = _run(R.run_reflected_markup, make_sender(log), servers("patched") + "/search?q=start",
                                 "q", FAMILIES["reflected-markup"][0], budget=6)
    assert rec["result"] == "NOT_REPRODUCED"
    probes = rec["observations"][1:]
    assert all(not p["raw_markup_present"] for p in probes)
    assert any(p["encoded_markup_present"] for p in probes)


def test_reflection_not_reproduced_when_parameter_is_ignored_or_not_html(servers):
    rec = _run(R.run_reflected_markup, make_sender([]), servers("vulnerable") + "/plain?q=start", "q",
                                 FAMILIES["reflected-markup"][0])
    assert rec["result"] == "NOT_REPRODUCED"
    rec2 = _run(R.run_reflected_markup, make_sender([]), servers("vulnerable") + "/echo-json?q=start", "q",
                                  FAMILIES["reflected-markup"][0])
    assert rec2["result"] == "NOT_REPRODUCED"    # reflected, but not into an HTML context


def test_reflection_ambiguous_always_500_is_inconclusive(servers):
    rec = _run(R.run_reflected_markup, make_sender([]), servers("always500") + "/search?q=start", "q",
                                 FAMILIES["reflected-markup"][0])
    assert rec["result"] == "INCONCLUSIVE"


def test_type_confusion_vulnerable_fixture_is_likely_unhandled_for_both_payloads(servers):
    base = servers("vulnerable") + "/api/item"
    for payload in FAMILIES["json-type-confusion"]:
        rec = _run(R.run_json_type_confusion, make_sender([]), base, "id", "1", payload)
        assert rec["result"] == "LIKELY_UNHANDLED_INPUT", payload.payload_id
        assert rec["observations"][0]["status"] == 200
        assert rec["observations"][2]["status"] == 500


def test_type_confusion_patched_fixture_is_handled(servers):
    base = servers("patched") + "/api/item"
    for payload in FAMILIES["json-type-confusion"]:
        rec = _run(R.run_json_type_confusion, make_sender([]), base, "id", "1", payload)
        assert rec["result"] == "NOT_REPRODUCED", payload.payload_id
        assert rec["observations"][2]["status"] == 400


def test_type_confusion_ambiguous_always_500_is_inconclusive(servers):
    rec = _run(R.run_json_type_confusion, make_sender([]), servers("always500") + "/api/item", "id", "1",
                                    FAMILIES["json-type-confusion"][0])
    assert rec["result"] == "INCONCLUSIVE"


# ---------------------------------------------------------------- budgets and evidence hygiene
def test_budget_limits_requests_and_reports_unsent_variants(servers):
    log = []
    rec = _run(R.run_reflected_markup, make_sender(log), servers("vulnerable") + "/search?q=start", "q",
                                 FAMILIES["reflected-markup"][0], budget=2)
    assert len(log) == 2                       # control plus one probe
    assert rec["budget"]["used"] == 2
    assert rec["budget"]["variants_not_sent"] == 4


def test_records_never_store_response_bodies(servers):
    rec = _run(R.run_reflected_markup, make_sender([]), servers("vulnerable") + "/search?q=start", "q",
                                 FAMILIES["reflected-markup"][0])
    text = json.dumps(rec)
    assert "Results for" not in text
    for obs in rec["observations"]:
        assert "body" not in obs
    assert rec["provenance"] == PROVENANCE
    assert rec["verification"] == "NOT_VERIFIED"
