"""Differential comparison: pure-function tests. Fixtures are synthetic; no network."""
import json

from vulnforge.research.differential import (
    compare, control_is_stable, fingerprint, json_shape, normalize_text, timing_summary,
)


def test_dynamic_tokens_are_normalized_so_noise_is_not_a_difference():
    a = '{"id":"1b4e28ba-2fa1-11d2-883f-0016d3cca427","at":"2026-12-27T10:00:00Z","csrf":"abcdef1234567890"}'
    b = '{"id":"9f0c1e22-7d7a-4a1b-b0f1-0e4f3b7c1a2d","at":"2026-12-28T11:30:05+05:45","csrf":"zzzzzzzz99999999"}'
    assert normalize_text(a) == normalize_text(b)
    assert fingerprint(200, "application/json", a)["normalized_digest"] == fingerprint(200, "application/json", b)["normalized_digest"]


def test_real_content_change_is_detected_after_normalization():
    fa = fingerprint(200, "text/plain", "hello user alice")
    fb = fingerprint(200, "text/plain", "hello user bob")
    assert compare(fa, fb)["normalized_body_equal"] is False


def test_json_shape_records_paths_and_types_without_values():
    shape = json_shape('{"item": 7, "owner": {"email": "a@example.com"}, "tags": ["x"]}')
    assert shape == {"$": "object", "$.item": "number", "$.owner": "object", "$.owner.email": "string",
                     "$.tags": "array", "$.tags[]": "string"}
    assert "a@example.com" not in json.dumps(shape)


def test_non_json_body_has_no_shape():
    assert json_shape("<html>x</html>") is None
    assert compare(fingerprint(200, "text/html", "<p>a</p>"), fingerprint(200, "text/html", "<p>a</p>"))["json_shape_diff"] is None


def test_shape_diff_reports_added_removed_and_type_changes():
    a = fingerprint(200, "application/json", '{"item": 7, "n": 1}')
    b = fingerprint(500, "application/json", '{"error": "internal", "n": "1"}')
    d = compare(a, b)
    assert d["status"] == {"baseline": 200, "other": 500, "equal": False}
    assert d["json_shape_diff"] == {"added": ["$.error"], "removed": ["$.item"], "type_changed": ["$.n"]}


def test_security_header_differences_are_named_and_values_limited():
    a = fingerprint(200, "text/html", "x", {"Content-Security-Policy": "default-src 'self'", "Location": "/secret?t=abc"})
    b = fingerprint(200, "text/html", "x", {"Location": "/other?t=xyz"})
    d = compare(a, b)
    assert "content-security-policy" in d["security_header_differences"]
    assert "location" in d["security_header_differences"]
    assert "abc" not in json.dumps(a) and "xyz" not in json.dumps(b)   # Location is presence-only


def test_control_stability_requires_same_status_and_normalized_body():
    first = fingerprint(200, "application/json", '{"at":"2026-01-01T00:00:00Z"}')
    second = fingerprint(200, "application/json", '{"at":"2027-02-02T10:10:10Z"}')
    third = fingerprint(500, "application/json", '{"at":"2026-01-01T00:00:00Z"}')
    assert control_is_stable(first, second) is True
    assert control_is_stable(first, third) is False


def test_timing_is_information_only():
    summary = timing_summary([10.0, 12.5, 11.0])
    assert summary["n"] == 3 and summary["decision_use"] == "none"
    assert timing_summary([])["n"] == 0
