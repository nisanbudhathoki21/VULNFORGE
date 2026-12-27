"""Differential classification: pure-function tests of what is reported, what is excluded, and what is never hidden."""
import json

from vulnforge.research.differential import (
    compare, fingerprint, json_document, set_digest_key_for_tests,
)


def _cats(diff):
    return {d["category"]: d["security_relevant"] for d in diff["differences"]}


def test_identical_responses_have_no_differences():
    f = fingerprint(200, "application/json", '{"item": 7}')
    d = compare(f, dict(f))
    assert d["differences"] == [] and d["security_relevant"] is False


def test_status_change_is_security_relevant_and_named():
    d = compare(fingerprint(200, "application/json", '{"a":1}'), fingerprint(500, "application/json", '{"a":1}'))
    assert _cats(d) == {"STATUS_CHANGED": True}


def test_size_change_alone_is_reported_but_not_security_relevant():
    d = compare(fingerprint(200, "text/plain", "abc"), fingerprint(200, "text/plain", "abcdefgh"))
    assert _cats(d) == {"SIZE_CHANGED": False, "BODY_CHANGED": False}      # reported, not security-relevant


def test_content_type_change_is_security_relevant():
    d = compare(fingerprint(200, "application/json", "{}"), fingerprint(200, "text/html", "{}"))
    assert _cats(d)["CONTENT_TYPE_CHANGED"] is True


def test_uuid_timestamp_hex_only_changes_are_dynamic_pattern_not_security_relevant():
    a = fingerprint(200, "text/plain", "id 1b4e28ba-2fa1-11d2-883f-0016d3cca427 at 2026-01-01T00:00:00Z")
    b = fingerprint(200, "text/plain", "id 9f0c1e22-7d7a-4a1b-b0f1-0e4f3b7c1a2d at 2026-02-02T10:10:10Z")
    d = compare(a, b)
    assert _cats(d) == {"DYNAMIC_PATTERN_ONLY": False}


def test_token_like_change_is_never_normalized_away():
    a = fingerprint(200, "text/plain", "session=abcdef123456 ok")
    b = fingerprint(200, "text/plain", "session=zyxwvu987654 ok")
    d = compare(a, b)
    assert "TOKEN_LIKE_VALUE_CHANGED" in _cats(d) and _cats(d)["TOKEN_LIKE_VALUE_CHANGED"] is True
    assert d["normalized_body_equal"] is True          # the normalized view is equal; the token view is not


def test_redirect_hop_change_is_security_relevant_and_destinations_are_digested():
    a = fingerprint(200, "text/html", "x", redirects=[])
    b = fingerprint(200, "text/html", "x", redirects=[{"status_code": 302, "destination": "https://app/login?t=SECRET123",
                                                       "host_change": False}])
    d = compare(a, b)
    assert _cats(d)["REDIRECT_CHANGED"] is True
    assert "SECRET123" not in json.dumps(b)


def test_json_path_added_removed_and_type_changed():
    a = fingerprint(200, "application/json", '{"item": 7, "n": 1}')
    b = fingerprint(200, "application/json", '{"error": "x", "n": "1"}')
    cats = _cats(compare(a, b))
    assert cats["JSON_PATH_ADDED"] is True and cats["JSON_PATH_REMOVED"] is True and cats["JSON_TYPE_CHANGED"] is True


def test_value_change_on_a_stable_field_is_reported_but_not_security_relevant():
    a = fingerprint(200, "application/json", '{"item": 7}')
    b = fingerprint(200, "application/json", '{"item": 8}')
    assert _cats(compare(a, b)) == {"JSON_VALUE_CHANGED": False}


def test_dynamic_paths_excluded_from_value_comparison_but_not_from_type_comparison():
    a = fingerprint(200, "application/json", '{"seq": 1, "n": 1}')
    b = fingerprint(200, "application/json", '{"seq": 2, "n": "1"}')
    d = compare(a, b, dynamic_paths=["$.seq", "$.n"])
    cats = _cats(d)
    assert cats.get("DYNAMIC_FIELD_VALUE") is False          # $.seq value change excluded
    assert cats["JSON_TYPE_CHANGED"] is True                  # type change at a dynamic path is still reported
    assert d["dynamic_paths_excluded"] == ["$.n", "$.seq"]


def test_security_headers_are_named_and_values_are_digested_not_stored():
    a = fingerprint(200, "text/html", "x", {"Content-Security-Policy": "default-src 'self'"})
    b = fingerprint(200, "text/html", "x", {})
    d = compare(a, b)
    assert "content-security-policy" in d["security_header_differences"]
    assert _cats(d)["SECURITY_HEADER_CHANGED"] is True
    assert "default-src" not in json.dumps(a)


def test_set_cookie_presence_is_reported_and_cookie_value_is_not_stored():
    a = fingerprint(200, "text/html", "x", {"Set-Cookie": "sid=TOPSECRETCOOKIE; Path=/"})
    b = fingerprint(200, "text/html", "x", {})
    d = compare(a, b)
    assert _cats(d)["SET_COOKIE_PRESENCE_CHANGED"] is True
    assert "TOPSECRETCOOKIE" not in json.dumps(a)


def test_nested_structures_are_walked_with_paths():
    doc = json_document('{"a": {"b": {"c": [{"d": true}]}}}')
    assert doc["shape"]["$.a.b.c[].d"] == "bool"


def test_large_arrays_are_bounded_and_flagged_truncated():
    body = json.dumps({"items": list(range(500))})
    doc = json_document(body)
    assert doc["truncated"] is True
    assert doc["values"]["$.items#len"] and len([p for p in doc["shape"] if p.startswith("$.items[]")]) <= 5


def test_length_change_in_large_array_is_visible_through_the_length_digest():
    a = fingerprint(200, "application/json", json.dumps({"items": list(range(10))}))
    b = fingerprint(200, "application/json", json.dumps({"items": list(range(11))}))
    assert a["json_values"]["$.items#len"] != b["json_values"]["$.items#len"]


def test_missing_field_is_reported_as_removed_path():
    a = fingerprint(200, "application/json", '{"item": 7, "owner": {"id": 1}}')
    b = fingerprint(200, "application/json", '{"item": 7}')
    d = compare(a, b)
    assert "$.owner" in [x["detail"] for x in d["differences"] if x["category"] == "JSON_PATH_REMOVED"]


def test_digests_depend_on_the_process_key():
    from vulnforge.research import differential as D
    body = '{"item": 7}'
    saved = D._KEY
    original = fingerprint(200, "application/json", body)["raw_digest"]
    set_digest_key_for_tests(b"a-different-key-for-this-test-only-xx")
    try:
        assert fingerprint(200, "application/json", body)["raw_digest"] != original
    finally:
        set_digest_key_for_tests(saved)


def test_fingerprint_contains_no_response_text_values():
    fp = fingerprint(200, "application/json", '{"email": "person@example.com", "note": "hunter2-secret"}')
    dumped = json.dumps(fp)
    assert "person@example.com" not in dumped and "hunter2-secret" not in dumped
