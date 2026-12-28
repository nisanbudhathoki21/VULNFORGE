"""Batch 3: passive content analyzers. Positive, negative, ambiguous, malformed and redaction cases."""
from __future__ import annotations

import base64
import json
from types import SimpleNamespace

import pytest

from vulnforge.core.models import HttpExchange, Signal
from vulnforge.plugins.passive.html_comments import HtmlCommentDisclosurePlugin
from vulnforge.plugins.passive.jwt_structure import JwtStructurePlugin
from vulnforge.plugins.passive.mixed_content import MixedContentPlugin
from vulnforge.plugins.passive.source_map import SourceMapExposurePlugin


def _b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def _token(header, payload, signature="c2lnbmF0dXJl") -> str:
    return f"{_b64(header)}.{_b64(payload)}.{signature}"


def _ex(url="https://app.test/page", body="", ctype="text/html", status=200, headers=None):
    hdrs = {"content-type": ctype}
    hdrs.update(headers or {})
    return HttpExchange(method="GET", url=url, status=status, response_body=body, response_headers=hdrs)


def _ctx(exchanges=(), signals=()):
    return SimpleNamespace(requester=SimpleNamespace(exchanges=list(exchanges)), pages=[],
                           signals=list(signals), findings=[])


# --- JWT -------------------------------------------------------------------

def test_jwt_alg_none_is_reported_high_without_storing_token():
    token = _token({"alg": "none", "typ": "JWT"}, {"sub": "42", "exp": 9999999999})
    findings = JwtStructurePlugin().run(_ctx([_ex(body=f'{{"token":"{token}"}}', ctype="application/json")]))
    assert [f.title for f in findings] == ["Unsigned JWT (alg none) observed in response"]
    assert findings[0].severity == "high" and findings[0].status == "CANDIDATE"
    assert token not in str([f.to_dict() for f in findings])          # token value never stored
    assert findings[0].cwe == "CWE-347"


def test_healthy_signed_token_with_exp_is_negative_control():
    token = _token({"alg": "RS256"}, {"sub": "42", "exp": 9999999999})
    assert JwtStructurePlugin().run(_ctx([_ex(body=token)])) == []


def test_authentication_token_without_exp_is_low_severity():
    token = _token({"alg": "HS256"}, {"sub": "42", "role": "admin"})
    findings = JwtStructurePlugin().run(_ctx([_ex(body=token)]))
    assert [f.title for f in findings] == ["Authentication JWT without expiration claim observed"]
    assert findings[0].severity == "low" and findings[0].cwe == "CWE-613"


def test_token_with_empty_signature_on_non_none_alg():
    token = _token({"alg": "HS256"}, {"sub": "1", "exp": 9999999999}, signature="")
    findings = JwtStructurePlugin().run(_ctx([_ex(body=token)]))
    assert [f.title for f in findings] == ["JWT without signature segment observed in response"]


def test_ambiguous_jwt_shaped_text_that_is_not_json_is_ignored():
    assert JwtStructurePlugin().run(_ctx([_ex(body="eyJnotjson.eyJalsobroken.sig")])) == []


def test_non_auth_payload_without_exp_is_not_reported():
    token = _token({"alg": "HS256"}, {"theme": "dark"})
    assert JwtStructurePlugin().run(_ctx([_ex(body=token)])) == []


def test_jwt_in_response_header_is_checked():
    token = _token({"alg": "none"}, {"sub": "1", "exp": 1})
    findings = JwtStructurePlugin().run(_ctx([_ex(headers={"X-Debug-Token": token})]))
    assert findings and "header" in findings[0].description


# --- HTML comments -----------------------------------------------------------

def test_password_assignment_in_comment_is_reported_and_masked():
    body = "<html><!-- db_password = hunter2secret --><body>x</body></html>"
    findings = HtmlCommentDisclosurePlugin().run(_ctx([_ex(body=body)]))
    assert len(findings) == 1 and findings[0].cwe == "CWE-615"
    assert "hunter2secret" not in findings[0].description
    assert "hunter2secret" not in str([f.to_dict() for f in findings])


def test_private_key_marker_in_comment_is_reported():
    body = "<html><!-- -----BEGIN RSA PRIVATE KEY----- --></html>"
    assert len(HtmlCommentDisclosurePlugin().run(_ctx([_ex(body=body)]))) == 1


def test_ordinary_comments_about_password_reset_are_negative():
    body = "<html><!-- the password reset page is at /reset; token field is hidden --></html>"
    assert HtmlCommentDisclosurePlugin().run(_ctx([_ex(body=body)])) == []


def test_placeholder_values_are_ambiguous_and_ignored():
    body = "<html><!-- api_key: ********  password=changeme  secret: <your-secret> --></html>"
    assert HtmlCommentDisclosurePlugin().run(_ctx([_ex(body=body)])) == []


def test_conditional_comments_are_excluded():
    body = "<html><!--[if IE]>password = verysecretvalue<![endif]--></html>"
    assert HtmlCommentDisclosurePlugin().run(_ctx([_ex(body=body)])) == []


def test_non_html_bodies_are_not_scanned():
    body = "<!-- password = verysecretvalue -->"
    assert HtmlCommentDisclosurePlugin().run(_ctx([_ex(body=body, ctype="application/json")])) == []


# --- Mixed content -----------------------------------------------------------

def test_http_script_on_https_page_is_medium():
    body = '<html><script src="http://cdn.test/app.js"></script></html>'
    findings = MixedContentPlugin().run(_ctx([_ex(body=body)]))
    assert len(findings) == 1 and findings[0].severity == "medium" and findings[0].cwe == "CWE-319"


def test_http_image_is_low_severity():
    body = '<html><img src="http://img.test/a.png"></html>'
    findings = MixedContentPlugin().run(_ctx([_ex(body=body)]))
    assert len(findings) == 1 and findings[0].severity == "low"


def test_https_only_page_is_negative_control():
    body = '<html><script src="https://cdn.test/app.js"></script><a href="http://example.test/">x</a></html>'
    assert MixedContentPlugin().run(_ctx([_ex(body=body)])) == []


def test_http_page_is_out_of_scope_for_mixed_content():
    body = '<html><script src="http://cdn.test/app.js"></script></html>'
    assert MixedContentPlugin().run(_ctx([_ex(url="http://app.test/page", body=body)])) == []


def test_commented_out_resource_is_not_reported():
    body = '<html><!-- <script src="http://old.test/x.js"></script> --></html>'
    assert MixedContentPlugin().run(_ctx([_ex(body=body)])) == []


def test_stylesheet_link_requires_stylesheet_relation():
    body = '<html><link rel="icon" href="http://x.test/f.ico"><link rel="stylesheet" href="http://x.test/s.css"></html>'
    findings = MixedContentPlugin().run(_ctx([_ex(body=body)]))
    assert len(findings) == 1 and "s.css" in findings[0].description


# --- Source maps -------------------------------------------------------------

def test_source_map_signal_becomes_candidate_without_fetching():
    signal = Signal(kind="source_map", detail="source map reference: app.js.map",
                    source="https://app.test/static/app.js")
    findings = SourceMapExposurePlugin().run(_ctx(signals=[signal]))
    assert len(findings) == 1 and findings[0].status == "CANDIDATE"
    assert "not fetched" in findings[0].description


def test_other_signal_kinds_are_ignored():
    signal = Signal(kind="js_path", detail="interesting path", source="app.js")
    assert SourceMapExposurePlugin().run(_ctx(signals=[signal])) == []


def test_duplicate_source_map_references_are_collapsed():
    signal = Signal(kind="source_map", detail="source map reference: a.map", source="https://app.test/a.js")
    assert len(SourceMapExposurePlugin().run(_ctx(signals=[signal, signal]))) == 1


# --- Malformed input ---------------------------------------------------------

@pytest.mark.parametrize("plugin", [JwtStructurePlugin(), HtmlCommentDisclosurePlugin(), MixedContentPlugin()])
def test_malformed_responses_do_not_raise(plugin):
    weird = [_ex(body=None), _ex(body="<<<>>>\x00\x01"), _ex(body="<!--"), _ex(status=0, body="x")]
    plugin.run(_ctx(weird))  # must not raise


def test_plugins_accept_real_scan_context_and_fall_back_to_pages():
    from vulnforge.core.models import ScanContext
    ctx = ScanContext(scan_id="t", config=None, authorization=None)
    ctx.pages = [_ex(body='<html><script src="http://cdn.test/a.js"></script></html>')]
    ctx.signals = [Signal(kind="source_map", detail="source map reference: a.map", source="https://app.test/a.js")]
    assert len(MixedContentPlugin().run(ctx)) == 1          # requester is None -> pages used
    assert len(SourceMapExposurePlugin().run(ctx)) == 1     # real ScanContext.signals is read
