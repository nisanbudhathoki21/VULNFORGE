"""Execution validator containment tests (real Chromium). Synthetic documents only, no target."""
import pytest

from vulnforge.tests._optional import unavailable
from vulnforge.webapi.browser import BrowserUnavailable, ExecutionValidator

URL = "http://validator.invalid/case"
HTML = {"Content-Type": "text/html; charset=utf-8"}


@pytest.fixture(scope="module")
def validator():
    try:
        v = ExecutionValidator()
        v.__enter__()
    except BrowserUnavailable as exc:
        unavailable(f"chromium not available for the execution validator ({exc})")
    yield v
    v.__exit__(None, None, None)


def test_selfcheck_positive_executes_and_negative_does_not(validator):
    sc = validator.selfcheck()
    assert sc["ok"] is True and sc["positive_executed"] and not sc["negative_executed"]


def test_every_external_request_from_the_page_is_aborted(validator):
    body = ('<!doctype html><html><body><img src="http://example.invalid/leak.png">'
            '<script src="http://example.invalid/x.js"></script>'
            '<svg/onload="window.__vf_hit(\'NOLEAK\')"></svg></body></html>')
    r = validator.probe(url=URL, headers=HTML, body=body)
    assert "NOLEAK" in r["hits"]
    assert any("example.invalid" in u for u in r["blocked_requests"])
    assert all(u.startswith("http://example.invalid") for u in r["blocked_requests"])


def test_csp_is_enforced_by_the_harness(validator):
    body = '<!doctype html><html><body><svg/onload="window.__vf_hit(\'CSP1\')"></svg></body></html>'
    headers = dict(HTML, **{"Content-Security-Policy": "script-src 'self'"})
    blocked = validator.probe(url=URL, headers=headers, body=body)
    assert "CSP1" not in blocked["hits"]
    assert blocked["csp_violations"]
    allowed = validator.probe(url=URL, headers=headers, body=body, ignore_csp=True)
    assert "CSP1" in allowed["hits"]


def test_details_ontoggle_is_triggered_by_the_harness(validator):
    body = '<!doctype html><html><body><details/open/ontoggle="window.__vf_hit(\'TOG1\')"></details></body></html>'
    assert "TOG1" in validator.probe(url=URL, headers=HTML, body=body)["hits"]


def test_javascript_url_is_clicked_only_when_it_carries_the_marker(validator):
    body = ('<!doctype html><html><body><a href="javascript:window.__vf_hit(\'LNK1\')">x</a>'
            '<a href="javascript:void(0)">y</a></body></html>')
    r = validator.probe(url=URL, headers=HTML, body=body)
    assert r["hits"] == ["LNK1"]


def test_encoded_markup_text_never_executes(validator):
    body = '<!doctype html><html><body>&lt;svg onload="window.__vf_hit(\'ENC1\')"&gt;</body></html>'
    assert validator.probe(url=URL, headers=HTML, body=body)["hits"] == []


def test_non_html_content_type_is_not_rendered_as_markup(validator):
    body = '<svg/onload="window.__vf_hit(\'JSN1\')">'
    r = validator.probe(url=URL, headers={"Content-Type": "text/plain"}, body=body)
    assert "JSN1" not in r["hits"]
