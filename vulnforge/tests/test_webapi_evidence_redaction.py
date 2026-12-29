import hashlib
import json
from pathlib import Path

from vulnforge.webapi.evidence import redact_headers, redact_sensitive_text, requester_secrets
from vulnforge.webapi.xss import XssInvestigator


def test_redacts_common_secret_formats_but_preserves_security_canary():
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signaturevalue123"
    raw = (
        '<html><body>canary-vf123 '
        f'{{"access_token":"{token}","password":"correct-horse-battery"}} '
        'Authorization: Bearer abcdefghijklmnop '
        'AKIA1234567890ABCDEF</body></html>'
    )
    safe, changed = redact_sensitive_text(raw)
    assert changed
    assert "canary-vf123" in safe
    assert token not in safe
    assert "correct-horse-battery" not in safe
    assert "abcdefghijklmnop" not in safe
    assert "AKIA1234567890ABCDEF" not in safe
    assert safe.count("[REDACTED]") >= 4


def test_redacts_cookie_and_authorization_response_headers():
    safe, changed = redact_headers({
        "Set-Cookie": "sessionid=very-secret; HttpOnly; Secure",
        "Authorization": "Bearer abcdefghijklmnop",
        "Content-Type": "text/html",
    })
    assert changed
    assert safe["Set-Cookie"] == "[REDACTED]"
    assert safe["Authorization"] == "[REDACTED]"
    assert safe["Content-Type"] == "text/html"


def test_explicit_secrets_are_redacted_without_removing_xss_marker():
    safe, changed = redact_sensitive_text(
        '<script>window.__vf_hit("nonce123")</script><p>session=shh-very-secret-value</p>',
        secrets=["shh-very-secret-value"],
    )
    assert changed
    assert "shh-very-secret-value" not in safe
    assert 'window.__vf_hit("nonce123")' in safe


def test_xss_finding_persists_redacted_body_and_hashes_the_persisted_copy(tmp_path):
    secret = "prod-session-secret-123456"
    body = f'<html><p>access_token={secret}</p><script>window.__vf_hit(\'nonce123\')</script></html>'
    obj = XssInvestigator.__new__(XssInvestigator)
    obj._finding_counter = 0
    obj._redaction_secrets = []
    obj._bodies = {1: (body, {"set-cookie": "session=secret"})}
    obj.evidence_dir = Path(tmp_path)
    obj.evidence = [{"seq": 1, "body_sha256": hashlib.sha256(body.encode()).hexdigest()}]
    obj.selfcheck = {"ok": True}
    obj.results = []
    res = {
        "classification": "Confirmed", "reason": "execution", "endpoint": "/search",
        "method": "GET", "parameter": "q", "location": "query", "handler": None,
        "contexts": [], "survival": {}, "candidates": [], "controls": {}, "replay": {},
        "winner": {"seq": 1, "nonce": "nonce123"}, "source_sinks": [], "source_note": None,
        "seqs": [1],
    }
    record = obj._write_finding(res)
    stored = Path(record["body_file"]).read_text(encoding="utf-8")
    assert secret not in stored
    assert "nonce123" in stored
    assert record["body_redacted"] is True
    assert hashlib.sha256(stored.encode()).hexdigest() == record["body_sha256"]
    assert record["response_body_sha256"] == hashlib.sha256(body.encode()).hexdigest()
    serialized = json.dumps(record)
    assert secret not in serialized


def test_requester_authentication_headers_are_extracted_only_for_redaction():
    class Headers(dict):
        pass
    class Client:
        headers = Headers({"Authorization": "Bearer configured-token-value", "X-API-Key": "api-key-value-123"})
    class Requester:
        _client = Client()
    values = requester_secrets(Requester())
    safe, changed = redact_sensitive_text("configured-token-value api-key-value-123", secrets=values)
    assert changed and "configured-token-value" not in safe and "api-key-value-123" not in safe
