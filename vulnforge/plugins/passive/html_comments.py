"""Passive detection of sensitive information in HTML comments (Batch 3).

Only assignment-shaped secrets and explicit internal-only markers are reported,
to keep false positives low. Ordinary words such as "password reset" or "token
field" do not match. Placeholder values (``changeme``, ``example``, asterisks)
are ignored. Matched text is redacted before it is stored.
"""
from __future__ import annotations

import re
from typing import List, Set

from ...core.models import EvidenceItem, Finding, ScanContext, STATUS_CANDIDATE
from ...core.redaction import redact_text
from ..base import DetectorPlugin, register
from ._content import captured_exchanges, is_html

_COMMENT_RE = re.compile(r"<!--(?!\[if)(.*?)-->", re.S)
_SENSITIVE_RE = re.compile(
    r"(?P<kv>\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|db[_-]?pass(?:word)?)"
    r"\s*[:=]\s*(?P<value>\S{4,}))"
    r"|(?P<marker>internal use only|BEGIN [A-Z ]*PRIVATE KEY)",
    re.I,
)
_PLACEHOLDER_PREFIX = ("example", "your", "changeme", "placeholder", "<", "{{", "${", "xxx", "***", "...")


def _is_placeholder(value: str) -> bool:
    lowered = value.strip("\"'`,;").lower()
    if not lowered or set(lowered) <= set("*x.-_<>{}$%"):
        return True
    return lowered.startswith(_PLACEHOLDER_PREFIX)


@register
class HtmlCommentDisclosurePlugin(DetectorPlugin):
    id = "vf2-passive-html-comments"
    name = "Sensitive information in HTML comments"
    category = "Information Disclosure"
    severity = "low"
    confidence_base = 0.5
    cwe = "CWE-615"
    owasp = "A05:2021-Security Misconfiguration"
    description = ("Reports assignment-shaped secrets (password=, api_key:, etc.), private key markers and "
                   "'internal use only' notes inside HTML comments of captured pages.")
    remediation = ("Remove credentials and internal notes from comments before deployment. Treat any "
                   "exposed credential as compromised and rotate it.")
    references = ["https://cwe.mitre.org/data/definitions/615.html"]
    passive = True
    verification_requirements = "Confirm the value is live by an authorized process; the scanner does not test credentials."

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        seen: Set[str] = set()
        for exchange in captured_exchanges(ctx):
            body = exchange.response_body or ""
            if not body or not (is_html(exchange) or "<html" in body.lower()):
                continue
            for comment in _COMMENT_RE.finditer(body):
                text = comment.group(1)
                for match in _SENSITIVE_RE.finditer(text):
                    value = match.group("value") if match.group("kv") else ""
                    if value and _is_placeholder(value):
                        continue
                    label = match.group("kv") or match.group("marker") or ""
                    # Mask the secret value itself; generic redaction does not catch bare "password = x".
                    start = match.start("value") if match.group("kv") else match.start()
                    end = match.end("value") if match.group("kv") else match.end()
                    window_start = max(0, match.start() - 30)
                    window_end = min(len(text), match.end() + 30)
                    masked = text[window_start:start] + "[REDACTED]" + text[end:window_end]
                    redacted = redact_text(masked).replace("\n", " ")
                    key = f"{exchange.url}|{label.split('=')[0].strip().lower()}"
                    if key in seen:
                        continue
                    seen.add(key)
                    kind = label.split("=")[0].split(":")[0].strip().lower() or "marker"
                    findings.append(Finding(
                        title="Sensitive information in HTML comment",
                        category=self.category,
                        severity=self.severity,
                        description=(f"An HTML comment on {exchange.url} contains a '{kind}' marker. "
                                     f"Masked context: \u201c{redacted[:200]}\u201d"),
                        endpoint=exchange.url,
                        method=exchange.method or "GET",
                        confidence=self.confidence_base,
                        status=STATUS_CANDIDATE,
                        evidence=[EvidenceItem(
                            description=f"comment marker '{kind}' in HTML body",
                            request_summary=f"GET {exchange.url}",
                            response_summary=f"HTTP {exchange.status}; value masked")],
                        remediation=self.remediation,
                        references=list(self.references),
                        cwe=self.cwe, owasp=self.owasp,
                        source_plugin=self.id,
                        impact="Comments are visible to every visitor; exposed credentials can be reused.",
                        manual_verification=self.verification_requirements,
                    ))
        return findings
