"""Passive mixed-content detection on HTTPS pages (Batch 3).

Reports resources loaded over cleartext ``http://`` from an HTTPS page. Active
content (scripts, frames, stylesheets, form actions) is rated medium; passive
content (images, media) is rated low. HTML comments are removed first, so a
commented-out tag is not reported.
"""
from __future__ import annotations

import re
from typing import List, Set

from ...core.models import EvidenceItem, Finding, ScanContext, STATUS_CANDIDATE
from ...core.redaction import redact_url
from ..base import DetectorPlugin, register
from ._content import captured_exchanges, is_html

_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
_TAG_RE = re.compile(r"<(script|link|img|iframe|form|video|audio|source)\b([^>]*)>", re.I)
_ATTR_RE = re.compile(r"""\b(src|href|action)\s*=\s*["']?(http://[^"'\s>]+)""", re.I)
_ACTIVE = {"script", "iframe", "form"}


@register
class MixedContentPlugin(DetectorPlugin):
    id = "vf2-passive-mixed-content"
    name = "Cleartext resources on HTTPS pages (mixed content)"
    category = "Cryptographic and Transport Security"
    severity = "medium"
    confidence_base = 0.7
    cwe = "CWE-319"
    owasp = "A02:2021-Cryptographic Failures"
    description = ("Finds http:// resource references (scripts, stylesheets, frames, form actions, media) "
                   "inside HTML served over HTTPS.")
    remediation = ("Load every resource and form action over HTTPS. Add Content-Security-Policy "
                   "'upgrade-insecure-requests' as defense in depth, not as a substitute for fixing references.")
    references = ["https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",
                  "https://cwe.mitre.org/data/definitions/319.html"]
    passive = True
    verification_requirements = "Confirm the reference in a freshly fetched page; browsers may upgrade some requests."

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        seen: Set[str] = set()
        for exchange in captured_exchanges(ctx):
            if not exchange.url.lower().startswith("https://") or not is_html(exchange):
                continue
            body = _COMMENT_RE.sub("", exchange.response_body or "")
            for tag in _TAG_RE.finditer(body):
                element = tag.group(1).lower()
                attributes = tag.group(2)
                if element == "link" and "stylesheet" not in attributes.lower():
                    continue
                for attr in _ATTR_RE.finditer(attributes):
                    resource = attr.group(2)
                    severity = "medium" if element in _ACTIVE or element == "link" else "low"
                    key = f"{exchange.url}|{element}|{resource}"
                    if key in seen:
                        continue
                    seen.add(key)
                    safe_resource = redact_url(resource)
                    findings.append(Finding(
                        title=f"Cleartext {element} resource on HTTPS page",
                        category=self.category,
                        severity=severity,
                        description=(f"{exchange.url} loads a {element} over http: {safe_resource}. "
                                     "Active content over cleartext can be modified in transit."),
                        endpoint=exchange.url,
                        method=exchange.method or "GET",
                        confidence=self.confidence_base,
                        status=STATUS_CANDIDATE,
                        evidence=[EvidenceItem(
                            description=f"<{element}> {attr.group(1)} references http://",
                            request_summary=f"GET {exchange.url}",
                            response_summary=f"HTTP {exchange.status}; reference {safe_resource}")],
                        remediation=self.remediation,
                        references=list(self.references),
                        cwe=self.cwe, owasp=self.owasp,
                        source_plugin=self.id,
                        impact="A network attacker can alter cleartext resources served to HTTPS visitors.",
                        manual_verification=self.verification_requirements,
                    ))
        return findings
