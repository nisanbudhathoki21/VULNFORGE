"""Passive JWT structure analysis (Batch 3).

Looks for JSON Web Tokens in captured response bodies and headers and checks
their structure only:

* ``alg`` of ``none`` (the token is unsigned by design)
* a non-"none" algorithm with an empty signature segment
* an authentication-looking payload with no ``exp`` claim

No signature is verified, no token is forged, replayed or modified, and no token
value is stored: evidence contains a SHA-256 prefix, the algorithm and claim names.
Every result is a CANDIDATE. Issuing an unsigned or non-expiring token is a
misconfiguration signal; whether the server accepts it requires a separate,
authorized verification that this plugin does not perform.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Set

from ...core.models import EvidenceItem, Finding, ScanContext, STATUS_CANDIDATE
from ..base import DetectorPlugin, register
from ._content import captured_exchanges, header_pairs

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_AUTH_CLAIMS = {"sub", "user", "user_id", "uid", "email", "role", "roles", "scope", "scopes", "tenant"}


def _decode_segment(segment: str) -> Optional[Dict[str, Any]]:
    padded = segment + "=" * (-len(segment) % 4)
    try:
        value = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return value if isinstance(value, dict) else None


@register
class JwtStructurePlugin(DetectorPlugin):
    id = "vf2-passive-jwt-structure"
    name = "JWT structure indicators in responses"
    category = "Authentication and Session Security"
    severity = "high"
    confidence_base = 0.6
    cwe = "CWE-347"
    owasp = "A07:2021-Identification and Authentication Failures"
    description = ("Checks JSON Web Tokens observed in captured responses for unsigned (alg none) "
                   "or unsigned-looking tokens and for authentication tokens without an expiry claim.")
    remediation = ("Reject 'none' and never issue unsigned tokens. Use a fixed, server-side allowlist of "
                   "signing algorithms, verify signatures on every request, and include a short 'exp' "
                   "claim on authentication tokens.")
    references = ["https://datatracker.ietf.org/doc/html/rfc7519",
                  "https://owasp.org/www-project-web-security-testing-guide/"]
    passive = True
    verification_requirements = ("Signature acceptance by the server requires an authorized, "
                                 "non-destructive verification outside this passive plugin.")

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        seen: Set[str] = set()
        for exchange in captured_exchanges(ctx):
            texts = [("response body", exchange.response_body or "")]
            texts += [(f"header {name}", value) for name, value in header_pairs(exchange)]
            for origin, text in texts:
                for match in _JWT_RE.finditer(text):
                    token = match.group(0)
                    fingerprint = hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]
                    parts = token.split(".")
                    header = _decode_segment(parts[0])
                    payload = _decode_segment(parts[1])
                    if header is None or payload is None:
                        continue  # not a decodable JWT: no inference
                    alg = str(header.get("alg", ""))
                    claims = sorted(str(k) for k in payload.keys())
                    issues = []
                    if alg.lower() == "none":
                        issues.append(("Unsigned JWT (alg none) observed in response", "high", "CWE-347",
                                       "The token declares alg 'none' and carries no signature."))
                    elif len(parts) < 3 or parts[2] == "":
                        issues.append(("JWT without signature segment observed in response", "medium", "CWE-347",
                                       f"The token declares alg '{alg}' but its signature segment is empty."))
                    if "exp" not in payload and (_AUTH_CLAIMS & set(payload)):
                        issues.append(("Authentication JWT without expiration claim observed", "low", "CWE-613",
                                       "The token identifies a subject or role but has no 'exp' claim."))
                    for title, severity, issue_cwe, detail in issues:
                        key = f"{title}|{exchange.url}|{fingerprint}"
                        if key in seen:
                            continue
                        seen.add(key)
                        findings.append(Finding(
                            title=title,
                            category=self.category,
                            severity=severity,
                            description=(f"{detail} Found in the {origin} of {exchange.url}. The token value is "
                                         f"not stored; identifier SHA-256 prefix {fingerprint}."),
                            endpoint=exchange.url,
                            method=exchange.method or "GET",
                            confidence=self.confidence_base,
                            status=STATUS_CANDIDATE,
                            evidence=[EvidenceItem(
                                description=f"JWT {fingerprint}: alg={alg or '?'}, claims={claims}",
                                request_summary=f"{exchange.method or 'GET'} {exchange.url}",
                                response_summary=f"HTTP {exchange.status}; token redacted",
                                detail={"alg": alg, "claims": claims, "token_sha256_prefix": fingerprint})],
                            remediation=self.remediation,
                            references=list(self.references),
                            cwe=issue_cwe, owasp=self.owasp,
                            source_plugin=self.id,
                            impact="A forged or unsigned token could be accepted if the server does not verify signatures.",
                            manual_verification=self.verification_requirements,
                        ))
        return findings
