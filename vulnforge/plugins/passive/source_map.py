"""Source-map reference exposure (Batch 3).

The JavaScript analyzer already records a ``source_map`` signal whenever a
script contains a ``sourceMappingURL`` reference. This plugin turns those
observations into candidate findings. It does not fetch the map file: the
reference shows that a map may exist, not that it is served or what it contains.
"""
from __future__ import annotations

from typing import List, Set

from ...core.models import EvidenceItem, Finding, ScanContext, STATUS_CANDIDATE
from ...core.redaction import redact_url
from ..base import DetectorPlugin, register


@register
class SourceMapExposurePlugin(DetectorPlugin):
    id = "vf2-passive-source-map"
    name = "JavaScript source-map reference exposure"
    category = "Information Disclosure"
    severity = "low"
    confidence_base = 0.5
    cwe = "CWE-540"
    owasp = "A05:2021-Security Misconfiguration"
    description = ("Reports client-side scripts that reference a source map. Source maps can reveal original "
                   "source code, comments and internal paths when they are publicly reachable.")
    remediation = ("Do not deploy source maps to public paths in production, or restrict them to authenticated "
                   "error tooling. Remove sourceMappingURL comments from production bundles.")
    references = ["https://cwe.mitre.org/data/definitions/540.html"]
    passive = True
    verification_requirements = ("Confirm the map is publicly reachable with an authorized GET on the referenced "
                                 "path; this plugin does not fetch it.")

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        seen: Set[str] = set()
        for signal in getattr(ctx, "signals", []) or []:
            if getattr(signal, "kind", "") != "source_map":
                continue
            script = redact_url(str(getattr(signal, "source", "") or getattr(signal, "url", "")))
            reference = redact_url(str(getattr(signal, "detail", "")).replace("source map reference: ", ""))
            key = f"{script}|{reference}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                title="JavaScript source map reference observed",
                category=self.category,
                severity=self.severity,
                description=(f"The script {script} references a source map ({reference}). The map was not "
                             "fetched; exposure is unconfirmed."),
                endpoint=script,
                method="GET",
                confidence=self.confidence_base,
                status=STATUS_CANDIDATE,
                evidence=[EvidenceItem(
                    description="sourceMappingURL reference in script body",
                    request_summary=f"GET {script}",
                    response_summary="reference observed; map not requested")],
                remediation=self.remediation,
                references=list(self.references),
                cwe=self.cwe, owasp=self.owasp,
                source_plugin=self.id,
                impact="If the map is reachable, original source code and comments may be recoverable.",
                manual_verification=self.verification_requirements,
            ))
        return findings
