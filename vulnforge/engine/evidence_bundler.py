"""
Evidence Bundler - Professional-grade evidence packaging for security assessments.

Produces structured, shareable proof bundles that security professionals can:
- Submit to bug bounty platforms (HackerOne, Bugcrowd, Synack)
- Provide to clients as penetration test evidence
- Use in SOC incident response
- Import into IR workflows
- Generate CVE/CWE references

Each bundle contains:
- Executive summary (non-technical)
- Technical details (request/response pairs, diffs, payloads)
- Evidence chain (provenance, timestamps, researcher notes)
- Remediation guidance (vendor-specific)
- Compliance mapping (OWASP, CWE, ISO 27001, PCI DSS)
"""
from __future__ import annotations

import json
import base64
import hashlib
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Union
from pathlib import Path

from vulnforge.core.models import Finding, EvidenceItem, ScanContext


class EvidenceFormat(Enum):
    """Evidence bundle formats for different use cases."""
    JSON = "json"           # Machine-readable, for tooling/SOAR
    SARIF = "sarif"         # Static analysis results format (GitHub, Azure DevOps)
    HTML = "html"           # Human-readable report with embedded evidence
    PDF = "pdf"             # Executive report (requires additional deps)
    MARKDOWN = "markdown"   # Simple, shareable, version-control friendly
    LAB = "lab"             # VulnForge Lab format for training
    JUNIT = "junit"         # CI/CD test results format
    CSV = "csv"             # Simple tabular data for spreadsheets


@dataclass
class EvidenceBundle:
    """Professional evidence package for security findings."""

    finding_id: str
    category: str
    severity: str  # critical, high, medium, low, info

    # Executive layer (for non-technical stakeholders)
    executive_summary: str
    business_impact: str

    # Technical layer (for engineers/developers)
    title: str
    description: str
    vulnerable_endpoint: str
    vulnerable_parameter: Optional[str] = None
    http_method: str = "GET"

    # Evidence chain
    request_response_pairs: List[Dict[str, Any]] = field(default_factory=list)
    proof_payloads: List[Dict[str, Any]] = field(default_factory=list)
    differential_observations: List[Dict[str, Any]] = field(default_factory=list)
    timestamps: Dict[str, str] = field(default_factory=lambda: {"discovered": datetime.utcnow().isoformat() + "Z"})
    researcher_notes: List[str] = field(default_factory=list)

    # Verification
    verification_level: str  # OBSERVED, CANDIDATE, REPRODUCED, VERIFIED, KILLED
    confidence: float = 0.0  # 0.0 to 1.0
    reproduction_steps: str = ""

    # Remediation
    remediation: str = ""
    vendor_guidance: str = ""

    # Compliance mapping
    cwe: str = ""
    owasp: str = ""
    nist_controls: List[str] = field(default_factory=list)
    iso_27001_controls: List[str] = field(default_factory=list)
    pci_dss_requirements: List[str] = field(default_factory=list)

    # Metadata
    scan_id: str = ""
    target: str = ""
    profile: str = ""

    # Cryptographic integrity
    evidence_hash: str = ""

    def __post_init__(self):
        """Calculate evidence hash for integrity verification."""
        self.evidence_hash = self._compute_hash()

    def _compute_hash(self) -> str:
        """Compute SHA-256 hash of evidence content for integrity."""
        hasher = hashlib.sha256()
        content = json.dumps({
            "finding_id": self.finding_id,
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "endpoint": self.vulnerable_endpoint,
            "parameter": self.vulnerable_parameter,
            "payloads": self.proof_payloads,
            "timestamp": self.timestamps.get("discovered"),
        }, sort_keys=True).encode("utf-8")
        hasher.update(content)
        return hasher.hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "finding_id": self.finding_id,
            "category": self.category,
            "severity": self.severity,
            "executive_summary": self.executive_summary,
            "business_impact": self.business_impact,
            "technical": {
                "title": self.title,
                "description": self.description,
                "vulnerable_endpoint": self.vulnerable_endpoint,
                "vulnerable_parameter": self.vulnerable_parameter,
                "http_method": self.http_method,
            },
            "evidence": {
                "request_response_pairs": self.request_response_pairs,
                "proof_payloads": self.proof_payloads,
                "differential_observations": self.differential_observations,
            },
            "verification": {
                "level": self.verification_level,
                "confidence": self.confidence,
                "steps": self.reproduction_steps,
            },
            "remediation": {
                "general": self.remediation,
                "vendor": self.vendor_guidance,
            },
            "compliance": {
                "cwe": self.cwe,
                "owasp": self.owasp,
                "nist_controls": self.nist_controls,
                "iso_27001_controls": self.iso_27001_controls,
                "pci_dss_requirements": self.pci_dss_requirements,
            },
            "metadata": {
                "scan_id": self.scan_id,
                "target": self.target,
                "profile": self.profile,
                "timestamps": self.timestamps,
                "researcher_notes": self.researcher_notes,
            },
            "integrity": {
                "hash": self.evidence_hash,
                "algorithm": "SHA-256",
            }
        }


def bundle_finding(finding: Finding, ctx: ScanContext) -> EvidenceBundle:
    """Create an evidence bundle from a finding."""
    return EvidenceBundle(
        finding_id=finding.id or f"VF-{finding.category[:3]}",
        category=finding.category,
        severity=finding.severity.lower() if finding.severity else "medium",
        executive_summary=_generate_executive_summary(finding),
        business_impact=finding.impact or f"{finding.category} could impact your organization",
        title=finding.title or f"{finding.category} identified",
        description=finding.description or "",
        vulnerable_endpoint=finding.endpoint or "",
        vulnerable_parameter=finding.parameter,
        http_method=finding.method or "GET",
        request_response_pairs=_extract_request_responses(finding.evidence),
        proof_payloads=_extract_payloads(finding.evidence),
        differential_observations=_compute_differentials(finding),
        timestamps={
            "discovered": getattr(finding, "created_at", datetime.utcnow().isoformat() + "Z"),
        },
        researcher_notes=getattr(finding, "notes", []),
        verification_level=str(finding.status) if hasattr(finding, "status") else "VERIFIED",
        confidence=min(0.95, getattr(finding, "confidence", 0.8)),
        reproduction_steps=_build_reproduction_steps(finding),
        remediation=finding.remediation or "",
        vendor_guidance=_get_vendor_guidance(finding),
        cwe=finding.cwe or "",
        owasp=finding.owasp or "",
        scan_id=getattr(ctx, "scan_id", ""),
        target=getattr(ctx, "config", {}).get("target", ""),
        profile=getattr(ctx, "config", {}).get("profile_name", ""),
    )


def bundle_findings(findings: List[Finding], ctx: ScanContext,
                    fmt: str = "json") -> Union[str, Dict]:
    """Bundle multiple findings into a single evidence package."""
    bundles = [bundle_finding(f, ctx) for f in findings]
    meta = {
        "format": fmt,
        "total_findings": len(findings),
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "generator": "VulnForge Evidence Bundler v2.0",
        "bundles": [b.to_dict() for b in bundles]
    }

    if fmt == "json":
        return json.dumps(meta, indent=2)
    elif fmt == "sarif":
        return _to_sarif(bundles)
    elif fmt == "markdown":
        return _to_markdown(bundles)
    elif fmt == "csv":
        return _to_csv(bundles)
    else:
        return meta


# Helper functions
def _generate_executive_summary(finding: Finding) -> str:
    severity_map = {"critical": "severe", "high": "significant", "medium": "moderate", "low": "minor"}
    level = severity_map.get(finding.severity.lower(), "moderate")
    return f"A {level} security issue was discovered. This finding requires attention to prevent potential compromise."


def _extract_request_responses(evidence: List[Any]) -> List[Dict]:
    """Extract request/response pairs from evidence items."""
    pairs = []
    for item in evidence:
        if hasattr(item, "request_summary"):
            pairs.append({
                "request": getattr(item, "request_summary", ""),
                "response": getattr(item, "response_summary", ""),
                "detail": getattr(item, "detail", None)
            })
    return pairs


def _extract_payloads(evidence: List[Any]) -> List[Dict]:
    """Extract proof payloads from evidence items."""
    payloads = []
    for item in evidence:
        if hasattr(item, "detail") and isinstance(item.detail, dict):
            if "payloads" in item.detail or "observations" in item.detail:
                payloads.append(item.detail)
    return payloads


def _compute_differentials(finding: Finding) -> List[Dict]:
    """Compute before/after differentials from evidence."""
    diffs = []
    for item in finding.evidence:
        if hasattr(item, "detail") and isinstance(item.detail, dict):
            diff = {"observation": item.description}
            diffs.append(diff)
    return diffs


def _build_reproduction_steps(finding: Finding) -> str:
    """Build step-by-step reproduction guide."""
    steps = []
    if finding.endpoint:
        steps.append(f"1. Navigate to: {finding.endpoint}")
    if finding.parameter:
        steps.append(f"2. Find parameter: {finding.parameter}")
    steps.append("3. Craft payload based on finding description")
    steps.append("4. Send request and observe response")
    return "\n".join(steps)


def _get_vendor_guidance(finding: Finding) -> str:
    """Get vendor-specific guidance."""
    cwe = finding.cwe or ""
    if "89" in cwe:  # SQLi
        return "Use parameterized queries. Apply input validation. Implement ORM where possible."
    elif "78" in cwe:  # Command Injection
        return "Avoid shell commands. Use safe APIs. Implement allowlist validation."
    elif "79" in cwe:  # XSS
        return "Apply output encoding. Implement CSP headers. Use security libraries."
    elif "287" in cwe:  # Auth Bypass
        return "Review authentication logic. Implement proper session management."
    return "Follow OWASP guidelines for the identified vulnerability category."


def _to_sarif(bundles: List[EvidenceBundle]) -> Dict:
    """Convert to SARIF format for CI/CD integration."""
    runs = []
    for b in bundles:
        run = {
            "tool": {
                "driver": {
                    "name": "VulnForge",
                    "version": "2.0",
                    "informationUri": "https://github.com/nisanbudhathoki21/vulnforge"
                }
            },
            "results": [{
                "ruleId": b.category,
                "level": b.severity,
                "message": {"text": b.title},
                "locations": [{
                    "physicalLocation": {
                        "uri": b.vulnerable_endpoint
                    }
                }],
                "properties": {
                    "finding_id": b.finding_id,
                    "cwe": b.cwe,
                    "owasp": b.owasp,
                    "confidence": b.confidence
                }
            }]
        }
        runs.append(run)

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-v2.1.0.json",
        "version": "2.1.0",
        "runs": runs
    }


def _to_markdown(bundles: List[EvidenceBundle]) -> str:
    """Convert to Markdown format for simple sharing."""
    lines = ["# Security Assessment Evidence Report\n"]
    lines.append(f"Total Findings: {len(bundles)}\n")
    lines.append(f"Generated: {datetime.utcnow().isoformat()}Z\n")

    for b in bundles:
        lines.append(f"\n## {b.title}\n")
        lines.append(f"**Severity:** {b.severity.upper()}\n")
        lines.append(f"**Endpoint:** `{b.vulnerable_endpoint}`\n")
        if b.vulnerable_parameter:
            lines.append(f"**Parameter:** `{b.vulnerable_parameter}`\n")
        lines.append(f"\n{b.description}\n")
        lines.append(f"\n**Remediation:**\n{b.remediation}\n")
        if b.cwe:
            lines.append(f"**CWE:** {b.cwe}\n")
        if b.owasp:
            lines.append(f"**OWASP:** {b.owasp}\n")

    return "\n".join(lines)


def _to_csv(bundles: List[EvidenceBundle]) -> str:
    """Convert to CSV for spreadsheet import."""
    lines = ["id,category,severity,title,endpoint,parameter,cwe,owasp,confidence"]
    for b in bundles:
        lines.append(",".join([
            b.finding_id,
            b.category,
            b.severity,
            b.title.replace(",", ";"),
            b.vulnerable_endpoint,
            b.vulnerable_parameter or "",
            b.cwe,
            b.owasp,
            str(b.confidence)
        ]))
    return "\n".join(lines)