"""
Independent Review Stage - False Positive Reduction.

Provides adversarial review of findings to reduce false positives through:
- Alternative explanation analysis
- Negative control validation
- Reproducibility verification
- Evidence quality assessment
- Contradiction detection
"""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from ..core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED
)
from .differential_engine import (
    EngineState, ConfidenceLevel, get_differential_engine,
    DifferentialAnalysis, BaselineObservation, TestObservation, ControlObservation
)


class ReviewVerdict(str, Enum):
    """Independent review verdict."""
    CONFIRMED = "CONFIRMED"       # Finding confirmed after review
    REJECTED = "REJECTED"         # Finding rejected as false positive
    INCONCLUSIVE = "INCONCLUSIVE" # Cannot determine
    NEEDS_MORE_EVIDENCE = "NEEDS_MORE_EVIDENCE"  # Requires additional testing


class ReviewCategory(str, Enum):
    """Categories of review checks."""
    ALTERNATIVE_EXPLANATION = "alternative_explanation"
    NEGATIVE_CONTROL_VALIDATION = "negative_control_validation"
    REPRODUCIBILITY_CHECK = "reproducibility_check"
    EVIDENCE_QUALITY = "evidence_quality"
    CONTRADICTION_DETECTION = "contradiction_detection"
    CONTEXT_ANALYSIS = "context_analysis"


@dataclass
class ReviewCheck:
    """Individual review check result."""
    category: ReviewCategory
    passed: bool
    details: str
    evidence: List[str] = field(default_factory=list)
    confidence_impact: float = 0.0  # -1.0 to +1.0


@dataclass
class IndependentReviewResult:
    """Result of independent review."""
    finding_id: str
    finding_category: str
    finding_endpoint: str
    verdict: ReviewVerdict
    checks: List[ReviewCheck]
    overall_confidence: float
    summary: str
    reviewer_notes: str
    started_at: float
    finished_at: float


class AlternativeExplanationAnalyzer:
    """Analyzes alternative explanations for observed behavior."""

    # Common false positive patterns by vulnerability class
    FALSE_POSITIVE_PATTERNS = {
        "sqli": [
            {"pattern": "generic_error", "explanation": "Generic database error not specific to SQL injection", "confidence_reduction": 0.3},
            {"pattern": "waf_block", "explanation": "WAF blocking request causing error page", "confidence_reduction": 0.5},
            {"pattern": "input_validation", "explanation": "Input validation rejecting special chars (not SQL error)", "confidence_reduction": 0.4},
            {"pattern": "framework_error", "explanation": "Framework-level error (e.g., Django, Laravel) not SQL", "confidence_reduction": 0.3},
        ],
        "xss_reflected": [
            {"pattern": "escaped_reflection", "explanation": "Input properly escaped in response", "confidence_reduction": 0.8},
            {"pattern": "content_type_json", "explanation": "Response is JSON, not HTML - XSS not executable", "confidence_reduction": 0.9},
            {"pattern": "csp_block", "explanation": "Content Security Policy would block execution", "confidence_reduction": 0.5},
            {"pattern": "sanitized_output", "explanation": "Output sanitization detected", "confidence_reduction": 0.6},
        ],
        "command_injection": [
            {"pattern": "error_page", "explanation": "Command error shown in error page, not executed", "confidence_reduction": 0.4},
            {"pattern": "input_rejected", "explanation": "Input validation rejected command chars", "confidence_reduction": 0.5},
            {"pattern": "no_output", "explanation": "No command output in response", "confidence_reduction": 0.3},
        ],
        "ssti": [
            {"pattern": "template_error", "explanation": "Template syntax error, not code execution", "confidence_reduction": 0.5},
            {"pattern": "literal_reflection", "explanation": "Payload reflected literally, not evaluated", "confidence_reduction": 0.8},
            {"pattern": "sandboxed", "explanation": "Template engine sandboxed (Jinja2 sandbox, etc.)", "confidence_reduction": 0.7},
        ],
        "bola": [
            {"pattern": "public_resource", "explanation": "Resource is publicly accessible by design", "confidence_reduction": 0.9},
            {"pattern": "same_user", "explanation": "Both identities belong to same user/account", "confidence_reduction": 0.8},
            {"pattern": "no_sensitive_data", "explanation": "Response contains no sensitive/owner-specific data", "confidence_reduction": 0.6},
        ],
        "auth_session_fixation": [
            {"pattern": "session_regenerated", "explanation": "Session ID actually changed but cookie name same", "confidence_reduction": 0.9},
            {"pattern": "no_pre_session", "explanation": "No session existed before login", "confidence_reduction": 0.7},
        ],
    }

    async def analyze(self, finding: Finding, context: ScanContext, diff_analysis: Optional[DifferentialAnalysis]) -> ReviewCheck:
        """Analyze alternative explanations for the finding."""
        category = finding.category.lower()
        patterns = self.FALSE_POSITIVE_PATTERNS.get(category, [])

        matched_patterns = []
        max_reduction = 0.0

        for pattern in patterns:
            # Check if this pattern applies based on evidence
            if await self._check_pattern_applies(finding, context, pattern, diff_analysis):
                matched_patterns.append(pattern["explanation"])
                max_reduction = max(max_reduction, pattern["confidence_reduction"])

        if matched_patterns:
            return ReviewCheck(
                category=ReviewCategory.ALTERNATIVE_EXPLANATION,
                passed=False,
                details=f"Alternative explanations found: {'; '.join(matched_patterns)}",
                evidence=matched_patterns,
                confidence_impact=-max_reduction
            )
        else:
            return ReviewCheck(
                category=ReviewCategory.ALTERNATIVE_EXPLANATION,
                passed=True,
                details="No common false positive patterns matched",
                confidence_impact=0.0
            )

    async def _check_pattern_applies(self, finding: Finding, context: ScanContext, pattern: Dict, diff_analysis: Optional[DifferentialAnalysis]) -> bool:
        """Check if a false positive pattern applies to this finding."""
        # This is a simplified check - in practice would analyze evidence in detail
        evidence_text = " ".join([
            e.description + " " + e.request_summary + " " + e.response_summary
            for e in finding.evidence
        ]).lower()

        # Check for specific indicators
        if pattern["pattern"] == "generic_error":
            return "generic" in evidence_text and "sql" not in evidence_text.lower()
        elif pattern["pattern"] == "waf_block":
            return any(kw in evidence_text for kw in ["waf", "blocked", "cloudflare", "akamai", "403 forbidden"])
        elif pattern["pattern"] == "input_validation":
            return "validation" in evidence_text and "error" in evidence_text
        elif pattern["pattern"] == "escaped_reflection":
            return "escaped" in evidence_text or "&lt;" in evidence_text or "&gt;" in evidence_text
        elif pattern["pattern"] == "content_type_json":
            return "json" in evidence_text and "html" not in evidence_text
        elif pattern["pattern"] == "csp_block":
            return "content-security-policy" in evidence_text or "csp" in evidence_text
        elif pattern["pattern"] == "sanitized_output":
            return "sanitiz" in evidence_text
        elif pattern["pattern"] == "error_page":
            return "error" in evidence_text and ("page" in evidence_text or "html" in evidence_text)
        elif pattern["pattern"] == "input_rejected":
            return "rejected" in evidence_text or "invalid" in evidence_text
        elif pattern["pattern"] == "no_output":
            return len(evidence_text) < 100
        elif pattern["pattern"] == "template_error":
            return "syntax error" in evidence_text.lower() or "template" in evidence_text.lower()
        elif pattern["pattern"] == "literal_reflection":
            payload = finding.parameter or ""
            return payload in evidence_text and "49" not in evidence_text  # 7*7=49 not present
        elif pattern["pattern"] == "sandboxed":
            return "sandbox" in evidence_text.lower()
        elif pattern["pattern"] == "public_resource":
            return "public" in evidence_text or "anonymous" in evidence_text
        elif pattern["pattern"] == "same_user":
            return False  # Would need identity comparison
        elif pattern["pattern"] == "no_sensitive_data":
            return "id" not in evidence_text and "email" not in evidence_text and "name" not in evidence_text
        elif pattern["pattern"] == "session_regenerated":
            return "changed" in evidence_text or "different" in evidence_text
        elif pattern["pattern"] == "no_pre_session":
            return "no session" in evidence_text or "pre" not in evidence_text

        return False


class NegativeControlValidator:
    """Validates that negative controls properly passed."""

    async def validate(self, finding: Finding, context: ScanContext, diff_analysis: Optional[DifferentialAnalysis]) -> ReviewCheck:
        """Validate negative controls for the finding."""
        if not diff_analysis or not diff_analysis.negative_control:
            return ReviewCheck(
                category=ReviewCategory.NEGATIVE_CONTROL_VALIDATION,
                passed=False,
                details="No negative control in differential analysis",
                confidence_impact=-0.3
            )

        neg_control = diff_analysis.negative_control

        if not neg_control.passed:
            return ReviewCheck(
                category=ReviewCategory.NEGATIVE_CONTROL_VALIDATION,
                passed=False,
                details=f"Negative control failed: {neg_control.expected_outcome} != {neg_control.actual_outcome}",
                confidence_impact=-0.5
            )

        # Check if negative control is truly a safe/benign test
        if neg_control.control_type != "negative":
            return ReviewCheck(
                category=ReviewCategory.NEGATIVE_CONTROL_VALIDATION,
                passed=False,
                details="Negative control is not properly typed",
                confidence_impact=-0.2
            )

        return ReviewCheck(
            category=ReviewCategory.NEGATIVE_CONTROL_VALIDATION,
            passed=True,
            details="Negative control passed: benign input produced expected safe response",
            confidence_impact=0.1
        )


class ReproducibilityChecker:
    """Checks if finding is reproducible."""

    async def check(self, finding: Finding, context: ScanContext, diff_analysis: Optional[DifferentialAnalysis]) -> ReviewCheck:
        """Check reproducibility of the finding."""
        # Check if finding has multiple confirming observations
        exchange_ids = []
        for e in finding.evidence:
            if "exchange_id" in e.detail:
                exchange_ids.append(e.detail["exchange_id"])

        if len(exchange_ids) >= 2:
            return ReviewCheck(
                category=ReviewCategory.REPRODUCIBILITY_CHECK,
                passed=True,
                details=f"Finding confirmed across {len(exchange_ids)} exchanges",
                evidence=exchange_ids,
                confidence_impact=0.2
            )
        elif len(exchange_ids) == 1:
            return ReviewCheck(
                category=ReviewCategory.REPRODUCIBILITY_CHECK,
                passed=True,
                details="Single exchange confirmation - limited reproducibility",
                evidence=exchange_ids,
                confidence_impact=0.0
            )
        else:
            return ReviewCheck(
                category=ReviewCategory.REPRODUCIBILITY_CHECK,
                passed=False,
                details="No exchange IDs in evidence - cannot verify reproducibility",
                confidence_impact=-0.3
            )


class EvidenceQualityAssessor:
    """Assesses quality of evidence supporting the finding."""

    async def assess(self, finding: Finding, context: ScanContext, diff_analysis: Optional[DifferentialAnalysis]) -> ReviewCheck:
        """Assess evidence quality."""
        evidence_count = len(finding.evidence)
        has_exchange_ids = any("exchange_id" in e.detail for e in finding.evidence)
        has_request_response = any(e.request_summary and e.response_summary for e in finding.evidence)
        has_differential = diff_analysis is not None
        diff_confidence = diff_analysis.confidence if diff_analysis else 0.0

        quality_score = 0.0
        details = []

        if evidence_count >= 2:
            quality_score += 0.2
            details.append(f"Multiple evidence items ({evidence_count})")
        elif evidence_count == 1:
            quality_score += 0.1
            details.append("Single evidence item")

        if has_exchange_ids:
            quality_score += 0.2
            details.append("Exchange IDs present")
        else:
            quality_score -= 0.1
            details.append("Missing exchange IDs")

        if has_request_response:
            quality_score += 0.2
            details.append("Request/response summaries present")
        else:
            quality_score -= 0.1
            details.append("Missing request/response summaries")

        if has_differential:
            quality_score += 0.3
            details.append(f"Differential analysis (confidence: {diff_confidence:.2f})")
        else:
            details.append("No differential analysis")

        passed = quality_score >= 0.3

        return ReviewCheck(
            category=ReviewCategory.EVIDENCE_QUALITY,
            passed=passed,
            details="; ".join(details),
            confidence_impact=quality_score - 0.3  # Center around 0
        )


class ContradictionDetector:
    """Detects contradictions in findings and evidence."""

    async def detect(self, finding: Finding, context: ScanContext, diff_analysis: Optional[DifferentialAnalysis]) -> ReviewCheck:
        """Detect contradictions."""
        contradictions = []

        # Check if finding severity matches evidence
        if finding.severity == "critical" and finding.confidence < 0.7:
            contradictions.append("Critical severity but low confidence")

        # Check if differential verdict contradicts finding
        if diff_analysis and diff_analysis.verdict == "REJECTED" and finding.status == STATUS_VERIFIED:
            contradictions.append("Differential analysis rejected but finding is VERIFIED")

        # Check if evidence contradicts finding
        for e in finding.evidence:
            if "not vulnerable" in e.description.lower() and finding.status == STATUS_VERIFIED:
                contradictions.append("Evidence says 'not vulnerable' but finding is VERIFIED")
            if "candidate" in e.description.lower() and finding.status == STATUS_VERIFIED:
                contradictions.append("Evidence says 'candidate' but finding is VERIFIED")

        if contradictions:
            return ReviewCheck(
                category=ReviewCategory.CONTRADICTION_DETECTION,
                passed=False,
                details="Contradictions detected: " + "; ".join(contradictions),
                evidence=contradictions,
                confidence_impact=-0.4
            )
        else:
            return ReviewCheck(
                category=ReviewCategory.CONTRADICTION_DETECTION,
                passed=True,
                details="No contradictions detected",
                confidence_impact=0.1
            )


class ContextAnalyzer:
    """Analyzes contextual factors that may affect finding validity."""

    async def analyze(self, finding: Finding, context: ScanContext, diff_analysis: Optional[DifferentialAnalysis]) -> ReviewCheck:
        """Analyze contextual factors."""
        context_factors = []
        impact = 0.0

        # Check if endpoint is in scope
        ep = context.endpoints.get(finding.endpoint)
        if ep and ep.scope_status != "IN_SCOPE":
            context_factors.append("Endpoint is OUT_OF_SCOPE")
            impact -= 0.5

        # Check if finding was from passive-only scan
        if not context.config.active_requested:
            context_factors.append("Passive-only scan (no active verification)")
            impact -= 0.2

        # Check if profile supports this vulnerability class
        # (This would check the vulnerability registry)

        # Check for rate limiting / WAF indicators
        for e in finding.evidence:
            if "429" in e.response_summary or "rate limit" in e.response_summary.lower():
                context_factors.append("Rate limiting detected")
                impact -= 0.2
            if "waf" in e.response_summary.lower() or "blocked" in e.response_summary.lower():
                context_factors.append("WAF blocking detected")
                impact -= 0.3

        if context_factors:
            return ReviewCheck(
                category=ReviewCategory.CONTEXT_ANALYSIS,
                passed=impact >= -0.2,
                details="Context factors: " + "; ".join(context_factors),
                evidence=context_factors,
                confidence_impact=impact
            )
        else:
            return ReviewCheck(
                category=ReviewCategory.CONTEXT_ANALYSIS,
                passed=True,
                details="No adverse context factors",
                confidence_impact=0.0
            )


class IndependentReviewer:
    """Main independent review orchestrator."""

    def __init__(self):
        self.alternative_analyzer = AlternativeExplanationAnalyzer()
        self.negative_validator = NegativeControlValidator()
        self.reproducibility_checker = ReproducibilityChecker()
        self.evidence_assessor = EvidenceQualityAssessor()
        self.contradiction_detector = ContradictionDetector()
        self.context_analyzer = ContextAnalyzer()

    async def review_finding(self, finding: Finding, context: ScanContext) -> IndependentReviewResult:
        """Perform complete independent review of a finding."""
        started_at = time.time()

        # Get differential analysis if available
        diff_analysis = None
        for e in finding.evidence:
            if e.detail.get("differential_analysis"):
                try:
                    diff_analysis = e.detail["differential_analysis"]
                    if isinstance(diff_analysis, dict):
                        # Convert dict back to DifferentialAnalysis-like object
                        class DiffObj:
                            def __init__(self, d):
                                for k, v in d.items():
                                    setattr(self, k, v)
                        diff_analysis = DiffObj(diff_analysis)
                except:
                    pass
                break

        # Run all review checks
        checks = []

        checks.append(await self.alternative_analyzer.analyze(finding, context, diff_analysis))
        checks.append(await self.negative_validator.validate(finding, context, diff_analysis))
        checks.append(await self.reproducibility_checker.check(finding, context, diff_analysis))
        checks.append(await self.evidence_assessor.assess(finding, context, diff_analysis))
        checks.append(await self.contradiction_detector.detect(finding, context, diff_analysis))
        checks.append(await self.context_analyzer.analyze(finding, context, diff_analysis))

        # Calculate overall confidence
        base_confidence = finding.confidence
        confidence_adjustment = sum(c.confidence_impact for c in checks)
        overall_confidence = max(0.0, min(1.0, base_confidence + confidence_adjustment))

        # Determine verdict
        passed_checks = sum(1 for c in checks if c.passed)
        total_checks = len(checks)
        pass_rate = passed_checks / total_checks

        if overall_confidence >= 0.8 and pass_rate >= 0.8:
            verdict = ReviewVerdict.CONFIRMED
        elif overall_confidence <= 0.3 or pass_rate <= 0.3:
            verdict = ReviewVerdict.REJECTED
        elif overall_confidence >= 0.5 and pass_rate >= 0.5:
            verdict = ReviewVerdict.INCONCLUSIVE
        else:
            verdict = ReviewVerdict.NEEDS_MORE_EVIDENCE

        # Generate summary
        summary_parts = []
        for c in checks:
            status = "✓" if c.passed else "✗"
            summary_parts.append(f"{status} {c.category.value}: {c.details}")

        summary = "Independent Review Results:\n" + "\n".join(summary_parts)
        summary += f"\n\nOverall Confidence: {overall_confidence:.2f} (base: {base_confidence:.2f}, adjustment: {confidence_adjustment:+.2f})"
        summary += f"\nPass Rate: {passed_checks}/{total_checks} ({pass_rate:.0%})"
        summary += f"\nVerdict: {verdict.value}"

        finished_at = time.time()

        return IndependentReviewResult(
            finding_id=finding.id,
            finding_category=finding.category,
            finding_endpoint=finding.endpoint,
            verdict=verdict,
            checks=checks,
            overall_confidence=overall_confidence,
            summary=summary,
            reviewer_notes="",
            started_at=started_at,
            finished_at=finished_at,
        )

    async def review_all_findings(self, context: ScanContext) -> List[IndependentReviewResult]:
        """Review all verified findings."""
        results = []
        for finding in context.findings:
            if finding.status == STATUS_VERIFIED:
                result = await self.review_finding(finding, context)
                results.append(result)

                # Update finding based on review
                if result.verdict == ReviewVerdict.REJECTED:
                    finding.status = "REJECTED"
                    finding.state = "REJECTED"
                    finding.confidence = result.overall_confidence
                elif result.verdict == ReviewVerdict.CONFIRMED:
                    finding.confidence = result.overall_confidence
                elif result.verdict == ReviewVerdict.INCONCLUSIVE:
                    finding.status = "CANDIDATE"
                    finding.state = "CANDIDATE"
                    finding.confidence = result.overall_confidence

        return results


# Global reviewer instance
_independent_reviewer: Optional[IndependentReviewer] = None


def get_independent_reviewer() -> IndependentReviewer:
    global _independent_reviewer
    if _independent_reviewer is None:
        _independent_reviewer = IndependentReviewer()
    return _independent_reviewer


async def run_independent_review(context: ScanContext) -> List[IndependentReviewResult]:
    """Run independent review on all verified findings."""
    reviewer = get_independent_reviewer()
    return await reviewer.review_all_findings(context)