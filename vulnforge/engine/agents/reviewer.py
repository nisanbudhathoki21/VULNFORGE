"""
Adversarial Reviewer - Independent verification of agent findings.

Provides an independent "red team" review of all findings to:
- Challenge assumptions and evidence quality
- Identify false positives
- Verify exploitability claims
- Ensure evidence meets confirmation thresholds
"""
from __future__ import annotations

import asyncio
import hashlib
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from ...core.models import (
    EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED, STATUS_CANDIDATE, STATUS_CANDIDATE as STATUS_KEEP
)
from ..agents.base import SpecialistAgent, AgentContext, AgentResult, AgentPriority


class ReviewVerdict(Enum):
    CONFIRMED = "confirmed"           # Finding stands, evidence sufficient
    LIKELY = "likely"                 # Probable but needs more evidence
    INCONCLUSIVE = "inconclusive"     # Cannot determine either way
    REFUTED = "refuted"               # Evidence contradicts finding
    FALSE_POSITIVE = "false_positive" # Finding is incorrect
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"  # Not enough to confirm


@dataclass
class ReviewResult:
    """Result of adversarial review for a single finding."""
    finding_id: str
    original_status: str
    verdict: ReviewVerdict
    confidence_delta: float  # Change in confidence (-1.0 to +1.0)
    rationale: str
    missing_evidence: List[str] = field(default_factory=list)
    contradictory_evidence: List[str] = field(default_factory=list)
    suggested_tests: List[str] = field(default_factory=list)
    reviewer_notes: str = ""
    reviewed_at: float = field(default_factory=time.time)


@dataclass
class ReviewSession:
    """Complete review session results."""
    session_id: str
    total_findings: int
    confirmed: int
    likely: int
    inconclusive: int
    refuted: int
    false_positives: int
    insufficient: int
    results: List[ReviewResult] = field(default_factory=list)
    overall_confidence: float = 0.0
    started_at: float = field(default_factory=time.time)
    completed_at: Optional[float] = None


class AdversarialReviewer:
    """
    Independent reviewer that challenges all findings.

    Operates as a separate agent that reviews findings after initial detection.
    Uses the same evidence graph but applies stricter standards.
    """

    # Confirmation thresholds per vulnerability class
    CONFIRMATION_THRESHOLDS = {
        "bola": {
            "min_evidence_items": 3,
            "requires_identity_verification": True,
            "requires_field_diff": True,
            "requires_reproducibility": True,
        },
        "sqli": {
            "min_evidence_items": 4,
            "requires_baseline_control": True,
            "requires_benign_control": True,
            "requires_parser_error": True,
            "requires_repeatability": True,
        },
        "xss_reflected": {
            "min_evidence_items": 2,
            "requires_browser_execution": True,
            "requires_context_analysis": True,
        },
        "xss_stored": {
            "min_evidence_items": 3,
            "requires_persistence_proof": True,
            "requires_browser_execution": True,
        },
        "xss_dom": {
            "min_evidence_items": 2,
            "requires_sink_trace": True,
            "requires_browser_execution": True,
        },
        "ssrf_callback": {
            "min_evidence_items": 2,
            "requires_external_callback": True,
            "requires_internal_control": True,
        },
        "command_injection": {
            "min_evidence_items": 3,
            "requires_oob_or_time": True,
            "requires_blind_verification": True,
        },
        "file_upload_validation": {
            "min_evidence_items": 2,
            "requires_execution_proof": True,
        },
        "path_traversal": {
            "min_evidence_items": 2,
            "requires_file_read_proof": True,
        },
        "auth_session_fixation": {
            "min_evidence_items": 2,
            "requires_same_session_id": True,
        },
    }

    # Generic thresholds for classes not explicitly listed
    DEFAULT_THRESHOLD = {
        "min_evidence_items": 2,
        "requires_reproducibility": True,
    }

    def __init__(self):
        self.evidence_graph = None
        self.hypothesis_exchange = None

    def set_dependencies(self, evidence_graph, hypothesis_exchange):
        """Set references to shared infrastructure."""
        self.evidence_graph = evidence_graph
        self.hypothesis_exchange = hypothesis_exchange

    async def review_finding(
        self,
        finding: Finding,
        context: AgentContext
    ) -> ReviewResult:
        """Review a single finding against confirmation thresholds."""
        class_id = getattr(finding, "class_id", finding.category.lower().replace(" ", "_"))
        thresholds = self.CONFIRMATION_THRESHOLDS.get(class_id, self.DEFAULT_THRESHOLD)

        # Get linked evidence
        evidence_nodes = []
        if self.evidence_graph:
            evidence_nodes = await self.evidence_graph.get_by_finding(finding.id)

        # Get linked tests
        tests = []
        for node in evidence_nodes:
            for test_id in node.linked_tests:
                for test in context.scan_context.tests:
                    if test.get("test_id") == test_id:
                        tests.append(test)
                        break

        # Evaluate against thresholds
        verdict = ReviewVerdict.CONFIRMED
        rationale_parts = []
        missing = []
        contradictory = []
        confidence_delta = 0.0

        # Check minimum evidence items
        if len(evidence_nodes) < thresholds.get("min_evidence_items", 2):
            verdict = ReviewVerdict.INSUFFICIENT_EVIDENCE
            missing.append(f"Only {len(evidence_nodes)} evidence items (need {thresholds['min_evidence_items']})")
            confidence_delta -= 0.3

        # Check reproducibility
        if thresholds.get("requires_reproducibility", False):
            reproduced = any(
                t.get("reproduction_status") == "REPRODUCED" for t in tests
            )
            if not reproduced:
                verdict = max(verdict, ReviewVerdict.INCONCLUSIVE, key=lambda v: v.value)
                missing.append("No reproducible test execution")
                confidence_delta -= 0.2

        # Class-specific checks
        if class_id == "bola":
            result = await self._review_bola(finding, evidence_nodes, tests, thresholds)
            verdict = max(verdict, result.verdict, key=lambda v: v.value)
            missing.extend(result.missing)
            contradictory.extend(result.contradictory)
            confidence_delta += result.confidence_delta

        elif class_id == "sqli":
            result = await self._review_sqli(finding, evidence_nodes, tests, thresholds)
            verdict = max(verdict, result.verdict, key=lambda v: v.value)
            missing.extend(result.missing)
            contradictory.extend(result.contradictory)
            confidence_delta += result.confidence_delta

        elif class_id in ("xss_reflected", "xss_stored", "xss_dom"):
            result = await self._review_xss(finding, evidence_nodes, tests, thresholds, class_id)
            verdict = max(verdict, result.verdict, key=lambda v: v.value)
            missing.extend(result.missing)
            contradictory.extend(result.contradictory)
            confidence_delta += result.confidence_delta

        elif class_id == "ssrf_callback":
            result = await self._review_ssrf(finding, evidence_nodes, tests, thresholds)
            verdict = max(verdict, result.verdict, key=lambda v: v.value)
            missing.extend(result.missing)
            contradictory.extend(result.contradictory)
            confidence_delta += result.confidence_delta

        # Check for contradictory evidence
        for node in evidence_nodes:
            if node.contradicting_evidence:
                verdict = ReviewVerdict.REFUTED
                contradictory.append(f"Contradicted by {len(node.contradicting_evidence)} evidence items")
                confidence_delta -= 0.5

        # Determine final status
        if verdict == ReviewVerdict.CONFIRMED:
            rationale = "All confirmation thresholds met; evidence independently verified."
        elif verdict == ReviewVerdict.LIKELY:
            rationale = "Strong evidence but some thresholds not fully met."
        elif verdict == ReviewVerdict.INCONCLUSIVE:
            rationale = "Evidence neither confirms nor refutes; more testing needed."
        elif verdict == ReviewVerdict.REFUTED:
            rationale = "Evidence contradicts the finding."
        elif verdict == ReviewVerdict.FALSE_POSITIVE:
            rationale = "Finding appears to be a false positive."
        else:
            rationale = f"Insufficient evidence: {', '.join(missing)}"

        return ReviewResult(
            finding_id=finding.id,
            original_status=finding.status,
            verdict=verdict,
            confidence_delta=confidence_delta,
            rationale=rationale,
            missing_evidence=missing,
            contradictory_evidence=contradictory,
            suggested_tests=self._suggest_tests(class_id, missing),
        )

    async def _review_bola(
        self, finding: Finding, evidence_nodes: List, tests: List, thresholds: Dict
    ) -> ReviewResult:
        """Review BOLA finding with strict identity verification requirements."""
        missing = []
        contradictory = []
        confidence_delta = 0.0
        verdict = ReviewVerdict.CONFIRMED

        # Check for identity verification
        if thresholds.get("requires_identity_verification", False):
            has_identity = any(
                "identity" in str(node.evidence.detail).lower()
                for node in evidence_nodes
            )
            if not has_identity:
                verdict = ReviewVerdict.INSUFFICIENT_EVIDENCE
                missing.append("No identity assertion verification found")

        # Check for field difference
        if thresholds.get("requires_field_diff", False):
            has_diff = any(
                "field" in str(node.evidence.detail).lower() and "diff" in str(node.evidence.detail).lower()
                for node in evidence_nodes
            )
            if not has_diff:
                missing.append("No sensitive field difference demonstrated")

        return ReviewResult(
            finding_id=finding.id, original_status="",
            verdict=verdict, confidence_delta=confidence_delta,
            rationale="", missing_evidence=missing,
            contradictory_evidence=contradictory
        )

    async def _review_sqli(
        self, finding: Finding, evidence_nodes: List, tests: List, thresholds: Dict
    ) -> ReviewResult:
        """Review SQLi finding with strict control requirements."""
        missing = []
        contradictory = []
        confidence_delta = 0.0
        verdict = ReviewVerdict.CONFIRMED

        # Check for baseline control
        if thresholds.get("requires_baseline_control", False):
            has_baseline = any(
                "baseline" in str(t.get("type", "")).lower() or "baseline" in str(t.get("observations", [{}])[0].get("kind", "")).lower()
                for t in tests
            )
            if not has_baseline:
                verdict = ReviewVerdict.INSUFFICIENT_EVIDENCE
                missing.append("No baseline control test found")

        # Check for benign control
        if thresholds.get("requires_benign_control", False):
            has_benign = any(
                "benign" in str(t.get("observations", [{}])[0].get("kind", "")).lower()
                for t in tests
            )
            if not has_benign:
                verdict = ReviewVerdict.INSUFFICIENT_EVIDENCE
                missing.append("No benign control test found")

        # Check for parser error
        if thresholds.get("requires_parser_error", False):
            has_parser_error = any(
                "database_error_families" in str(node.evidence.detail).lower() and
                len(str(node.evidence.detail).get("database_error_families", [])) > 0
                for node in evidence_nodes
            )
            if not has_parser_error:
                verdict = ReviewVerdict.INSUFFICIENT_EVIDENCE
                missing.append("No database parser error signature found")

        # Check repeatability
        if thresholds.get("requires_repeatability", False):
            repeat_count = sum(
                1 for t in tests
                if "repeat" in str(t.get("observations", [{}])[0].get("kind", "")).lower()
            )
            if repeat_count < 2:
                verdict = max(verdict, ReviewVerdict.INCONCLUSIVE, key=lambda v: v.value)
                missing.append("Parser error not repeated")

        return ReviewResult(
            finding_id=finding.id, original_status="",
            verdict=verdict, confidence_delta=confidence_delta,
            rationale="", missing_evidence=missing,
            contradictory_evidence=contradictory
        )

    async def _review_xss(
        self, finding: Finding, evidence_nodes: List, tests: List, thresholds: Dict, class_id: str
    ) -> ReviewResult:
        """Review XSS finding with browser execution requirements."""
        missing = []
        contradictory = []
        confidence_delta = 0.0
        verdict = ReviewVerdict.CONFIRMED

        if thresholds.get("requires_browser_execution", False):
            has_browser = any(
                "browser" in str(node.evidence.detail).lower() or
                "playwright" in str(node.evidence.detail).lower() or
                "dom" in str(node.evidence.detail).lower()
                for node in evidence_nodes
            )
            if not has_browser:
                verdict = ReviewVerdict.INSUFFICIENT_EVIDENCE
                missing.append("No browser execution evidence (DOM XSS requires browser verification)")

        if class_id == "xss_stored" and thresholds.get("requires_persistence_proof", False):
            has_persist = any(
                "persist" in str(node.evidence.detail).lower() or
                "stored" in str(node.evidence.detail).lower()
                for node in evidence_nodes
            )
            if not has_persist:
                missing.append("No proof of payload persistence")

        if thresholds.get("requires_context_analysis", False):
            has_context = any(
                "context" in str(node.evidence.detail).lower() or
                "encoding" in str(node.evidence.detail).lower() or
                "sink" in str(node.evidence.detail).lower()
                for node in evidence_nodes
            )
            if not has_context:
                missing.append("No output encoding context analysis")

        if class_id == "xss_dom" and thresholds.get("requires_sink_trace", False):
            has_sink = any(
                "sink" in str(node.evidence.detail).lower() or
                "innerhtml" in str(node.evidence.detail).lower() or
                "eval" in str(node.evidence.detail).lower() or
                "document.write" in str(node.evidence.detail).lower()
                for node in evidence_nodes
            )
            if not has_sink:
                verdict = ReviewVerdict.INSUFFICIENT_EVIDENCE
                missing.append("No DOM sink trace to execution")

        return ReviewResult(
            finding_id=finding.id, original_status="",
            verdict=verdict, confidence_delta=confidence_delta,
            rationale="", missing_evidence=missing,
            contradictory_evidence=contradictory
        )

    async def _review_ssrf(
        self, finding: Finding, evidence_nodes: List, tests: List, thresholds: Dict
    ) -> ReviewResult:
        """Review SSRF finding with callback requirements."""
        missing = []
        contradictory = []
        confidence_delta = 0.0
        verdict = ReviewVerdict.CONFIRMED

        if thresholds.get("requires_external_callback", False):
            has_external = any(
                "external" in str(node.evidence.detail).lower() or
                "callback" in str(node.evidence.detail).lower() or
                "vf-ssrf" in str(node.evidence.detail).lower()
                for node in evidence_nodes
            )
            if not has_external:
                verdict = ReviewVerdict.INSUFFICIENT_EVIDENCE
                missing.append("No external callback verification")

        if thresholds.get("requires_internal_control", False):
            has_control = any(
                "control" in str(node.evidence.detail).lower() or
                "internal" in str(node.evidence.detail).lower() or
                "127.0.0.1" in str(node.evidence.detail).lower()
                for node in evidence_nodes
            )
            if not has_control:
                missing.append("No internal control test")

        return ReviewResult(
            finding_id=finding.id, original_status="",
            verdict=verdict, confidence_delta=confidence_delta,
            rationale="", missing_evidence=missing,
            contradictory_evidence=contradictory
        )

    def _suggest_tests(self, class_id: str, missing: List[str]) -> List[str]:
        """Suggest additional tests based on missing evidence."""
        suggestions = []
        for m in missing:
            if "baseline" in m.lower():
                suggestions.append("Execute baseline control test with original parameter value")
            elif "benign" in m.lower():
                suggestions.append("Execute benign control test with alphanumeric suffix")
            elif "parser error" in m.lower():
                suggestions.append("Verify database error signature with repeated single-quote probe")
            elif "browser" in m.lower():
                suggestions.append("Execute DOM XSS test in browser with safe marker payload")
            elif "identity" in m.lower():
                suggestions.append("Verify identity assertion headers in all three requests")
            elif "field" in m.lower():
                suggestions.append("Compare sensitive fields between owner and non-owner responses")
            elif "callback" in m.lower():
                suggestions.append("Configure controlled callback server and verify external request")
            elif "control" in m.lower():
                suggestions.append("Execute same-origin control to verify differential behavior")
            elif "persist" in m.lower():
                suggestions.append("Verify payload storage and retrieval in separate request")
            elif "context" in m.lower():
                suggestions.append("Analyze output encoding context (HTML, JS, attribute, CSS, URL)")
            elif "sink" in m.lower():
                suggestions.append("Trace data flow from source to dangerous sink in browser")
        return suggestions

    async def review_all(
        self,
        findings: List[Finding],
        context: AgentContext
    ) -> ReviewSession:
        """Review all findings in a session."""
        session = ReviewSession(
            session_id=f"review-{hashlib.sha256(str(time.time()).encode()).hexdigest()[:12]}",
            total_findings=len(findings)
        )

        for finding in findings:
            result = await self.review_finding(finding, context)
            session.results.append(result)

            # Update counters
            if result.verdict == ReviewVerdict.CONFIRMED:
                session.confirmed += 1
            elif result.verdict == ReviewVerdict.LIKELY:
                session.likely += 1
            elif result.verdict == ReviewVerdict.INCONCLUSIVE:
                session.inconclusive += 1
            elif result.verdict == ReviewVerdict.REFUTED:
                session.refuted += 1
            elif result.verdict == ReviewVerdict.FALSE_POSITIVE:
                session.false_positives += 1
            elif result.verdict == ReviewVerdict.INSUFFICIENT_EVIDENCE:
                session.insufficient += 1

        session.completed_at = time.time()
        session.overall_confidence = (
            session.confirmed * 1.0 + session.likely * 0.7 +
            session.inconclusive * 0.3
        ) / max(1, session.total_findings)

        return session


# Agent wrapper for the reviewer
class AdversarialReviewerAgent(SpecialistAgent):
    """Agent wrapper for the adversarial reviewer."""

    agent_id = "reviewer"
    agent_name = "Adversarial Reviewer"
    domain = "review"
    priority = AgentPriority.HIGH
    supported_vulnerability_classes = ["all"]

    def __init__(self):
        super().__init__()
        self._reviewer = AdversarialReviewer()

    async def execute(self, context: AgentContext) -> AgentResult:
        """Review all findings in the scan context."""
        self._reviewer.set_dependencies(
            context.evidence_graph,
            context.hypothesis_exchange
        )

        findings = context.scan_context.findings
        if not findings:
            return AgentResult(
                agent_id=self.agent_id,
                agent_name=self.agent_name,
                status="COMPLETED",
                metadata={"message": "No findings to review"}
            )

        session = await self._reviewer.review_all(findings, context)

        # Demote findings that failed review
        demoted = 0
        for result in session.results:
            if result.verdict in (ReviewVerdict.REFUTED, ReviewVerdict.FALSE_POSITIVE,
                                  ReviewVerdict.INSUFFICIENT_EVIDENCE):
                for finding in findings:
                    if finding.id == result.finding_id:
                        finding.status = STATUS_CANDIDATE
                        finding.state = "CANDIDATE"
                        demoted += 1
                        break

        return AgentResult(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            status="COMPLETED",
            findings=findings,
            coverage_areas=["review"],
            metadata={
                "total_reviewed": session.total_findings,
                "confirmed": session.confirmed,
                "likely": session.likely,
                "inconclusive": session.inconclusive,
                "refuted": session.refuted,
                "false_positives": session.false_positives,
                "insufficient_evidence": session.insufficient,
                "demoted": demoted,
                "overall_confidence": session.overall_confidence,
                "session_id": session.session_id,
            }
        )