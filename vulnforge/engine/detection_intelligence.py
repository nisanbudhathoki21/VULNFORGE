"""Execution-backed detection records for the unified VulnForge pipeline.

A detector result is deliberately not synonymous with a vulnerability finding:
observations and hypotheses remain distinct from independently verified findings.
"""
from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Optional

VERDICTS = ("observed", "hypothesized", "unconfirmed", "confirmed", "rejected", "untestable")
COVERAGE_STATES = (
    "untested", "planned", "attempted", "partially_tested", "verified",
    "rejected", "blocked", "unsupported",
)


@dataclass
class DetectionResult:
    """Auditable outcome of one detector against one target/property."""

    detector_id: str
    target: str
    hypothesis: str
    methodology: List[str] = field(default_factory=list)
    observations: List[Dict[str, Any]] = field(default_factory=list)
    evidence_refs: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    coverage_status: str = "untested"
    verdict: str = "hypothesized"
    confidence: Optional[float] = None
    severity: Optional[str] = None
    test_id: str = ""
    hypothesis_id: str = ""

    def __post_init__(self) -> None:
        self.detector_id = str(self.detector_id).strip()
        self.target = str(self.target).strip()
        self.hypothesis = str(self.hypothesis).strip()
        if not self.detector_id:
            raise ValueError("detector_id is required")
        if self.verdict not in VERDICTS:
            raise ValueError(f"unsupported detection verdict: {self.verdict}")
        if self.coverage_status not in COVERAGE_STATES:
            raise ValueError(f"unsupported coverage status: {self.coverage_status}")
        if self.confidence is not None:
            self.confidence = float(self.confidence)
            if not math.isfinite(self.confidence) or not 0.0 <= self.confidence <= 1.0:
                raise ValueError("confidence must be a finite value between 0 and 1")
        if self.severity not in (None, "critical", "high", "medium", "low", "info"):
            raise ValueError("unsupported severity")
        self.methodology = _unique_strings(self.methodology)
        self.evidence_refs = _unique_strings(self.evidence_refs)
        self.limitations = _unique_strings(self.limitations)
        self.observations = [dict(item) for item in self.observations if isinstance(item, dict)]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _unique_strings(values: Iterable[Any]) -> List[str]:
    output: List[str] = []
    for value in values:
        item = str(value).strip()
        if item and item not in output:
            output.append(item)
    return output


def _evidence_refs(record: Dict[str, Any]) -> List[str]:
    """Extract identifiers only; never copy request/response bodies or credentials."""
    keys = ("exchange_id", "evidence_id", "artifact_id")
    refs: List[str] = []
    for key, value in record.items():
        if key.endswith(keys) and isinstance(value, str) and value:
            refs.append(value)
    return _unique_strings(refs)


def _safe_observations(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Retain bounded, non-secret execution metadata for later review."""
    allowed = {
        "status", "reproduction_status", "verification_method", "baseline_status",
        "cross_account_status", "repeat_status", "repeat_response_stable",
        "owner_identity_verified", "other_identity_verified", "json_responses_valid",
    }
    return [{key: record[key] for key in allowed if key in record}]


def result_from_plan(planned: Any, record: Optional[Dict[str, Any]] = None) -> DetectionResult:
    """Normalize a planned test and its optional execution record."""
    test_id = str(getattr(planned, "test_id", "") or (record or {}).get("test_id", ""))
    test_type = str(getattr(planned, "test_type", "") or (record or {}).get("type", "unknown"))
    endpoint = str((record or {}).get("endpoint") or getattr(planned, "endpoint", "") or "")
    hypothesis_id = str((record or {}).get("hypothesis_id") or getattr(planned, "hypothesis_id", "") or "")
    methodology = []
    plan_method = getattr(planned, "methodology", None)
    if isinstance(plan_method, dict):
        methodology.extend(str(value) for value in plan_method.values() if isinstance(value, str))
    if record and record.get("verification_method"):
        methodology.append(str(record["verification_method"]))

    status = str((record or {}).get("status") or getattr(planned, "status", "PLANNED")).upper()
    if status == "VERIFIED":
        verdict, coverage = "confirmed", "verified"
    elif status in ("CANDIDATE", "EXECUTED", "INCOMPLETE"):
        verdict, coverage = "unconfirmed", "partially_tested" if status == "INCOMPLETE" else "attempted"
    elif status in ("BLOCKED", "NOT_RUN", "SKIPPED_GATED"):
        verdict, coverage = "untestable", "blocked"
    elif status in ("REJECTED", "KILLED", "FALSE_POSITIVE"):
        verdict, coverage = "rejected", "rejected"
    elif status in ("PLANNED", "PENDING", ""):
        verdict, coverage = "hypothesized", "planned"
    else:
        verdict, coverage = "hypothesized", "untested"

    limitations = []
    reason = (record or {}).get("reason")
    if reason:
        limitations.append(str(reason))
    confidence = (record or {}).get("confidence")
    if not isinstance(confidence, (int, float)):
        confidence = None
    severity = (record or {}).get("severity")
    if severity not in ("critical", "high", "medium", "low", "info"):
        severity = None

    return DetectionResult(
        detector_id=test_type,
        target=endpoint,
        hypothesis=f"Evaluate {test_type} security property",
        methodology=methodology,
        observations=_safe_observations(record or {}),
        evidence_refs=_evidence_refs(record or {}),
        limitations=limitations,
        coverage_status=coverage,
        verdict=verdict,
        confidence=confidence,
        severity=severity,
        test_id=test_id,
        hypothesis_id=hypothesis_id,
    )


def build_detection_results(ctx: Any) -> List[Dict[str, Any]]:
    """Build normalized records from actual plans and executions without inventing coverage."""
    plans = list(getattr(ctx, "test_plan", []) or [])
    tests = list(getattr(ctx, "tests", []) or [])
    by_test_id = {str(row.get("test_id")): row for row in tests if isinstance(row, dict) and row.get("test_id")}
    output: List[Dict[str, Any]] = []
    consumed = set()

    for planned in plans:
        test_id = str(getattr(planned, "test_id", "") or "")
        record = by_test_id.get(test_id)
        if record is not None:
            consumed.add(test_id)
        output.append(result_from_plan(planned, record).to_dict())

    # Some legacy verifiers append execution records without a corresponding plan.
    for record in tests:
        test_id = str(record.get("test_id") or "")
        if test_id and test_id not in consumed:
            output.append(result_from_plan(record, record).to_dict())

    return output
