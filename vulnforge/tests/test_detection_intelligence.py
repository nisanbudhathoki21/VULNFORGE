from types import SimpleNamespace

import pytest

from vulnforge.engine.detection_intelligence import (
    DetectionResult,
    build_detection_results,
    result_from_plan,
)


def test_detection_result_rejects_invalid_confidence_and_verdict():
    with pytest.raises(ValueError):
        DetectionResult("x", "/", "test", confidence=1.1)
    with pytest.raises(ValueError):
        DetectionResult("x", "/", "test", verdict="exploited")


def test_result_from_verified_execution_preserves_evidence_ids_only():
    plan = SimpleNamespace(
        test_id="t-1", test_type="cross-account-object-authorization",
        endpoint="/api/item/1", hypothesis_id="h-1", methodology={},
    )
    record = {
        "test_id": "t-1", "hypothesis_id": "h-1", "status": "VERIFIED",
        "endpoint": "/api/item/1", "baseline_exchange_id": "ex-1",
        "cross_account_exchange_id": "ex-2", "request_body": "must not be copied",
        "Authorization": "must not be copied",
    }
    result = result_from_plan(plan, record)
    assert result.verdict == "confirmed"
    assert result.coverage_status == "verified"
    assert result.evidence_refs == ["ex-1", "ex-2"]
    assert "request_body" not in str(result.to_dict())
    assert "Authorization" not in str(result.to_dict())


def test_build_detection_results_distinguishes_planned_from_blocked():
    planned = SimpleNamespace(
        test_id="t-1", test_type="xss", endpoint="/search",
        hypothesis_id="h-1", status="PLANNED", methodology={},
    )
    blocked = SimpleNamespace(
        test_id="t-2", test_type="ssrf", endpoint="/fetch",
        hypothesis_id="h-2", status="BLOCKED", methodology={},
    )
    ctx = SimpleNamespace(test_plan=[planned, blocked], tests=[
        {"test_id": "t-2", "type": "ssrf", "status": "NOT_RUN", "reason": "approval required"}
    ])
    rows = build_detection_results(ctx)
    assert [(row["detector_id"], row["coverage_status"]) for row in rows] == [
        ("xss", "planned"), ("ssrf", "blocked")
    ]


def test_incomplete_execution_is_not_reported_as_confirmed():
    plan = SimpleNamespace(
        test_id="t-1", test_type="bola", endpoint="/api/item",
        hypothesis_id="h-1", methodology={},
    )
    result = result_from_plan(plan, {"test_id": "t-1", "status": "INCOMPLETE"})
    assert result.verdict == "unconfirmed"
    assert result.coverage_status == "partially_tested"
