"""Dashboard routes for the assessment agent (Batch 9).

These routes never return credentials, bearer tokens, or raw request headers. Hypotheses returned
here are proposals; scanner-verified results are only read through the existing scan endpoints
using the scan ids recorded per round.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .service import AssessmentManager, ServiceError

router = APIRouter(prefix="/api/vf/agent")
_MANAGER: Optional[AssessmentManager] = None


def manager() -> AssessmentManager:
    global _MANAGER
    if _MANAGER is None:
        data_dir = os.environ.get("VULNFORGE_AGENT_DIR", str(Path.cwd() / "vulnforge_agent"))
        _MANAGER = AssessmentManager(data_dir, scan_db_path=os.environ.get("VULNFORGE_SCAN_DB_PATH"))
    return _MANAGER


class AssessmentCreate(BaseModel):
    target_url: str = Field(min_length=1, max_length=2048)
    safety_mode: str = "safe-active"
    test_profile: str = "full"
    max_rounds: int = Field(default=3, ge=1, le=5)
    provider: str = Field(default="deterministic", min_length=1, max_length=32)
    authorized: bool = False


class ApprovalDecision(BaseModel):
    class_id: str = Field(min_length=1, max_length=64)
    confirmation: str = Field(default="", max_length=200)


def _call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.code, detail=str(exc)) from exc


@router.post("/assessments")
def create_assessment(req: AssessmentCreate):
    return _call(manager().create, target=req.target_url, safety_mode=req.safety_mode,
                 test_profile=req.test_profile, max_rounds=req.max_rounds, provider=req.provider,
                 authorized=req.authorized)


@router.get("/assessments")
def list_assessments():
    return {"assessments": manager().list()}


@router.get("/assessments/{assessment_id}")
def get_assessment(assessment_id: str):
    return _call(manager().get, assessment_id)


@router.get("/assessments/{assessment_id}/hypotheses")
def get_hypotheses(assessment_id: str):
    data = _call(manager().get, assessment_id)
    return {"assessment_id": assessment_id, "hypotheses": data["hypotheses"], "notice": data["notice"]}


@router.get("/assessments/{assessment_id}/history")
def get_history(assessment_id: str):
    data = _call(manager().get, assessment_id)
    return {"assessment_id": assessment_id, "rounds": data["rounds"], "decisions": data["decisions"],
            "approvals": data["approvals"], "specialist_reports": data.get("specialist_reports", []),
            "reasoning_summary": data["reasoning_summary"]}


@router.post("/assessments/{assessment_id}/pause")
def pause_assessment(assessment_id: str):
    return _call(manager().pause, assessment_id)


@router.post("/assessments/{assessment_id}/resume")
def resume_assessment(assessment_id: str):
    return _call(manager().resume, assessment_id)


@router.post("/assessments/{assessment_id}/stop")
def stop_assessment(assessment_id: str):
    return _call(manager().stop, assessment_id)


@router.post("/assessments/{assessment_id}/approve")
def approve_operation(assessment_id: str, req: ApprovalDecision):
    return _call(manager().approve, assessment_id, req.class_id, req.confirmation)
