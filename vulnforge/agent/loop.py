"""Assessment loop: observe, hypothesize, plan, verify, record. Bounded by max_rounds.

Round 1 is passive observation with no active checks. Each later round runs only the classes the
planner marked RUN, through the normal pipeline and its safety gates. A NEEDS_APPROVAL class stops
the loop and is recorded as pending; it is never run automatically.
"""
from __future__ import annotations

import dataclasses
from typing import Any, Callable, Dict, FrozenSet, List, Optional

from ..engine.orchestrator import run_scan
from ..engine.vulnerability_registry import build_vulnerability_matrix  # noqa: F401  (documents the matrix source)
from . import evidence as EV
from .hypotheses import (Hypothesis, CONFIRMED_BY_SCANNER, OPEN_UNRESOLVED, PROPOSED, REFUTED_IN_TESTED_SCOPE, UNTESTED,
                         generate_hypotheses, hypotheses_from_specialists)
from .memory import AssessmentMemory
from .planner import NEEDS_APPROVAL, RUN, SENSITIVE_CLASSES, plan
from .specialists import investigate

# Scanner matrix status -> hypothesis status. Anything not clearly CONFIRMED or TESTED_CLEAN stays open.
class AssessmentStopped(Exception):
    """Raised at a checkpoint when an operator stops the assessment."""


def _checkpoint(control, stage: str) -> None:
    """Round-boundary control point. A controller may block (pause) or raise AssessmentStopped (stop)."""
    if control is not None:
        control.checkpoint(stage)


_RESOLUTION = {"CONFIRMED": CONFIRMED_BY_SCANNER, "TESTED_CLEAN": REFUTED_IN_TESTED_SCOPE}
REASONING_PROVIDER = "deterministic-rules (no language model connected)"


def _resolve(hyps: Dict[str, Any], matrix: Dict[str, str], ran: List[str]) -> None:
    for h in hyps.values():
        if h["class_id"] in ran:
            status = matrix.get(h["class_id"], "")
            h["scanner_status"] = status
            h["status"] = _RESOLUTION.get(status, OPEN_UNRESOLVED)


def run_assessment(base_config, authorization, memory: AssessmentMemory, *, assessment_id: str,
                   max_rounds: int = 3, approvals: FrozenSet[str] = frozenset(),
                   sensitive: FrozenSet[str] = SENSITIVE_CLASSES, control=None,
                   persist: Optional[Callable[[Any], None]] = None, provider: str = "deterministic") -> Dict[str, Any]:
    """Run one attempt of an assessment. Re-running the same id resumes from the persisted memory."""
    memory.new_assessment(assessment_id, base_config.target)
    hyps: Dict[str, Dict[str, Any]] = {h["hypothesis_id"]: h for h in memory.load_hypotheses(assessment_id)}
    ran: List[str] = memory.executed_classes(assessment_id)
    rounds: List[Dict[str, Any]] = []
    pending: List[str] = []
    limit_hit = False
    last_ctx = None
    first = memory.max_round(assessment_id) + 1
    round_no = first

    # First round of this attempt: passive observation only.
    _checkpoint(control, f"before-round-{round_no}")
    cfg = dataclasses.replace(base_config, active_requested=False, check_classes=None,
                              scan_id=f"{assessment_id}-r{round_no}")
    memory.record_round(assessment_id, round_no, "observe", cfg.scan_id, [])
    result = run_scan(cfg, authorization)
    if persist is not None:
        persist(result)   # scanner evidence is saved beside ordinary scans
    ctx = result.context
    memory.finish_round(assessment_id, round_no)
    last_ctx = ctx
    attempt_rounds = 1

    while True:
        snap = EV.snapshot(ctx)
        if provider == "deterministic":
            specialist_reports = investigate(snap, provider=provider)
        else:
            from .llm import llm_call_budget
            used_calls = sum(max(0, int(row.get("report", {}).get("call_count", 0) or 0))
                             for row in memory.history(assessment_id).get("specialist_reports", []))
            remaining_calls = max(0, llm_call_budget() - used_calls)
            specialist_reports = investigate(snap, provider=provider, max_llm_calls=remaining_calls)
        memory.record_specialist_reports(assessment_id, round_no, specialist_reports)
        # Both the core rules and the specialist roster feed the same hypothesis store.
        # Specialist leads remain proposals and cannot directly create scan findings.
        new_hypotheses = generate_hypotheses(snap) + hypotheses_from_specialists(specialist_reports)
        for h in new_hypotheses:
            d = h.to_dict()
            if d["hypothesis_id"] not in hyps:
                hyps[d["hypothesis_id"]] = d
                memory.upsert_hypothesis(assessment_id, d, round_no)
        granted = frozenset(approvals) | frozenset(memory.granted_classes(assessment_id))
        items = [p.to_dict() for p in plan([Hypothesis(**d) for d in hyps.values()], config=base_config,
                                           authorization=authorization, approvals=granted, sensitive=sensitive,
                                           already_run=frozenset(ran))]
        memory.record_decisions(assessment_id, round_no, items)
        for it in items:
            if it["decision"] == NEEDS_APPROVAL:
                memory.request_approval(assessment_id, it["class_id"])
                pending.append(it["class_id"])
        scheduled = [it["class_id"] for it in items if it["decision"] == RUN]
        rounds.append({"round": round_no, "kind": "observe" if round_no == first else "plan",
                       "decisions": items, "scheduled_for_next_round": scheduled,
                       "snapshot": {"endpoints": len(snap["endpoints"]), "parameters": len(snap["parameters"]),
                                    "correlations": len(snap["correlations"]),
                                    "dashboard_observed": snap["dashboard_observed"]},
                       "specialists": specialist_reports})
        # A pending approval blocks only its own class. Other permitted classes still run this round.
        if not scheduled:
            break
        if attempt_rounds >= max_rounds:
            limit_hit = True
            break
        round_no += 1
        attempt_rounds += 1
        _checkpoint(control, f"before-round-{round_no}")
        cfg = dataclasses.replace(base_config, active_requested=True, check_classes=scheduled,
                                  scan_id=f"{assessment_id}-r{round_no}")
        memory.record_round(assessment_id, round_no, "verify", cfg.scan_id, scheduled)
        result = run_scan(cfg, authorization)
        if persist is not None:
            persist(result)
        ctx = result.context
        memory.finish_round(assessment_id, round_no)
        last_ctx = ctx
        ran.extend(scheduled)
        matrix = {row["class_id"]: row["status"] for row in (ctx.vulnerability_matrix or [])}
        _resolve(hyps, matrix, scheduled)
        for h in [h for h in hyps.values() if h["class_id"] in scheduled]:
            memory.upsert_hypothesis(assessment_id, h, round_no)
        rounds.append({"round": round_no, "kind": "verify", "executed": scheduled,
                       "matrix_status": {c: matrix.get(c, "") for c in scheduled}})

    for h in hyps.values():
        if h["status"] == PROPOSED:
            h["status"] = UNTESTED
            memory.upsert_hypothesis(assessment_id, h, round_no)

    if pending:
        stop_reason = "awaiting human approval for: " + ", ".join(sorted(set(pending)))
    elif limit_hit:
        stop_reason = f"round limit ({max_rounds}) reached"
    else:
        stop_reason = "no further RUN decisions"

    verified = [f for f in (last_ctx.findings if last_ctx else []) if getattr(f, "status", "") == "VERIFIED"]
    return {
        "assessment_id": assessment_id,
        "reasoning": REASONING_PROVIDER if provider == "deterministic" else f"{provider} LLM specialists + deterministic policy gates",
        "investigation_model": "specialist-roster-v1 (deterministic)" if provider == "deterministic" else f"llm-specialist-v1 ({provider}; hypotheses only)",
        "stop_reason": stop_reason,
        "rounds": rounds,
        "hypotheses": list(hyps.values()),
        "specialist_reports": memory.history(assessment_id).get("specialist_reports", []),
        "scanner_verified_findings": [{"id": f.id, "title": f.title, "endpoint": f.endpoint, "status": f.status}
                                      for f in verified],
        "pending_approvals": sorted(set(pending)),
    }
