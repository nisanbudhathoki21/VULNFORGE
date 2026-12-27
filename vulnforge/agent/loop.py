"""Assessment loop: observe, hypothesize, plan, verify, record. Bounded by max_rounds.

Round 1 is passive observation with no active checks. Each later round runs only the classes the
planner marked RUN, through the normal pipeline and its safety gates. A NEEDS_APPROVAL class stops
the loop and is recorded as pending; it is never run automatically.
"""
from __future__ import annotations

import dataclasses
from typing import Any, Dict, FrozenSet, List, Optional

from ..engine.orchestrator import run_scan
from ..engine.vulnerability_registry import build_vulnerability_matrix  # noqa: F401  (documents the matrix source)
from . import evidence as EV
from .hypotheses import (Hypothesis, CONFIRMED_BY_SCANNER, OPEN_UNRESOLVED, PROPOSED, REFUTED_IN_TESTED_SCOPE, UNTESTED,
                         generate_hypotheses)
from .memory import AssessmentMemory
from .planner import NEEDS_APPROVAL, RUN, plan

# Scanner matrix status -> hypothesis status. Anything not clearly CONFIRMED or TESTED_CLEAN stays open.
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
                   sensitive: FrozenSet[str] = frozenset()) -> Dict[str, Any]:
    memory.new_assessment(assessment_id, base_config.target)
    hyps: Dict[str, Dict[str, Any]] = {}
    ran: List[str] = []
    rounds: List[Dict[str, Any]] = []
    pending: List[str] = []
    stop_reason = "no further RUN decisions"
    last_ctx = None
    round_no = 1

    # Round 1: passive observation only.
    cfg = dataclasses.replace(base_config, active_requested=False, check_classes=None,
                              scan_id=f"{assessment_id}-r1")
    memory.record_round(assessment_id, 1, "observe", cfg.scan_id, [])
    ctx = run_scan(cfg, authorization).context
    memory.finish_round(assessment_id, 1)
    last_ctx = ctx

    while True:
        snap = EV.snapshot(ctx)
        for h in generate_hypotheses(snap):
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
        rounds.append({"round": round_no, "kind": "observe" if round_no == 1 else "plan",
                       "decisions": items, "scheduled_for_next_round": scheduled,
                       "snapshot": {"endpoints": len(snap["endpoints"]), "parameters": len(snap["parameters"]),
                                    "correlations": len(snap["correlations"]),
                                    "dashboard_observed": snap["dashboard_observed"]}})
        if pending:
            stop_reason = "awaiting human approval for: " + ", ".join(sorted(set(pending)))
            break
        if not scheduled:
            break
        if round_no >= max_rounds:
            stop_reason = f"round limit ({max_rounds}) reached"
            break
        round_no += 1
        cfg = dataclasses.replace(base_config, active_requested=True, check_classes=scheduled,
                                  scan_id=f"{assessment_id}-r{round_no}")
        memory.record_round(assessment_id, round_no, "verify", cfg.scan_id, scheduled)
        ctx = run_scan(cfg, authorization).context
        memory.finish_round(assessment_id, round_no)
        last_ctx = ctx
        ran.extend(scheduled)
        matrix = {row["class_id"]: row["status"] for row in (ctx.vulnerability_matrix or [])}
        _resolve(hyps, matrix, scheduled)
        for h in [h for h in hyps.values() if h["class_id"] in scheduled]:
            memory.upsert_hypothesis(assessment_id, h, round_no)
        rounds.append({"round": round_no, "kind": "verify", "executed": scheduled,
                       "matrix_status": {c: matrix.get(c, "") for c in scheduled}})

    # Hypotheses whose class never ran stay UNTESTED (not refuted).
    for h in hyps.values():
        if h["status"] == PROPOSED:
            h["status"] = UNTESTED
            memory.upsert_hypothesis(assessment_id, h, round_no)

    verified = [f for f in (last_ctx.findings if last_ctx else []) if getattr(f, "status", "") == "VERIFIED"]
    return {
        "assessment_id": assessment_id,
        "reasoning": REASONING_PROVIDER,
        "stop_reason": stop_reason,
        "rounds": rounds,
        "hypotheses": list(hyps.values()),
        "scanner_verified_findings": [{"id": f.id, "title": f.title, "endpoint": f.endpoint, "status": f.status}
                                      for f in verified],
        "pending_approvals": sorted(set(pending)),
    }
