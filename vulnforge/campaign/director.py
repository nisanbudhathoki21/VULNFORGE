"""Campaign Director: runs the OPPLAN's ready frontier through registered specialists.

The Director does not choose tools or touch the network. It:

* runs only specialists registered explicitly for an action class;
* checks control state (pause, emergency stop) before every step;
* spends a request budget per step and stops when it is exhausted;
* requires a consumed human approval for every consequential action;
* blocks an objective when a specialist raises, returns inconclusive, or
  returns no evidence, instead of marking it complete;
* completes an objective only after a verifier other than the executor
  confirms it, and only with evidence references.

Specialists and verifiers are plain callables supplied by the caller. Their
outputs are validated here; their claims are never trusted on their own.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from ..governance.approvals import ApprovalError, ApprovalGate, requires_approval
from ..governance.audit_chain import AuditChain
from .opplan import Objective, Opplan

OUTCOMES = frozenset({"finding", "no-finding"})


class BudgetExhausted(RuntimeError):
    pass


class RequestBudget:
    def __init__(self, units: int):
        if units < 0:
            raise ValueError("budget must be non-negative")
        self.total = units
        self.spent = 0

    def spend(self, n: int = 1) -> None:
        if self.spent + n > self.total:
            raise BudgetExhausted(f"budget {self.total} exhausted at {self.spent}")
        self.spent += n

    @property
    def remaining(self) -> int:
        return self.total - self.spent


class Control:
    """Pause and emergency stop. Stop is irreversible for the run that receives it."""

    def __init__(self, chain: AuditChain):
        self.chain = chain
        self.paused = False
        self.stopped = False
        self.stop_reason: Optional[str] = None

    def pause(self, actor: str) -> None:
        self.paused = True
        self.chain.append(actor, "control.paused", {})

    def resume(self, actor: str) -> None:
        if self.stopped:
            raise RuntimeError("a stopped run cannot be resumed")
        self.paused = False
        self.chain.append(actor, "control.resumed", {})

    def emergency_stop(self, actor: str, reason: str) -> None:
        self.stopped = True
        self.stop_reason = reason
        self.chain.append(actor, "control.emergency_stop", {"reason": reason})


@dataclass
class SpecialistResult:
    outcome: str                       # "finding" | "no-finding" | "inconclusive"
    evidence: List[str] = field(default_factory=list)
    summary: str = ""


@dataclass
class RunReport:
    status: str                        # completed | paused | stopped | budget_exhausted | awaiting_approval | idle
    steps: List[Dict[str, Any]] = field(default_factory=list)


Specialist = Callable[[Objective, Dict[str, Any]], SpecialistResult]
Verifier = Callable[[Objective, SpecialistResult], Optional[str]]


class CampaignDirector:
    def __init__(self, *, plan: Opplan, chain: AuditChain, gate: ApprovalGate,
                 control: Control, budget: RequestBudget, target: str):
        self.plan = plan
        self.chain = chain
        self.gate = gate
        self.control = control
        self.budget = budget
        self.target = target
        self._specialists: Dict[str, tuple] = {}

    # ------------------------------------------------------------ registration
    def register(self, action_class: str, name: str, specialist: Specialist, verifier: Verifier) -> None:
        if action_class in self._specialists:
            raise ValueError(f"action class {action_class!r} already has a specialist")
        if not name or not callable(specialist) or not callable(verifier):
            raise ValueError("name, specialist and verifier are required")
        self._specialists[action_class] = (name, specialist, verifier)

    # ------------------------------------------------------------------- run
    def run(self, approvals: Optional[Dict[str, str]] = None) -> RunReport:
        """Run until the frontier is empty or a control stops it.

        ``approvals`` maps objective id -> approval request id. Each approval is
        consumed once, on the exact action class and target of its objective.
        """
        approvals = dict(approvals or {})
        report = RunReport(status="idle")
        while True:
            if self.control.stopped:
                report.status = "stopped"
                break
            if self.control.paused:
                report.status = "paused"
                break
            ready = self.plan.ready()
            if not ready:
                report.status = "idle"
                break
            obj = ready[0]
            step = {"objective": obj.id, "action_class": obj.action_class}
            try:
                self.budget.spend(1)
            except BudgetExhausted as exc:
                step["result"] = "budget_exhausted"
                report.steps.append(step)
                report.status = "budget_exhausted"
                self.chain.append("director", "budget.exhausted", {"detail": str(exc)})
                break
            if obj.action_class not in self._specialists:
                self.plan.block(obj.id, f"no specialist registered for {obj.action_class!r}")
                step["result"] = "blocked: no specialist"
                report.steps.append(step)
                continue
            name, specialist, verifier = self._specialists[obj.action_class]
            if requires_approval(obj.action_class):
                req_id = approvals.get(obj.id)
                if req_id is None:
                    step["result"] = "awaiting_approval"
                    report.steps.append(step)
                    report.status = "awaiting_approval"
                    self.chain.append("director", "step.awaiting_approval", {"objective": obj.id})
                    break
                try:
                    self.gate.consume(req_id, action_class=obj.action_class, target=self.target, actor=name)
                except ApprovalError as exc:
                    self.plan.block(obj.id, f"approval rejected: {exc}")
                    step["result"] = "blocked: approval rejected"
                    report.steps.append(step)
                    continue
            self.plan.start(obj.id, executor=name)
            self.chain.append(name, "objective.started", {"objective": obj.id})
            try:
                result = specialist(obj, {"target": self.target, "revision": self.plan.revision})
            except Exception as exc:  # specialist failure is recorded and contained
                self.plan.block(obj.id, f"specialist error: {type(exc).__name__}")
                self.chain.append(name, "objective.failed", {"objective": obj.id, "error": type(exc).__name__})
                step["result"] = "blocked: specialist error"
                report.steps.append(step)
                continue
            if not isinstance(result, SpecialistResult) or result.outcome not in OUTCOMES | {"inconclusive"}:
                self.plan.block(obj.id, "invalid specialist result")
                step["result"] = "blocked: invalid result"
                report.steps.append(step)
                continue
            if result.outcome == "inconclusive" or not result.evidence:
                self.plan.block(obj.id, "inconclusive or no evidence")
                self.chain.append(name, "objective.blocked", {"objective": obj.id,
                                                             "reason": "inconclusive or no evidence"})
                step["result"] = "blocked: inconclusive"
                report.steps.append(step)
                continue
            verifier_name = None
            try:
                verifier_name = verifier(obj, result)
            except Exception as exc:
                verifier_name = None
                self.chain.append(name, "verification.error", {"objective": obj.id, "error": type(exc).__name__})
            if not verifier_name or verifier_name == name:
                self.plan.block(obj.id, "not independently verified")
                step["result"] = "blocked: not verified"
                report.steps.append(step)
                continue
            self.plan.complete(obj.id, evidence=result.evidence, verifier=verifier_name)
            self.chain.append(verifier_name, "objective.completed", {
                "objective": obj.id, "outcome": result.outcome, "evidence": result.evidence})
            step["result"] = f"completed: {result.outcome}"
            report.steps.append(step)
        self.chain.append("director", "run.ended", {"status": report.status, "steps": len(report.steps)})
        return report
