"""Human approval gate for consequential actions.

Rules enforced here, not by convention:

* Only identities of kind ``human`` can approve or deny. Agents, models and
  the system itself are refused, so an LLM can never approve its own action.
* An approver cannot decide a request that they raised.
* An approval is bound to one action class and one exact target and is
  consumed on first use. Reuse, broadening and replay are refused.
* Every request, decision and consumption is written to the engagement's
  hash-chained audit log.

Actions that do not require approval are listed in ``PASSIVE_CLASSES``.
Anything not listed is treated as consequential (fail closed).
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Dict, Optional

from .audit_chain import AuditChain

PASSIVE_CLASSES = frozenset({"observe", "parse_local", "plan", "report"})
HUMAN = "human"
NON_HUMAN_KINDS = frozenset({"agent", "model", "system"})


class ApprovalError(PermissionError):
    """Raised when an approval action is refused."""


@dataclass
class ApprovalRequest:
    request_id: str
    action_class: str
    target: str
    requested_by: str
    status: str = "pending"          # pending | approved | denied | consumed
    decided_by: Optional[str] = None
    reason: str = ""
    history: list = field(default_factory=list)


def requires_approval(action_class: str) -> bool:
    return action_class not in PASSIVE_CLASSES


class ApprovalGate:
    def __init__(self, chain: AuditChain):
        self.chain = chain
        self._requests: Dict[str, ApprovalRequest] = {}

    # --------------------------------------------------------------- request
    def request(self, action_class: str, target: str, *, requested_by: str, requested_kind: str) -> ApprovalRequest:
        if not action_class or not target or not requested_by:
            raise ApprovalError("action_class, target and requested_by are required")
        req = ApprovalRequest(
            request_id="apr-" + secrets.token_hex(6),
            action_class=action_class,
            target=target,
            requested_by=requested_by,
        )
        self._requests[req.request_id] = req
        self.chain.append(requested_by, "approval.requested", {
            "request_id": req.request_id, "action_class": action_class, "target": target,
            "requested_kind": requested_kind,
        })
        return req

    # ---------------------------------------------------------------- decide
    def decide(self, request_id: str, *, decided_by: str, decided_kind: str, approve: bool, reason: str = "") -> ApprovalRequest:
        req = self._get(request_id)
        if decided_kind != HUMAN:
            self.chain.append(decided_by, "approval.refused", {
                "request_id": request_id, "reason": f"decider kind {decided_kind!r} cannot approve"})
            raise ApprovalError(f"only a human can decide approvals (got {decided_kind!r})")
        if decided_by == req.requested_by:
            self.chain.append(decided_by, "approval.refused", {
                "request_id": request_id, "reason": "self-approval"})
            raise ApprovalError("an approver cannot decide their own request")
        if req.status != "pending":
            raise ApprovalError(f"request is already {req.status}")
        req.status = "approved" if approve else "denied"
        req.decided_by = decided_by
        req.reason = reason
        self.chain.append(decided_by, "approval.decided", {
            "request_id": request_id, "decision": req.status, "reason": reason})
        return req

    # --------------------------------------------------------------- consume
    def consume(self, request_id: str, *, action_class: str, target: str, actor: str) -> None:
        """Use an approval once. Fails unless the action and target match exactly."""
        req = self._get(request_id)
        if req.status != "approved":
            self.chain.append(actor, "approval.use_refused", {"request_id": request_id, "status": req.status})
            raise ApprovalError(f"approval is {req.status}, not approved")
        if action_class != req.action_class or target != req.target:
            self.chain.append(actor, "approval.use_refused", {
                "request_id": request_id, "reason": "action or target does not match"})
            raise ApprovalError("approval does not cover this action or target")
        req.status = "consumed"
        self.chain.append(actor, "approval.consumed", {"request_id": request_id, "target": target})

    def status(self, request_id: str) -> str:
        return self._get(request_id).status

    def _get(self, request_id: str) -> ApprovalRequest:
        if request_id not in self._requests:
            raise ApprovalError("unknown approval request")
        return self._requests[request_id]
