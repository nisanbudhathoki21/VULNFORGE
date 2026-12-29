"""Evidence-driven planning. Every class gets one decision with an explicit reason.

Decisions:
  RUN                 a deterministic verifier may run in the next round
  SKIP                not run; the reason says exactly which rule stopped it
  NEEDS_APPROVAL      the verifier is sensitive and no human approval is recorded
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, List, Optional

from ..core.profiles import get_profile
from ..engine.vulnerability_registry import class_in_portfolio
from .hypotheses import Hypothesis

RUN = "RUN"
SKIP = "SKIP"
NEEDS_APPROVAL = "NEEDS_APPROVAL"


@dataclass(frozen=True)
class Gate:
    gate_id: str                     # name in the profile's active_check_classes allowlist
    controlled_only: bool = False    # only controlled-active or lab
    needs_identity_config: bool = False


# Only classes with a deterministic verifier in the engine appear here. Nothing else can be scheduled.
CATALOG: Dict[str, Gate] = {
    "path_traversal": Gate("path_traversal_validation", controlled_only=True),
    "configuration": Gate("exposed_file_probe"),
    "authentication_bypass": Gate("auth_identity_probe", controlled_only=True),
    "xss": Gate("reflected_input_validation"),
    "sqli": Gate("sql_injection_validation"),
    "cors": Gate("cors_origin_reflection"),
    "open_redirect": Gate("open_redirect_validation"),
    "bola": Gate("configured_authorization", needs_identity_config=True),
}
CONTROLLED_MODES = ("controlled-active", "lab")
# Policy: these classes send an identity claim or otherwise act as another principal. A human must
# approve each assessment before they run. Approval is recorded in the assessment memory.
SENSITIVE_CLASSES = frozenset({"authentication_bypass"})


@dataclass
class PlanItem:
    class_id: str
    decision: str
    reason: str
    hypothesis_ids: List[str] = field(default_factory=list)
    targets: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def plan(hypotheses: Iterable[Hypothesis], *, config, authorization,
         approvals: FrozenSet[str] = frozenset(), sensitive: FrozenSet[str] = frozenset(),
         already_run: FrozenSet[str] = frozenset()) -> List[PlanItem]:
    hyps = list(hypotheses)
    profile = get_profile(config.profile_name)
    items: List[PlanItem] = []
    for class_id, gate in CATALOG.items():
        mine = [h for h in hyps if h.class_id == class_id]
        ids = [h.hypothesis_id for h in mine]
        targets = sorted({t for h in mine for t in h.evidence})
        if class_id in already_run:
            items.append(PlanItem(class_id, SKIP, "Already executed in an earlier round; repeating it needs new evidence.", ids, targets)); continue
        if not mine:
            items.append(PlanItem(class_id, SKIP, "No evidence-backed hypothesis for this class.")); continue
        if not getattr(config, "active_requested", False):
            items.append(PlanItem(class_id, SKIP, "Active testing was not requested.", ids, targets)); continue
        if not profile.allows_active or gate.gate_id not in profile.active_check_classes:
            items.append(PlanItem(class_id, SKIP,
                                  f"Safety mode `{profile.name}` does not allow the `{gate.gate_id}` check.", ids, targets)); continue
        if gate.controlled_only and profile.name not in CONTROLLED_MODES:
            items.append(PlanItem(class_id, SKIP, "This check requires a controlled-active or lab safety mode.", ids, targets)); continue
        if gate.needs_identity_config and not (getattr(config, "auth_data", {}) or {}).get("identities"):
            items.append(PlanItem(class_id, SKIP, "Requires a configured two-identity ownership setup.", ids, targets)); continue
        if not class_in_portfolio(config, class_id):
            items.append(PlanItem(class_id, SKIP, "Outside the selected vulnerability portfolio.", ids, targets)); continue
        in_scope = [t for t in targets if authorization.check(t, purpose="agent-plan", method="GET")[0]]
        if not in_scope:
            items.append(PlanItem(class_id, SKIP, "No hypothesis target is within the authorized scope.", ids, targets)); continue
        if class_id in sensitive and class_id not in approvals:
            items.append(PlanItem(class_id, NEEDS_APPROVAL,
                                  "Sensitive operation: human approval is required before it can run.", ids, in_scope)); continue
        items.append(PlanItem(class_id, RUN, "Evidence supports this hypothesis and every gate allows it.", ids, in_scope))

    # LLM and deterministic specialists may identify meaningful classes before the engine has
    # an independently tested verifier for them. Record an explicit non-execution decision so
    # an unsupported hypothesis cannot silently look scheduled or be mistaken for coverage.
    known = set(CATALOG)
    unsupported = sorted({h.class_id for h in hyps if h.class_id not in known})
    for class_id in unsupported:
        mine = [h for h in hyps if h.class_id == class_id]
        items.append(PlanItem(
            class_id,
            SKIP,
            "No independently verified active verifier is registered for this class; retain as a research hypothesis only.",
            [h.hypothesis_id for h in mine],
            sorted({target for h in mine for target in h.evidence}),
        ))
    return items
