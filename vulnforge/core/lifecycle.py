"""Five-state finding lifecycle and explicit promotion rules (Phase 2, Batch 1).

States, in increasing confidence order:

    OBSERVATION      something suspicious was seen in captured traffic
    CANDIDATE        at least one indicator supports a possible issue
    LIKELY           two or more independent indicators support the issue
    VERIFIED         an independent verification method, with a passing negative
                     control and linked evidence, confirmed the issue
    NOT_REPRODUCIBLE a verification attempt was made and did not reproduce the
                     issue; the original observation is preserved

Legacy ``Finding.status`` values remain the storage format. This module maps
them to the five states and enforces promotion rules in one place. It does not
change any stored record.

Mapping of legacy values:
    CANDIDATE   -> CANDIDATE
    REPRODUCED  -> LIKELY          (legacy name for "likely")
    VERIFIED    -> VERIFIED
    KILLED      -> NOT_REPRODUCIBLE (a negative control refuted the candidate)
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Dict


class LifecycleState(str, Enum):
    OBSERVATION = "OBSERVATION"
    CANDIDATE = "CANDIDATE"
    LIKELY = "LIKELY"
    VERIFIED = "VERIFIED"
    NOT_REPRODUCIBLE = "NOT_REPRODUCIBLE"


class PromotionError(ValueError):
    """Raised when a state change is not supported by the supplied evidence."""


_RANK: Dict[LifecycleState, int] = {
    LifecycleState.OBSERVATION: 0,
    LifecycleState.CANDIDATE: 1,
    LifecycleState.LIKELY: 2,
    LifecycleState.VERIFIED: 3,
}

_LEGACY_TO_STATE: Dict[str, LifecycleState] = {
    "OBSERVATION": LifecycleState.OBSERVATION,
    "OBSERVED": LifecycleState.OBSERVATION,
    "CANDIDATE": LifecycleState.CANDIDATE,
    "NEEDS_VERIFICATION": LifecycleState.CANDIDATE,
    "REPRODUCED": LifecycleState.LIKELY,
    "LIKELY": LifecycleState.LIKELY,
    "VERIFIED": LifecycleState.VERIFIED,
    "CONFIRMED": LifecycleState.VERIFIED,
    "KILLED": LifecycleState.NOT_REPRODUCIBLE,
    "NOT_REPRODUCIBLE": LifecycleState.NOT_REPRODUCIBLE,
}

_STATE_TO_LEGACY: Dict[LifecycleState, str] = {
    LifecycleState.OBSERVATION: "CANDIDATE",   # legacy storage has no observation value
    LifecycleState.CANDIDATE: "CANDIDATE",
    LifecycleState.LIKELY: "REPRODUCED",
    LifecycleState.VERIFIED: "VERIFIED",
    LifecycleState.NOT_REPRODUCIBLE: "KILLED",
}


@dataclass(frozen=True)
class PromotionEvidence:
    """Evidence available when a state change is requested.

    independent_indicators: count of distinct, non-redundant signals
    verification_attempted: an active or differential verification was run
    verification_method:    name of the verifier that ran (empty if none)
    evidence_count:         number of linked evidence items
    negative_control_passed: the matching benign control behaved as expected
    """

    independent_indicators: int = 0
    verification_attempted: bool = False
    verification_method: str = ""
    evidence_count: int = 0
    negative_control_passed: bool = False


def state_for_legacy(status: str) -> LifecycleState:
    """Map a stored legacy status to a lifecycle state. Unknown values are CANDIDATE."""
    return _LEGACY_TO_STATE.get(str(status or "").strip().upper(), LifecycleState.CANDIDATE)


def legacy_for_state(state: LifecycleState) -> str:
    """Map a lifecycle state back to the legacy storage value."""
    return _STATE_TO_LEGACY[state]


def cap_passive(state: LifecycleState) -> LifecycleState:
    """Passive detectors may not exceed CANDIDATE. OBSERVATION and CANDIDATE pass through."""
    if state in (LifecycleState.LIKELY, LifecycleState.VERIFIED):
        return LifecycleState.CANDIDATE
    return state


def check_promotion(current: LifecycleState, target: LifecycleState, evidence: PromotionEvidence) -> None:
    """Raise PromotionError unless ``current -> target`` is justified by ``evidence``.

    Rules:
      * Downgrades and no-op transitions are always allowed.
      * OBSERVATION -> CANDIDATE needs at least one indicator.
      * CANDIDATE -> LIKELY needs at least two independent indicators.
      * LIKELY -> VERIFIED needs a verification method, linked evidence, and a
        passing negative control. A passive observation can never reach VERIFIED.
      * Any state -> NOT_REPRODUCIBLE needs a verification attempt that failed.
        The caller keeps the original observation alongside the outcome.
      * NOT_REPRODUCIBLE may only be left through a new verification attempt that
        satisfies the rules above, starting from CANDIDATE.
    """
    if current == target:
        return
    if target == LifecycleState.NOT_REPRODUCIBLE:
        if not evidence.verification_attempted:
            raise PromotionError("NOT_REPRODUCIBLE requires a recorded verification attempt")
        return
    if target in (LifecycleState.OBSERVATION, LifecycleState.CANDIDATE, LifecycleState.LIKELY) and \
            current != LifecycleState.NOT_REPRODUCIBLE and _RANK[target] < _RANK.get(current, 0):
        return  # downgrade
    if current == LifecycleState.NOT_REPRODUCIBLE and target != LifecycleState.CANDIDATE:
        raise PromotionError("a NOT_REPRODUCIBLE finding must return to CANDIDATE before promotion")
    if target == LifecycleState.OBSERVATION:
        return
    if target == LifecycleState.CANDIDATE:
        if evidence.independent_indicators < 1:
            raise PromotionError("CANDIDATE requires at least one indicator")
        return
    if target == LifecycleState.LIKELY:
        if current not in (LifecycleState.CANDIDATE, LifecycleState.OBSERVATION):
            raise PromotionError("LIKELY can only be reached from CANDIDATE")
        if evidence.independent_indicators < 2:
            raise PromotionError("LIKELY requires at least two independent indicators")
        return
    if target == LifecycleState.VERIFIED:
        if current != LifecycleState.LIKELY:
            raise PromotionError("VERIFIED can only be reached from LIKELY")
        if not evidence.verification_method:
            raise PromotionError("VERIFIED requires a named verification method")
        if evidence.evidence_count < 1:
            raise PromotionError("VERIFIED requires linked evidence")
        if not evidence.negative_control_passed:
            raise PromotionError("VERIFIED requires a passing negative control")
        return
    raise PromotionError(f"unsupported transition {current.value} -> {target.value}")
