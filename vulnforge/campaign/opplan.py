"""Versioned objective plan (OPPLAN) as a dependency DAG.

* Objectives have stable IDs, dependencies and a required action class.
* ``commit`` replaces pending work only when ``expected_revision`` matches the
  current revision; otherwise the plan is stale and is rejected.
* Active, completed and cancelled objectives cannot be rewritten by a commit.
* Completion requires at least one evidence reference and a verification by an
  actor other than the executor. An agent returning successfully is not enough.
* Model-proposed plans pass through the same validation as human-written ones.
  Unknown fields, unknown action classes, duplicate IDs, missing dependencies,
  self-edges and cycles are all rejected.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

ALLOWED_ACTIONS = frozenset({
    "observe", "parse_local", "plan", "report",
    "web_probe", "api_probe", "auth_probe", "authz_probe", "logic_probe",
    "exploit_validate", "initial_access_sim", "privilege_sim",
    "lateral_sim", "persistence_sim", "detect_validate", "hunt",
})
ALLOWED_FIELDS = frozenset({"id", "title", "action_class", "depends_on"})
FROZEN_STATES = frozenset({"active", "completed", "cancelled"})
MAX_OBJECTIVES = 200


class OpplanError(ValueError):
    """Invalid plan content."""


class StaleRevisionError(OpplanError):
    """The caller planned against an older revision."""


class TransitionError(OpplanError):
    """A state change that the current state does not allow."""


@dataclass
class Objective:
    id: str
    title: str
    action_class: str
    depends_on: Tuple[str, ...] = ()
    state: str = "pending"            # pending | active | completed | blocked | cancelled
    revision_added: int = 0
    evidence: List[str] = field(default_factory=list)
    executed_by: Optional[str] = None
    verified_by: Optional[str] = None
    failure_reason: Optional[str] = None


def validate_proposal(items: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Validate raw (possibly model-generated) objective dicts. Returns normalized dicts."""
    if not isinstance(items, (list, tuple)):
        raise OpplanError("proposal must be a list")
    if len(items) > MAX_OBJECTIVES:
        raise OpplanError(f"proposal exceeds {MAX_OBJECTIVES} objectives")
    out: List[Dict[str, Any]] = []
    seen: set = set()
    for raw in items:
        if not isinstance(raw, dict):
            raise OpplanError("each objective must be an object")
        extra = set(raw) - ALLOWED_FIELDS
        if extra:
            raise OpplanError(f"unexpected fields: {sorted(extra)}")
        oid, title, action = raw.get("id"), raw.get("title"), raw.get("action_class")
        deps = raw.get("depends_on", [])
        if not isinstance(oid, str) or not oid or len(oid) > 64:
            raise OpplanError("id must be a non-empty string of at most 64 characters")
        if oid in seen:
            raise OpplanError(f"duplicate id {oid!r}")
        seen.add(oid)
        if not isinstance(title, str) or not title.strip():
            raise OpplanError(f"objective {oid!r} needs a title")
        if action not in ALLOWED_ACTIONS:
            raise OpplanError(f"objective {oid!r}: unknown action_class {action!r}")
        if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
            raise OpplanError(f"objective {oid!r}: depends_on must be a list of ids")
        if oid in deps:
            raise OpplanError(f"objective {oid!r} depends on itself")
        out.append({"id": oid, "title": title.strip(), "action_class": action, "depends_on": list(deps)})
    ids = {o["id"] for o in out}
    for o in out:
        missing = [d for d in o["depends_on"] if d not in ids]
        if missing:
            raise OpplanError(f"objective {o['id']!r} depends on unknown ids {missing}")
    _reject_cycles(out)
    return out


def _reject_cycles(items: List[Dict[str, Any]]) -> None:
    graph = {o["id"]: o["depends_on"] for o in items}
    state: Dict[str, int] = {}

    def visit(node: str) -> None:
        if state.get(node) == 1:
            raise OpplanError(f"dependency cycle through {node!r}")
        if state.get(node) == 2:
            return
        state[node] = 1
        for dep in graph[node]:
            visit(dep)
        state[node] = 2

    for node in graph:
        visit(node)


class Opplan:
    def __init__(self, engagement_id: str):
        self.engagement_id = engagement_id
        self.revision = 0
        self.objectives: Dict[str, Objective] = {}

    # ----------------------------------------------------------------- commit
    def commit(self, proposal: Iterable[Dict[str, Any]], expected_revision: int) -> int:
        if expected_revision != self.revision:
            raise StaleRevisionError(
                f"plan is at revision {self.revision}; caller planned against {expected_revision}")
        normalized = validate_proposal(proposal)
        new_ids = {o["id"] for o in normalized}
        for oid, obj in self.objectives.items():
            if obj.state in FROZEN_STATES and oid not in new_ids:
                raise OpplanError(f"commit would drop {obj.state} objective {oid!r}")
        for o in normalized:
            cur = self.objectives.get(o["id"])
            if cur is None:
                continue
            if cur.state in FROZEN_STATES and (cur.title, cur.action_class, cur.depends_on) != (
                    o["title"], o["action_class"], tuple(o["depends_on"])):
                raise OpplanError(f"objective {o['id']!r} is {cur.state} and cannot be rewritten")
        # Build the full graph after validation and only then swap it in.
        next_rev = self.revision + 1
        rebuilt: Dict[str, Objective] = {}
        for o in normalized:
            cur = self.objectives.get(o["id"])
            if cur is not None and cur.state in FROZEN_STATES:
                rebuilt[o["id"]] = cur
                continue
            rebuilt[o["id"]] = Objective(
                id=o["id"], title=o["title"], action_class=o["action_class"],
                depends_on=tuple(o["depends_on"]), revision_added=next_rev,
                state="pending", evidence=list(cur.evidence) if cur else [],
            )
        self.objectives = rebuilt
        self.revision = next_rev
        return self.revision

    # ---------------------------------------------------------------- queries
    def ready(self) -> List[Objective]:
        """Pending objectives whose dependencies are all completed."""
        out = []
        for obj in self.objectives.values():
            if obj.state != "pending":
                continue
            if all(self.objectives[d].state == "completed" for d in obj.depends_on):
                out.append(obj)
        return sorted(out, key=lambda o: o.id)

    def get(self, oid: str) -> Objective:
        if oid not in self.objectives:
            raise OpplanError(f"unknown objective {oid!r}")
        return self.objectives[oid]

    # ------------------------------------------------------------- transitions
    def start(self, oid: str, executor: str) -> None:
        obj = self.get(oid)
        if obj not in self.ready():
            raise TransitionError(f"{oid!r} is not ready to start")
        obj.state = "active"
        obj.executed_by = executor

    def complete(self, oid: str, *, evidence: List[str], verifier: str) -> None:
        obj = self.get(oid)
        if obj.state != "active":
            raise TransitionError(f"{oid!r} is {obj.state}, not active")
        if not evidence or not all(isinstance(e, str) and e.strip() for e in evidence):
            raise TransitionError(f"{oid!r} cannot complete without evidence references")
        if not verifier or verifier == obj.executed_by:
            raise TransitionError(f"{oid!r} must be verified by an actor other than its executor")
        obj.evidence.extend(evidence)
        obj.verified_by = verifier
        obj.state = "completed"

    def block(self, oid: str, reason: str) -> None:
        obj = self.get(oid)
        if obj.state not in ("pending", "active"):
            raise TransitionError(f"{oid!r} is {obj.state}")
        if not reason:
            raise TransitionError("a blocking reason is required")
        obj.state = "blocked"
        obj.failure_reason = reason

    def cancel(self, oid: str, reason: str) -> None:
        obj = self.get(oid)
        if obj.state in ("completed", "cancelled"):
            raise TransitionError(f"{oid!r} is already {obj.state}")
        obj.state = "cancelled"
        obj.failure_reason = reason or "cancelled"

    def snapshot(self) -> Dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "revision": self.revision,
            "objectives": [
                {"id": o.id, "state": o.state, "action_class": o.action_class,
                 "depends_on": list(o.depends_on), "evidence": list(o.evidence),
                 "executed_by": o.executed_by, "verified_by": o.verified_by,
                 "failure_reason": o.failure_reason}
                for o in sorted(self.objectives.values(), key=lambda x: x.id)
            ],
        }
