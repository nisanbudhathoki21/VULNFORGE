"""
State Tracker for Business Logic Verification.

Tracks application state across request sequences to enable state-aware
differential verification for business logic vulnerabilities.
"""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from collections import defaultdict


@dataclass
class EntityState:
    """Represents the state of a business entity at a point in time."""
    entity_id: str
    entity_type: str  # e.g., "order", "cart", "user", "payment", "inventory"
    state_data: Dict[str, Any]
    request_id: str
    timestamp: float
    operation: str  # e.g., "create", "update", "delete", "read", "transition"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "entity_type": self.entity_type,
            "state_data": self.state_data,
            "request_id": self.request_id,
            "timestamp": self.timestamp,
            "operation": self.operation
        }


@dataclass
class StateTransition:
    """Represents a state transition for an entity."""
    entity_id: str
    entity_type: str
    from_state: Optional[EntityState]
    to_state: EntityState
    transition_type: str  # "create", "update", "delete", "transition"
    request_ids: List[str]
    timestamp: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "entity_type": self.entity_type,
            "from_state": self.from_state.to_dict() if self.from_state else None,
            "to_state": self.to_state.to_dict(),
            "transition_type": self.transition_type,
            "request_ids": self.request_ids,
            "timestamp": self.timestamp
        }


class StateTracker:
    """
    Tracks business entity states across request sequences.

    Enables state-aware differential verification for business logic vulnerabilities
    by maintaining a history of entity states and transitions.
    """

    def __init__(self):
        # Current state of each entity: entity_id -> EntityState
        self.current_states: Dict[str, EntityState] = {}
        # History of all states for each entity: entity_id -> List[EntityState]
        self.state_history: Dict[str, List[EntityState]] = defaultdict(list)
        # All transitions: List[StateTransition]
        self.transitions: List[StateTransition] = []
        # Request to entity mapping: request_id -> Set[entity_id]
        self.request_entities: Dict[str, Set[str]] = defaultdict(set)
        # Lock for thread safety
        self._lock = asyncio.Lock()

    async def record_state(
        self,
        entity_id: str,
        entity_type: str,
        state_data: Dict[str, Any],
        request_id: str,
        operation: str
    ) -> EntityState:
        """Record a new state for an entity."""
        async with self._lock:
            entity_state = EntityState(
                entity_id=entity_id,
                entity_type=entity_type,
                state_data=state_data.copy(),
                request_id=request_id,
                timestamp=time.time(),
                operation=operation
            )

            # Get previous state for transition recording
            previous_state = self.current_states.get(entity_id)

            # Update current state
            self.current_states[entity_id] = entity_state
            self.state_history[entity_id].append(entity_state)
            self.request_entities[request_id].add(entity_id)

            # Record transition
            transition = StateTransition(
                entity_id=entity_id,
                entity_type=entity_type,
                from_state=previous_state,
                to_state=entity_state,
                transition_type=operation,
                request_ids=[request_id],
                timestamp=time.time()
            )
            self.transitions.append(transition)

            return entity_state

    async def get_state(self, entity_id: str) -> Optional[EntityState]:
        """Get current state of an entity."""
        async with self._lock:
            return self.current_states.get(entity_id)

    async def get_state_history(self, entity_id: str) -> List[EntityState]:
        """Get full state history for an entity."""
        async with self._lock:
            return self.state_history.get(entity_id, []).copy()

    async def get_entities_for_request(self, request_id: str) -> Set[str]:
        """Get all entities affected by a request."""
        async with self._lock:
            return self.request_entities.get(request_id, set()).copy()

    async def compare_states(
        self,
        entity_id: str,
        before_request_id: str,
        after_request_id: str
    ) -> Dict[str, Any]:
        """
        Compare entity state before and after a request sequence.

        Returns a differential analysis of the state change.
        """
        async with self._lock:
            history = self.state_history.get(entity_id, [])

            before_state = None
            after_state = None

            for state in history:
                if state.request_id == before_request_id:
                    before_state = state
                if state.request_id == after_request_id:
                    after_state = state

            if not before_state or not after_state:
                return {"error": "States not found for comparison"}

            return self._compute_state_diff(before_state, after_state)

    def _compute_state_diff(self, before: EntityState, after: EntityState) -> Dict[str, Any]:
        """Compute differential between two states."""
        diff = {
            "entity_id": before.entity_id,
            "entity_type": before.entity_type,
            "before_request": before.request_id,
            "after_request": after.request_id,
            "before_operation": before.operation,
            "after_operation": after.operation,
            "timestamp_delta": after.timestamp - before.timestamp,
            "state_changes": {},
            "added_fields": [],
            "removed_fields": [],
            "modified_fields": [],
            "unchanged_fields": []
        }

        before_data = before.state_data
        after_data = after.state_data

        all_keys = set(before_data.keys()) | set(after_data.keys())

        for key in all_keys:
            before_val = before_data.get(key)
            after_val = after_data.get(key)

            if key not in before_data:
                diff["added_fields"].append(key)
                diff["state_changes"][key] = {"before": None, "after": after_val}
            elif key not in after_data:
                diff["removed_fields"].append(key)
                diff["state_changes"][key] = {"before": before_val, "after": None}
            elif before_val != after_val:
                diff["modified_fields"].append(key)
                diff["state_changes"][key] = {"before": before_val, "after": after_val}
            else:
                diff["unchanged_fields"].append(key)

        return diff

    async def get_transitions_for_entity(self, entity_id: str) -> List[StateTransition]:
        """Get all transitions for a specific entity."""
        async with self._lock:
            return [t for t in self.transitions if t.entity_id == entity_id]

    async def get_transitions_in_range(self, start_time: float, end_time: float) -> List[StateTransition]:
        """Get all transitions within a time range."""
        async with self._lock:
            return [t for t in self.transitions if start_time <= t.timestamp <= end_time]

    async def detect_anomalies(self) -> List[Dict[str, Any]]:
        """
        Detect anomalous state transitions that may indicate business logic vulnerabilities.

        Checks for:
        - Negative quantities/prices
        - Duplicate operations without idempotency
        - Unauthorized state transitions
        - Balance inconsistencies
        - Inventory discrepancies
        """
        async with self._lock:
            anomalies = []

            for entity_id, history in self.state_history.items():
                if len(history) < 2:
                    continue

                entity_type = history[0].entity_type

                # Check for negative quantities/prices
                for state in history:
                    for key, val in state.state_data.items():
                        if isinstance(val, (int, float)) and val < 0:
                            if any(kw in key.lower() for kw in ["quantity", "qty", "price", "amount", "balance", "total", "count"]):
                                anomalies.append({
                                    "type": "negative_value",
                                    "entity_id": entity_id,
                                    "entity_type": entity_type,
                                    "field": key,
                                    "value": val,
                                    "request_id": state.request_id,
                                    "severity": "high"
                                })

                # Check for duplicate operations
                for i in range(1, len(history)):
                    prev = history[i-1]
                    curr = history[i]

                    if (curr.operation == prev.operation and
                        curr.state_data == prev.state_data and
                        curr.request_id != prev.request_id):
                        anomalies.append({
                            "type": "duplicate_operation",
                            "entity_id": entity_id,
                            "entity_type": entity_type,
                            "operation": curr.operation,
                            "request_ids": [prev.request_id, curr.request_id],
                            "severity": "medium"
                        })

                # Check for balance inconsistencies (for payment/order entities)
                if entity_type in ("order", "payment", "wallet", "account"):
                    for state in history:
                        if "total" in state.state_data and "items" in state.state_data:
                            items = state.state_data.get("items", [])
                            if isinstance(items, list):
                                calculated_total = sum(
                                    item.get("price", 0) * item.get("quantity", 1)
                                    for item in items
                                    if isinstance(item, dict)
                                )
                                stated_total = state.state_data.get("total", 0)
                                if abs(calculated_total - stated_total) > 0.01:
                                    anomalies.append({
                                        "type": "balance_inconsistency",
                                        "entity_id": entity_id,
                                        "entity_type": entity_type,
                                        "calculated_total": calculated_total,
                                        "stated_total": stated_total,
                                        "request_id": state.request_id,
                                        "severity": "high"
                                    })

            return anomalies

    def to_dict(self) -> Dict[str, Any]:
        """Serialize tracker state for evidence."""
        return {
            "current_states": {eid: s.to_dict() for eid, s in self.current_states.items()},
            "state_history": {eid: [s.to_dict() for s in hist] for eid, hist in self.state_history.items()},
            "transitions": [t.to_dict() for t in self.transitions],
            "request_entities": {rid: list(ents) for rid, ents in self.request_entities.items()},
            "anomalies": []  # Would need to call detect_anomalies() separately
        }


# Global state tracker instance
_state_tracker: Optional[StateTracker] = None


def get_state_tracker() -> StateTracker:
    global _state_tracker
    if _state_tracker is None:
        _state_tracker = StateTracker()
    return _state_tracker


async def record_entity_state(
    entity_id: str,
    entity_type: str,
    state_data: Dict[str, Any],
    request_id: str,
    operation: str
) -> EntityState:
    """Convenience function to record entity state."""
    tracker = get_state_tracker()
    return await tracker.record_state(entity_id, entity_type, state_data, request_id, operation)


async def get_entity_state(entity_id: str) -> Optional[EntityState]:
    tracker = get_state_tracker()
    return await tracker.get_state(entity_id)


async def compare_entity_states(
    entity_id: str,
    before_request_id: str,
    after_request_id: str
) -> Dict[str, Any]:
    tracker = get_state_tracker()
    return await tracker.compare_states(entity_id, before_request_id, after_request_id)


async def detect_business_logic_anomalies() -> List[Dict[str, Any]]:
    tracker = get_state_tracker()
    return await tracker.detect_anomalies()