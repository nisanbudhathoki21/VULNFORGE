"""
Agent Communication Bus - Inter-agent coordination infrastructure.

Provides:
- EvidenceGraph: Shared evidence repository with provenance
- HypothesisExchange: Shared hypothesis pool with deduplication
- AgentBus: Message passing and coordination
"""
from __future__ import annotations

import asyncio
import hashlib
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set

from ...core.models import (
    EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED, STATUS_CANDIDATE
)


@dataclass
class EvidenceNode:
    """Node in the evidence graph."""
    evidence_id: str
    evidence: EvidenceItem
    source_agent: str
    timestamp: float
    linked_findings: Set[str] = field(default_factory=set)
    linked_hypotheses: Set[str] = field(default_factory=set)
    linked_tests: Set[str] = field(default_factory=set)
    supporting_evidence: Set[str] = field(default_factory=set)  # evidence_ids
    contradicting_evidence: Set[str] = field(default_factory=set)
    confidence: float = 1.0


@dataclass
class HypothesisNode:
    """Node in the hypothesis graph."""
    hypothesis_id: str
    hypothesis: HypothesisRecord
    source_agent: str
    timestamp: float
    status: str = "ACTIVE"  # ACTIVE, VERIFIED, REFUTED, MERGED, DUPLICATE
    supporting_evidence: Set[str] = field(default_factory=set)
    refuting_evidence: Set[str] = field(default_factory=set)
    assigned_agent: Optional[str] = None
    verification_tests: List[str] = field(default_factory=list)
    duplicate_of: Optional[str] = None


class EvidenceGraph:
    """
    Global evidence repository with full provenance tracking.

    All agents read/write evidence here. Provides deduplication,
    linking, and confidence scoring.
    """

    def __init__(self):
        self._evidence: Dict[str, EvidenceNode] = {}
        self._evidence_by_finding: Dict[str, Set[str]] = defaultdict(set)
        self._evidence_by_hypothesis: Dict[str, Set[str]] = defaultdict(set)
        self._evidence_by_test: Dict[str, Set[str]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def add(self, evidence: EvidenceItem, source_agent: str,
                  finding_id: Optional[str] = None,
                  hypothesis_id: Optional[str] = None,
                  test_id: Optional[str] = None) -> str:
        """Add evidence to the graph. Returns evidence_id."""
        async with self._lock:
            # Generate deterministic ID based on content
            content_hash = hashlib.sha256(
                f"{evidence.description}{evidence.request_summary}{evidence.response_summary}".encode()
            ).hexdigest()[:16]
            evidence_id = f"ev-{content_hash}"

            # Check for duplicate
            if evidence_id in self._evidence:
                node = self._evidence[evidence_id]
                node.confidence = min(1.0, node.confidence + 0.1)
                if source_agent not in node.evidence.source_plugin:
                    node.evidence.source_plugin += f",{source_agent}"
                # Update links
                if finding_id:
                    node.linked_findings.add(finding_id)
                    self._evidence_by_finding[finding_id].add(evidence_id)
                if hypothesis_id:
                    node.linked_hypotheses.add(hypothesis_id)
                    self._evidence_by_hypothesis[hypothesis_id].add(evidence_id)
                if test_id:
                    node.linked_tests.add(test_id)
                    self._evidence_by_test[test_id].add(evidence_id)
                return evidence_id

            node = EvidenceNode(
                evidence_id=evidence_id,
                evidence=evidence,
                source_agent=source_agent,
                timestamp=time.time()
            )
            self._evidence[evidence_id] = node

            if finding_id:
                node.linked_findings.add(finding_id)
                self._evidence_by_finding[finding_id].add(evidence_id)
            if hypothesis_id:
                node.linked_hypotheses.add(hypothesis_id)
                self._evidence_by_hypothesis[hypothesis_id].add(evidence_id)
            if test_id:
                node.linked_tests.add(test_id)
                self._evidence_by_test[test_id].add(evidence_id)

            return evidence_id

    async def get(self, evidence_id: str) -> Optional[EvidenceNode]:
        """Get evidence node by ID."""
        return self._evidence.get(evidence_id)

    async def get_by_finding(self, finding_id: str) -> List[EvidenceNode]:
        """Get all evidence linked to a finding."""
        ids = self._evidence_by_finding.get(finding_id, set())
        return [self._evidence[eid] for eid in ids if eid in self._evidence]

    async def get_by_hypothesis(self, hypothesis_id: str) -> List[EvidenceNode]:
        """Get all evidence linked to a hypothesis."""
        ids = self._evidence_by_hypothesis.get(hypothesis_id, set())
        return [self._evidence[eid] for eid in ids if eid in self._evidence]

    async def get_by_test(self, test_id: str) -> List[EvidenceNode]:
        """Get all evidence linked to a test."""
        ids = self._evidence_by_test.get(test_id, set())
        return [self._evidence[eid] for eid in ids if eid in self._evidence]

    async def link(self, evidence_id: str,
                   finding_id: Optional[str] = None,
                   hypothesis_id: Optional[str] = None,
                   test_id: Optional[str] = None) -> bool:
        """Link existing evidence to finding/hypothesis/test."""
        async with self._lock:
            node = self._evidence.get(evidence_id)
            if not node:
                return False
            if finding_id:
                node.linked_findings.add(finding_id)
                self._evidence_by_finding[finding_id].add(evidence_id)
            if hypothesis_id:
                node.linked_hypotheses.add(hypothesis_id)
                self._evidence_by_hypothesis[hypothesis_id].add(evidence_id)
            if test_id:
                node.linked_tests.add(test_id)
                self._evidence_by_test[test_id].add(evidence_id)
            return True

    async def add_support(self, evidence_id: str, supporting_id: str) -> bool:
        """Mark one piece of evidence as supporting another."""
        async with self._lock:
            if evidence_id in self._evidence and supporting_id in self._evidence:
                self._evidence[evidence_id].supporting_evidence.add(supporting_id)
                return True
            return False

    async def add_contradiction(self, evidence_id: str, contradicting_id: str) -> bool:
        """Mark one piece of evidence as contradicting another."""
        async with self._lock:
            if evidence_id in self._evidence and contradicting_id in self._evidence:
                self._evidence[evidence_id].contradicting_evidence.add(contradicting_id)
                return True
            return False

    async def get_all(self) -> List[EvidenceNode]:
        """Get all evidence nodes."""
        return list(self._evidence.values())

    async def get_confidence(self, evidence_id: str) -> float:
        """Get confidence score for evidence (based on corroboration)."""
        node = self._evidence.get(evidence_id)
        if not node:
            return 0.0
        # Base confidence + corroboration bonus
        support_bonus = len(node.supporting_evidence) * 0.05
        contradiction_penalty = len(node.contradicting_evidence) * 0.1
        return max(0.0, min(1.0, node.confidence + support_bonus - contradiction_penalty))


class HypothesisExchange:
    """
    Shared hypothesis pool with deduplication and assignment.

    Agents publish hypotheses here. The exchange handles:
    - Deduplication (similar hypotheses merged)
    - Assignment to specialist agents
    - Status tracking (active, verified, refuted)
    """

    def __init__(self):
        self._hypotheses: Dict[str, HypothesisNode] = {}
        self._by_category: Dict[str, Set[str]] = defaultdict(set)
        self._by_agent: Dict[str, Set[str]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def add(self, hypothesis: HypothesisRecord, source_agent: str) -> str:
        """Add hypothesis, return hypothesis_id (may be existing if duplicate)."""
        async with self._lock:
            # Check for duplicate (same endpoint + category + parameter)
            dup_key = f"{hypothesis.category}:{hypothesis.endpoint}:{hypothesis.parameter}"
            for existing_id, node in self._hypotheses.items():
                existing_key = f"{node.hypothesis.category}:{node.hypothesis.endpoint}:{node.hypothesis.parameter}"
                if existing_key == dup_key:
                    # Merge: update confidence, add source
                    node.hypothesis.confidence = max(
                        node.hypothesis.confidence, hypothesis.confidence
                    )
                    node.hypothesis.evidence.extend(hypothesis.evidence)
                    return existing_id

            hypothesis_id = hypothesis.hypothesis_id or f"hyp-{uuid.uuid4().hex[:12]}"
            node = HypothesisNode(
                hypothesis_id=hypothesis_id,
                hypothesis=hypothesis,
                source_agent=source_agent,
                timestamp=time.time()
            )
            self._hypotheses[hypothesis_id] = node
            self._by_category[hypothesis.category].add(hypothesis_id)
            self._by_agent[source_agent].add(hypothesis_id)
            return hypothesis_id

    async def get(self, hypothesis_id: str) -> Optional[HypothesisNode]:
        """Get hypothesis node by ID."""
        return self._hypotheses.get(hypothesis_id)

    async def get_by_category(self, category: str) -> List[HypothesisNode]:
        """Get all hypotheses in a category."""
        ids = self._by_category.get(category, set())
        return [self._hypotheses[hid] for hid in ids if hid in self._hypotheses]

    async def get_by_agent(self, agent_id: str) -> List[HypothesisNode]:
        """Get all hypotheses from an agent."""
        ids = self._by_agent.get(agent_id, set())
        return [self._hypotheses[hid] for hid in ids if hid in self._hypotheses]

    async def get_unassigned(self, category: Optional[str] = None) -> List[HypothesisNode]:
        """Get hypotheses not yet assigned to a verifier agent."""
        result = []
        for node in self._hypotheses.values():
            if node.status == "ACTIVE" and node.assigned_agent is None:
                if category is None or node.hypothesis.category == category:
                    result.append(node)
        return result

    async def assign(self, hypothesis_id: str, agent_id: str) -> bool:
        """Assign hypothesis to a specialist agent for verification."""
        async with self._lock:
            node = self._hypotheses.get(hypothesis_id)
            if not node or node.assigned_agent:
                return False
            node.assigned_agent = agent_id
            node.verification_tests = []
            return True

    async def add_verification_test(self, hypothesis_id: str, test_id: str) -> bool:
        """Record a test executed for this hypothesis."""
        async with self._lock:
            node = self._hypotheses.get(hypothesis_id)
            if not node:
                return False
            node.verification_tests.append(test_id)
            return True

    async def update_status(self, hypothesis_id: str, status: str) -> bool:
        """Update hypothesis status (VERIFIED, REFUTED, MERGED, DUPLICATE)."""
        async with self._lock:
            node = self._hypotheses.get(hypothesis_id)
            if not node:
                return False
            node.status = status
            if status in ("VERIFIED", "REFUTED"):
                node.hypothesis.status = status
            return True

    async def merge(self, primary_id: str, duplicate_id: str) -> bool:
        """Mark one hypothesis as duplicate of another."""
        async with self._lock:
            primary = self._hypotheses.get(primary_id)
            duplicate = self._hypotheses.get(duplicate_id)
            if not primary or not duplicate:
                return False
            duplicate.status = "DUPLICATE"
            duplicate.duplicate_of = primary_id
            # Merge evidence
            primary.hypothesis.evidence.extend(duplicate.hypothesis.evidence)
            primary.hypothesis.confidence = max(
                primary.hypothesis.confidence,
                duplicate.hypothesis.confidence
            )
            return True

    async def get_all(self) -> List[HypothesisNode]:
        """Get all hypothesis nodes."""
        return list(self._hypotheses.values())

    async def get_active(self, category: Optional[str] = None) -> List[HypothesisNode]:
        """Get active (unverified) hypotheses."""
        result = []
        for node in self._hypotheses.values():
            if node.status == "ACTIVE":
                if category is None or node.hypothesis.category == category:
                    result.append(node)
        return result


class AgentBus:
    """
    Message bus for inter-agent communication.

    Supports:
    - Direct messages between agents
    - Broadcast messages
    - Request/response patterns
    - Event subscriptions
    """

    def __init__(self):
        self._subscriptions: Dict[str, List[Callable]] = defaultdict(list)
        self._message_queue: asyncio.Queue = asyncio.Queue()
        self._running = False
        self._task: Optional[asyncio.Task] = None

    async def start(self):
        """Start the message bus."""
        self._running = True
        self._task = asyncio.create_task(self._process_messages())

    async def stop(self):
        """Stop the message bus."""
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    def subscribe(self, event_type: str, handler: Callable) -> None:
        """Subscribe to an event type."""
        self._subscriptions[event_type].append(handler)

    def unsubscribe(self, event_type: str, handler: Callable) -> None:
        """Unsubscribe from an event type."""
        if handler in self._subscriptions[event_type]:
            self._subscriptions[event_type].remove(handler)

    async def publish(self, event_type: str, payload: Any, source_agent: str = "") -> None:
        """Publish an event to all subscribers."""
        await self._message_queue.put({
            "type": event_type,
            "payload": payload,
            "source": source_agent,
            "timestamp": time.time()
        })

    async def request(self, target_agent: str, request_type: str,
                      payload: Any, timeout: float = 30.0) -> Any:
        """Send a request to a specific agent and wait for response."""
        # This would need agent-specific response handling
        # For now, publish as a directed event
        await self.publish(f"request.{target_agent}.{request_type}", {
            "payload": payload,
            "reply_to": "bus"  # Would need correlation ID for true RPC
        }, source_agent="bus")

    async def _process_messages(self):
        """Process messages from queue."""
        while self._running:
            try:
                message = await asyncio.wait_for(
                    self._message_queue.get(), timeout=1.0
                )
                event_type = message["type"]
                handlers = self._subscriptions.get(event_type, [])
                for handler in handlers:
                    try:
                        if asyncio.iscoroutinefunction(handler):
                            await handler(message["payload"], message)
                        else:
                            handler(message["payload"], message)
                    except Exception as e:
                        # Log error but don't stop processing
                        import traceback
                        traceback.print_exc()
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break
            except Exception:
                import traceback
                traceback.print_exc()

    # Convenience event types
    EVENT_HYPOTHESIS_ADDED = "hypothesis.added"
    EVENT_HYPOTHESIS_VERIFIED = "hypothesis.verified"
    EVENT_HYPOTHESIS_REFUTED = "hypothesis.refuted"
    EVENT_FINDING_ADDED = "finding.added"
    EVENT_EVIDENCE_ADDED = "evidence.added"
    EVENT_TEST_COMPLETED = "test.completed"
    EVENT_COVERAGE_UPDATED = "coverage.updated"
    EVENT_AGENT_STARTED = "agent.started"
    EVENT_AGENT_COMPLETED = "agent.completed"