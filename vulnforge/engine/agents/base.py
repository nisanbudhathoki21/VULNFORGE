"""
Base specialist agent framework for VulnForge.

All specialist agents inherit from SpecialistAgent and operate within the
governed request pipeline. Agents share evidence through the global EvidenceGraph
and coordinate via the AgentBus.
"""
from __future__ import annotations

import asyncio
import time
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Callable
from urllib.parse import urlsplit

from ...core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED, STATUS_CANDIDATE, STATUS_CANDIDATE as STATUS_KEEP
)
from ...core.authorization import AuthorizationContext
from ...http.client import Requester


class AgentPriority(Enum):
    """Execution priority for agent tasks."""
    CRITICAL = 0    # Must run first (e.g., auth establishment)
    HIGH = 10       # Core vulnerability classes
    MEDIUM = 20     # Important but dependent on discovery
    LOW = 30        # Supplementary/observation-only
    BACKGROUND = 40 # Can run anytime, no blocking


@dataclass
class AgentContext:
    """Execution context provided to each agent."""
    scan_context: ScanContext
    requester: Requester
    authorization: AuthorizationContext
    evidence_graph: "EvidenceGraph"
    hypothesis_exchange: "HypothesisExchange"
    shared_state: Dict[str, Any] = field(default_factory=dict)
    cancellation_token: asyncio.Event = field(default_factory=asyncio.Event)
    budget_remaining: int = 0
    start_time: float = field(default_factory=time.time)
    requester_lock: Optional[asyncio.Lock] = None
    bus: Optional["AgentBus"] = None
    priorities: Optional[Dict[str, int]] = None
    task_scheduler: Optional["TaskScheduler"] = None
    budget_tracker: Optional[Any] = None
    agent_registry: Optional["AgentRegistry"] = None

    def is_cancelled(self) -> bool:
        return self.cancellation_token.is_set()

    def check_budget(self, cost: int) -> bool:
        return self.budget_remaining >= cost

    def consume_budget(self, cost: int) -> bool:
        if self.budget_remaining >= cost:
            self.budget_remaining -= cost
            return True
        return False


@dataclass
class AgentResult:
    """Result of agent execution."""
    agent_id: str
    agent_name: str
    status: str  # COMPLETED, PARTIAL, BLOCKED, FAILED, CANCELLED
    hypotheses_generated: List[HypothesisRecord] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    evidence_added: List[EvidenceItem] = field(default_factory=list)
    tests_executed: List[Dict[str, Any]] = field(default_factory=list)
    coverage_areas: List[str] = field(default_factory=list)
    budget_consumed: int = 0
    execution_time: float = 0.0
    errors: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


class SpecialistAgent(ABC):
    """
    Base class for all specialist agents.

    Agents are stateless workers that receive an AgentContext, execute their
    specialty detection logic, and return an AgentResult. They coordinate
    through the shared EvidenceGraph and HypothesisExchange.
    """

    # Class metadata
    agent_id: str = ""           # Unique identifier (e.g., "auth", "injection")
    agent_name: str = ""         # Human-readable name
    domain: str = ""             # Security domain (A-M per registry)
    priority: AgentPriority = AgentPriority.MEDIUM
    required_capabilities: List[str] = []
    supported_vulnerability_classes: List[str] = []

    # Runtime state
    _context: Optional[AgentContext] = None
    _result: Optional[AgentResult] = None
    _subtasks: List[asyncio.Task] = []

    def __init__(self):
        if not self.agent_id:
            self.agent_id = self.__class__.__name__.lower().replace("agent", "")
        if not self.agent_name:
            self.agent_name = self.agent_id.replace("_", " ").title()

    @abstractmethod
    async def execute(self, context: AgentContext) -> AgentResult:
        """
        Main execution entry point.

        Implement the agent's detection logic here. Use context.requester for
        all HTTP operations (enforces scope/budget/stop), context.evidence_graph
        for sharing findings, and context.hypothesis_exchange for hypotheses.
        """
        pass

    async def run(self, context: AgentContext) -> AgentResult:
        """Wrapper that handles lifecycle, cancellation, and error handling."""
        self._context = context
        self._result = AgentResult(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            status="RUNNING"
        )
        start = time.time()

        try:
            # Check cancellation before starting
            if context.is_cancelled():
                self._result.status = "CANCELLED"
                return self._result

            # Execute agent logic
            self._result = await self.execute(context)
            self._result.execution_time = time.time() - start

            if context.is_cancelled():
                self._result.status = "CANCELLED"
            elif self._result.status == "RUNNING":
                self._result.status = "COMPLETED"

        except asyncio.CancelledError:
            self._result.status = "CANCELLED"
            self._result.errors.append("Agent cancelled")
            raise
        except Exception as e:
            self._result.status = "FAILED"
            self._result.errors.append(f"{type(e).__name__}: {e}")
            # Log but don't re-raise - let orchestrator decide
            import traceback
            traceback.print_exc()

        finally:
            # Cleanup subtasks
            for task in self._subtasks:
                if not task.done():
                    task.cancel()
            if self._subtasks:
                await asyncio.gather(*self._subtasks, return_exceptions=True)

        return self._result

    # ------------------------------------------------------------------
    # Helper methods for common operations
    # ------------------------------------------------------------------

    def _add_hypothesis(self, hypothesis: HypothesisRecord) -> None:
        """Add a hypothesis to the shared exchange."""
        if self._context:
            self._context.hypothesis_exchange.add(hypothesis)
            if self._result:
                self._result.hypotheses_generated.append(hypothesis)

    def _add_finding(self, finding: Finding) -> None:
        """Add a finding to results and evidence graph."""
        if self._context:
            self._context.evidence_graph.add_finding(finding)
            if self._result:
                self._result.findings.append(finding)

    def _add_evidence(self, evidence: EvidenceItem) -> None:
        """Add evidence to the shared graph."""
        if self._context:
            self._context.evidence_graph.add(evidence)
            if self._result:
                self._result.evidence_added.append(evidence)

    def _record_test(self, test_record: Dict[str, Any]) -> None:
        """Record an executed test."""
        if self._context:
            self._context.scan_context.tests.append(test_record)
            if self._result:
                self._result.tests_executed.append(test_record)

    async def _safe_request(
        self,
        method: str,
        url: str,
        **kwargs
    ) -> Optional[Any]:
        """Make a request through the governed requester with cancellation check."""
        if self._context and self._context.is_cancelled():
            raise asyncio.CancelledError("Scan cancelled")
        if not self._context:
            return None
        return await self._context.requester.send(method, url, **kwargs)

    def _get_in_scope_endpoints(self, **filters) -> List[Endpoint]:
        """Get endpoints matching filters that are in scope."""
        if not self._context:
            return []
        endpoints = []
        for ep in self._context.scan_context.endpoints.values():
            if ep.scope_status != "IN_SCOPE":
                continue
            match = True
            for key, value in filters.items():
                if getattr(ep, key, None) != value:
                    match = False
                    break
            if match:
                endpoints.append(ep)
        return endpoints

    def _get_parameters(self, **filters) -> List[Parameter]:
        """Get parameters matching filters."""
        if not self._context:
            return []
        params = []
        for p in self._context.scan_context.parameters.values():
            match = True
            for key, value in filters.items():
                if getattr(p, key, None) != value:
                    match = False
                    break
            if match:
                params.append(p)
        return params

    def _emit(self, kind: str, message: str, **data) -> None:
        """Emit event through scan context."""
        if self._context:
            self._context.scan_context.emit(kind, message, **data)


# ----------------------------------------------------------------------
# Utility decorators
# ----------------------------------------------------------------------

def agent_capability(capability: str):
    """Decorator to declare agent capability."""
    def decorator(cls):
        if not hasattr(cls, 'required_capabilities'):
            cls.required_capabilities = []
        cls.required_capabilities.append(capability)
        return cls
    return decorator


def agent_domain(domain: str):
    """Decorator to declare agent security domain."""
    def decorator(cls):
        cls.domain = domain
        return cls
    return decorator


def agent_priority(priority: AgentPriority):
    """Decorator to declare agent priority."""
    def decorator(cls):
        cls.priority = priority
        return cls
    return decorator