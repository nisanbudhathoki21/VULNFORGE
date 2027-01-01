"""
Task Scheduler - Coverage-guided agent task prioritization.

Implements intelligent task scheduling based on:
- Coverage gaps (areas not yet tested)
- Risk weighting (high-value targets first)
- Dependency resolution (auth before authz, etc.)
- Budget awareness (request/rate limits)
"""
from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set
from heapq import heappush, heappop

from .base import SpecialistAgent, AgentContext, AgentPriority, AgentResult
from .registry import AgentRegistry, get_registry
from .bus import EvidenceGraph, HypothesisExchange, AgentBus


class TaskStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    BLOCKED = "blocked"


@dataclass
class AgentTask:
    """A scheduled agent execution task."""
    task_id: str
    agent_id: str
    agent_class: type
    priority_score: float  # Lower = higher priority
    dependencies: List[str] = field(default_factory=list)  # task_ids
    status: TaskStatus = TaskStatus.PENDING
    created_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    result: Optional[AgentResult] = None
    error: Optional[str] = None
    budget_allocated: int = 0
    budget_consumed: int = 0

    def __lt__(self, other: "AgentTask") -> bool:
        # For heap ordering - lower priority_score = higher priority
        return self.priority_score < other.priority_score


@dataclass
class CoverageMap:
    """Tracks what has been tested and what remains."""
    vulnerability_classes: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    endpoints_tested: Set[str] = field(default_factory=set)
    parameters_tested: Set[str] = field(default_factory=set)
    endpoints_total: int = 0
    parameters_total: int = 0
    hypotheses_total: int = 0
    hypotheses_verified: int = 0
    hypotheses_refuted: int = 0

    def get_coverage_gaps(self, registry: AgentRegistry) -> List[Dict[str, Any]]:
        """Identify vulnerability classes with low coverage."""
        gaps = []
        for class_id, info in self.vulnerability_classes.items():
            tested = info.get("tested", 0)
            total = info.get("total", 1)
            coverage = tested / total if total > 0 else 0.0
            if coverage < 0.5:  # Less than 50% coverage
                # Find agents that can cover this class
                agents = []
                for agent_id, cls in registry._agents.items():
                    if class_id in getattr(cls, "supported_vulnerability_classes", []):
                        agents.append(agent_id)
                if agents:
                    gaps.append({
                        "class_id": class_id,
                        "coverage": coverage,
                        "tested": tested,
                        "total": total,
                        "capable_agents": agents,
                        "priority": (1.0 - coverage) * total  # Higher = more important gap
                    })
        return sorted(gaps, key=lambda g: g["priority"], reverse=True)


class CoverageGuidedPrioritizer:
    """
    Prioritizes agent tasks based on coverage gaps and risk.

    Higher priority (lower score) for:
    - Agents covering classes with low coverage
    - Agents with CRITICAL/HIGH priority
    - Agents that unblock other agents
    - High-risk vulnerability classes
    """

    # Base priority weights by agent priority level
    PRIORITY_WEIGHTS = {
        AgentPriority.CRITICAL: 0,
        AgentPriority.HIGH: 100,
        AgentPriority.MEDIUM: 500,
        AgentPriority.LOW: 1000,
        AgentPriority.BACKGROUND: 2000,
    }

    # Risk weights by vulnerability class (higher = more critical)
    RISK_WEIGHTS = {
        "bola": 1000,
        "auth_bypass": 900,
        "sqli": 800,
        "command_injection": 800,
        "ssrf": 750,
        "xss_reflected": 700,
        "xss_stored": 700,
        "xss_dom": 650,
        "auth_session_fixation": 600,
        "file_upload_validation": 600,
        "path_traversal": 550,
        "auth_session_lifecycle": 500,
        "bfla": 500,
        "privilege_escalation": 500,
        "nosqli": 450,
        "ssti": 450,
        "auth_password_reset": 400,
        "file_path_traversal": 400,
        "api_bola": 400,
        "config_cors": 300,
        "ssrf_callback": 300,
        "jwt_oauth": 250,
        "api_openapi_analysis": 200,
        "spa_route_discovery": 200,
    }

    def __init__(self, registry: AgentRegistry, coverage: CoverageMap):
        self.registry = registry
        self.coverage = coverage

    def calculate_priority_score(self, agent_class: type, context: AgentContext) -> float:
        """Calculate priority score for an agent (lower = higher priority)."""
        meta = self.registry._metadata.get(agent_class.agent_id, {})
        base_priority = self.PRIORITY_WEIGHTS.get(agent_class.priority, 1000)

        # Coverage gap bonus
        coverage_bonus = 0
        for class_id in getattr(agent_class, "supported_vulnerability_classes", []):
            gap_info = next(
                (g for g in self.coverage.get_coverage_gaps(self.registry)
                 if g["class_id"] == class_id),
                None
            )
            if gap_info:
                coverage_bonus -= gap_info["priority"] * 10  # Negative = higher priority

        # Risk weight bonus
        risk_bonus = 0
        for class_id in getattr(agent_class, "supported_vulnerability_classes", []):
            risk = self.RISK_WEIGHTS.get(class_id, 0)
            risk_bonus -= risk

        # Dependency bonus (agents that unblock others get priority)
        dependency_bonus = 0
        if agent_class.priority == AgentPriority.CRITICAL:
            dependency_bonus -= 500

        # Budget awareness - penalize agents that need more budget than available
        budget_penalty = 0
        if context.budget_remaining < 100:
            budget_penalty += 1000

        return base_priority + coverage_bonus + risk_bonus + dependency_bonus + budget_penalty


class TaskScheduler:
    """
    Schedules and executes agent tasks with dependency resolution,
    budget management, and cancellation support.
    """

    def __init__(
        self,
        registry: Optional[AgentRegistry] = None,
        evidence_graph: Optional[EvidenceGraph] = None,
        hypothesis_exchange: Optional[HypothesisExchange] = None,
        agent_bus: Optional[AgentBus] = None,
    ):
        self.registry = registry or get_registry()
        self.evidence_graph = evidence_graph or EvidenceGraph()
        self.hypothesis_exchange = hypothesis_exchange or HypothesisExchange()
        self.agent_bus = agent_bus or AgentBus()

        self._tasks: Dict[str, AgentTask] = {}
        self._task_heap: List[AgentTask] = []
        self._running_tasks: Dict[str, asyncio.Task] = {}
        self._context: Optional[AgentContext] = None
        self._cancellation_token = asyncio.Event()
        self._max_concurrent = 3
        self._completed_callbacks: List[Callable[[AgentTask], None]] = []

    def set_context(self, context: AgentContext) -> None:
        """Set the execution context for all tasks."""
        self._context = context
        self._cancellation_token = context.cancellation_token

    def set_max_concurrent(self, n: int) -> None:
        """Set maximum concurrent agent executions."""
        self._max_concurrent = max(1, n)

    def add_completion_callback(self, callback: Callable[[AgentTask], None]) -> None:
        """Add callback invoked when a task completes."""
        self._completed_callbacks.append(callback)

    def schedule_agent(
        self,
        agent_id: str,
        dependencies: Optional[List[str]] = None,
        budget_allocated: int = 0
    ) -> str:
        """Schedule an agent for execution."""
        agent_class = self.registry.get(agent_id)
        if not agent_class:
            raise ValueError(f"Unknown agent: {agent_id}")

        if not self._context:
            raise RuntimeError("Context not set. Call set_context() first.")

        # Calculate priority
        prioritizer = CoverageGuidedPrioritizer(self.registry, self._context.scan_context.coverage_map)
        priority_score = prioritizer.calculate_priority_score(agent_class, self._context)

        task = AgentTask(
            task_id=f"task-{agent_id}-{len(self._tasks)}",
            agent_id=agent_id,
            agent_class=agent_class,
            priority_score=priority_score,
            dependencies=dependencies or [],
            budget_allocated=budget_allocated,
        )
        self._tasks[task.task_id] = task
        heappush(self._task_heap, task)
        return task.task_id

    def schedule_all_agents(
        self,
        budget_per_agent: Dict[str, int] = None,
        dependency_graph: Dict[str, List[str]] = None
    ) -> List[str]:
        """Schedule all registered agents with optional dependencies."""
        budget_per_agent = budget_per_agent or {}
        dependency_graph = dependency_graph or {}

        # Default dependencies based on domain
        domain_order = {
            "recon": 0,
            "auth": 1,
            "authz": 2,
            "injection": 3,
            "xss": 4,
            "api": 5,
            "spa": 6,
            "sast": 7,
            "file": 8,
            "ssrf": 9,
            "logic": 10,
            "crypto": 11,
            "config": 12,
            "ai": 13,
        }

        agents_by_domain = defaultdict(list)
        for agent_id in self.registry._agents:
            meta = self.registry._metadata.get(agent_id, {})
            domain = meta.get("domain", "config")
            agents_by_domain[domain].append(agent_id)

        task_ids = []
        for domain in sorted(domain_order.keys(), key=lambda d: domain_order[d]):
            for agent_id in agents_by_domain.get(domain, []):
                deps = dependency_graph.get(agent_id, [])
                budget = budget_per_agent.get(agent_id, 0)
                task_id = self.schedule_agent(agent_id, deps, budget)
                task_ids.append(task_id)

        return task_ids

    async def run(self, context: AgentContext) -> Dict[str, AgentResult]:
        """Run all scheduled tasks to completion."""
        self.set_context(context)
        await self.agent_bus.start()

        results = {}

        try:
            while self._task_heap or self._running_tasks:
                # Check cancellation
                if self._cancellation_token.is_set():
                    await self._cancel_all()
                    break

                # Start new tasks if capacity available
                while len(self._running_tasks) < self._max_concurrent and self._task_heap:
                    task = heappop(self._task_heap)

                    # Check dependencies
                    if not self._dependencies_met(task):
                        heappush(self._task_heap, task)  # Re-queue
                        await asyncio.sleep(0.1)
                        break

                    # Check budget
                    if task.budget_allocated > 0:
                        if not self._context.consume_budget(task.budget_allocated):
                            task.status = TaskStatus.BLOCKED
                            task.error = "Insufficient budget"
                            continue

                    # Run task
                    task.status = TaskStatus.RUNNING
                    task.started_at = time.time()
                    agent = task.agent_class()
                    coro = agent.run(self._context)
                    asyncio_task = asyncio.create_task(coro)
                    self._running_tasks[task.task_id] = asyncio_task

                # Wait for at least one task to complete
                if self._running_tasks:
                    done, pending = await asyncio.wait(
                        self._running_tasks.values(),
                        return_when=asyncio.FIRST_COMPLETED
                    )

                    for completed_task in done:
                        task_id = next(
                            tid for tid, t in self._running_tasks.items()
                            if t is completed_task
                        )
                        task = self._tasks[task_id]
                        del self._running_tasks[task_id]

                        try:
                            result = completed_task.result()
                            task.result = result
                            task.status = TaskStatus.COMPLETED
                            task.completed_at = time.time()
                            task.budget_consumed = result.budget_consumed

                            # Update coverage
                            self._update_coverage(result)

                            # Invoke callbacks
                            for cb in self._completed_callbacks:
                                try:
                                    cb(task)
                                except Exception:
                                    pass

                            results[task.agent_id] = result

                        except asyncio.CancelledError:
                            task.status = TaskStatus.CANCELLED
                            task.error = "Cancelled"
                        except Exception as e:
                            task.status = TaskStatus.FAILED
                            task.error = f"{type(e).__name__}: {e}"
                            import traceback
                            traceback.print_exc()

                        # Re-queue remaining tasks
                        for t in self._task_heap:
                            if t.status == TaskStatus.PENDING:
                                heappush(self._task_heap, t)  # Re-heapify

                else:
                    # No running tasks, wait a bit
                    await asyncio.sleep(0.1)

        finally:
            await self.agent_bus.stop()

        return results

    def _dependencies_met(self, task: AgentTask) -> bool:
        """Check if all task dependencies are completed."""
        for dep_id in task.dependencies:
            dep_task = self._tasks.get(dep_id)
            if not dep_task or dep_task.status != TaskStatus.COMPLETED:
                return False
        return True

    async def _cancel_all(self):
        """Cancel all running and pending tasks."""
        for task in self._running_tasks.values():
            task.cancel()
        for task in self._tasks.values():
            if task.status in (TaskStatus.PENDING, TaskStatus.RUNNING):
                task.status = TaskStatus.CANCELLED

    def _update_coverage(self, result: AgentResult) -> None:
        """Update coverage map with agent results."""
        if not self._context:
            return

        coverage = self._context.scan_context.coverage_map
        for finding in result.findings:
            class_id = getattr(finding, "class_id", finding.category.lower().replace(" ", "_"))
            if class_id not in coverage.vulnerability_classes:
                coverage.vulnerability_classes[class_id] = {"tested": 0, "total": 1, "verified": 0}
            coverage.vulnerability_classes[class_id]["tested"] += 1
            if finding.status == STATUS_VERIFIED:
                coverage.vulnerability_classes[class_id]["verified"] += 1

        for area in result.coverage_areas:
            coverage.vulnerability_classes.setdefault(area, {"tested": 0, "total": 1})
            coverage.vulnerability_classes[area]["tested"] += 1

    def get_status(self) -> Dict[str, Any]:
        """Get scheduler status summary."""
        return {
            "total_tasks": len(self._tasks),
            "pending": len([t for t in self._tasks.values() if t.status == TaskStatus.PENDING]),
            "running": len(self._running_tasks),
            "completed": len([t for t in self._tasks.values() if t.status == TaskStatus.COMPLETED]),
            "failed": len([t for t in self._tasks.values() if t.status == TaskStatus.FAILED]),
            "cancelled": len([t for t in self._tasks.values() if t.status == TaskStatus.CANCELLED]),
            "budget_remaining": self._context.budget_remaining if self._context else 0,
        }