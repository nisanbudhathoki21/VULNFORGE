"""
Agent Registry - Central registry for specialist agents.

Manages agent discovery, registration, and lifecycle.
"""
from __future__ import annotations

import importlib
import inspect
import pkgutil
from typing import Any, Dict, List, Optional, Type

from .base import SpecialistAgent, AgentPriority


class AgentRegistry:
    """
    Central registry for specialist agents.

    Agents can be registered explicitly or discovered via entry points.
    The registry manages agent metadata and instantiation.
    """

    def __init__(self):
        self._agents: Dict[str, Type[SpecialistAgent]] = {}
        self._instances: Dict[str, SpecialistAgent] = {}
        self._metadata: Dict[str, Dict[str, Any]] = {}

    def register(self, agent_class: Type[SpecialistAgent]) -> None:
        """Register an agent class."""
        agent_id = agent_class.agent_id or agent_class.__name__.lower().replace("agent", "")
        if agent_id in self._agents:
            raise ValueError(f"Agent {agent_id} already registered")
        self._agents[agent_id] = agent_class
        self._metadata[agent_id] = {
            "agent_id": agent_id,
            "agent_name": agent_class.agent_name,
            "domain": agent_class.domain,
            "priority": agent_class.priority,
            "required_capabilities": list(getattr(agent_class, "required_capabilities", []) or []),
            "supported_classes": list(getattr(agent_class, "supported_vulnerability_classes", []) or []),
        }

    def unregister(self, agent_id: str) -> None:
        """Unregister an agent."""
        self._agents.pop(agent_id, None)
        self._instances.pop(agent_id, None)
        self._metadata.pop(agent_id, None)

    def get(self, agent_id: str) -> Optional[Type[SpecialistAgent]]:
        """Get agent class by ID."""
        return self._agents.get(agent_id)

    def get_instance(self, agent_id: str) -> Optional[SpecialistAgent]:
        """Get or create agent instance (singleton per registry)."""
        if agent_id not in self._instances:
            agent_class = self._agents.get(agent_id)
            if agent_class:
                self._instances[agent_id] = agent_class()
        return self._instances.get(agent_id)

    def list_agents(self) -> List[Dict[str, Any]]:
        """List all registered agents with metadata."""
        return [
            {**meta, "agent_id": aid}
            for aid, meta in self._metadata.items()
        ]

    def get_by_domain(self, domain: str) -> List[Type[SpecialistAgent]]:
        """Get all agents for a security domain."""
        return [
            cls for aid, cls in self._agents.items()
            if self._metadata[aid].get("domain") == domain
        ]

    def get_by_priority(self, priority: AgentPriority) -> List[Type[SpecialistAgent]]:
        """Get all agents with a given priority."""
        return [
            cls for aid, cls in self._agents.items()
            if self._metadata[aid].get("priority") == priority
        ]

    def get_ordered_by_priority(self) -> List[Type[SpecialistAgent]]:
        """Get all agents ordered by priority (CRITICAL first)."""
        return sorted(
            self._agents.values(),
            key=lambda cls: cls.priority.value
        )

    def discover_agents(self, package: str = "vulnforge.engine.agents") -> int:
        """
        Auto-discover agents in a package.

        Looks for classes inheriting from SpecialistAgent in submodules.
        """
        count = 0
        pkg = importlib.import_module(package)
        for _, modname, _ in pkgutil.iter_modules(pkg.__path__, package + "."):
            if modname.endswith(".base") or modname.endswith(".registry"):
                continue
            module = importlib.import_module(modname)
            for name, obj in inspect.getmembers(module, inspect.isclass):
                if obj is SpecialistAgent:
                    continue
                if not inspect.isclass(obj):
                    continue
                try:
                    if issubclass(obj, SpecialistAgent):
                        self.register(obj)
                        count += 1
                except TypeError:
                    # obj is not a class, skip
                    pass
                except Exception as e:
                    print(f"Error registering {name} from {modname}: {type(e).__name__}: {e}")
        return count


# Global registry instance
_global_registry: Optional[AgentRegistry] = None


def get_registry() -> AgentRegistry:
    """Get the global agent registry."""
    global _global_registry
    if _global_registry is None:
        _global_registry = AgentRegistry()
        _global_registry.discover_agents()
    return _global_registry


def register_agent(agent_class: Type[SpecialistAgent]) -> None:
    """Convenience function to register an agent globally."""
    get_registry().register(agent_class)