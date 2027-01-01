"""
VulnForge Specialist Agent Framework.

Provides the base infrastructure for coordinated, evidence-driven specialist agents.
Each agent operates within the central governed request pipeline and shares evidence
through the global evidence graph.
"""
from __future__ import annotations

from .base import SpecialistAgent, AgentContext, AgentResult, AgentPriority
from .registry import AgentRegistry, get_registry
from .bus import AgentBus, EvidenceGraph, HypothesisExchange
from .scheduler import TaskScheduler, CoverageGuidedPrioritizer
from .reviewer import AdversarialReviewer

# Specialist agents
from .auth_agent import AuthAgent
from .injection_agent import InjectionAgent
from .xss_agent import XSSAgent
from .authz_agent import AuthzAgent
from .api_agent import APIAgent
from .spa_agent import SPAAgent
from .file_agent import FileAgent
from .ssrf_agent import SSRFAgent
from .logic_agent import LogicAgent
from .crypto_agent import CryptoAgent
from .navigation_agent import NavigationAgent
from .info_agent import InfoDisclosureAgent

__all__ = [
    # Framework
    "SpecialistAgent",
    "AgentContext",
    "AgentResult",
    "AgentPriority",
    "AgentRegistry",
    "get_registry",
    "AgentBus",
    "EvidenceGraph",
    "HypothesisExchange",
    "TaskScheduler",
    "CoverageGuidedPrioritizer",
    "AdversarialReviewer",
    # Specialist agents
    "AuthAgent",
    "InjectionAgent",
    "XSSAgent",
    "AuthzAgent",
    "APIAgent",
    "SPAAgent",
    "FileAgent",
    "SSRF_Agent",
    "SSRFAgent",
    "LogicAgent",
    "CryptoAgent",
    "NavigationAgent",
    "InfoDisclosureAgent",
]