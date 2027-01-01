"""
VulnForge AI Module - The Brain of the Red Teaming Platform.

This module provides:
- LLM integration (local vLLM, OpenAI, Anthropic)
- Semantic code analysis with Tree-sitter
- Generative payload/exploit engine
- Attack chain reasoning with MCTS + LLM
- Framework-specific intelligence
- Continuous learning from findings
"""
from __future__ import annotations

__version__ = "2.0.0"

from .llm_client import (
    LLMClientBase, LLMClientFactory, LLMConfig, LLMProvider,
    LLMMessage, LLMResponse, create_llm_client, DEFAULT_MODEL_CONFIGS,
)
from .semantic_analyzer import (
    SemanticAnalyzer, SemanticFinding, CodeLocation, LanguageAnalyzer,
    JavaScriptAnalyzer, PythonAnalyzer, GoAnalyzer, JavaAnalyzer,
    CSharpAnalyzer, RustAnalyzer, FrameworkIntelligence, FrameworkPattern,
)
from .payload_generator import (
    GenerativePayloadEngine, PayloadContextInfo, PayloadContext, EncodingType,
    GeneratedPayload, PayloadTemplate, ReactPayloadGenerator,
    AngularPayloadGenerator, VuePayloadGenerator, GraphQLPayloadGenerator,
    SSRFPayloadGenerator,
)
from .attack_chain_reasoner import (
    AttackChainReasoner, AttackChain, AttackStep, AttackGraph, AttackAsset,
    AttackState, MCTSNode, AttackObjective, PrivilegeLevel, AssetType,
    BusinessLogicChainLibrary, AttackChainVisualizer,
)
from .learning_engine import (
    ContinuousLearningEngine, LearningDatabase, FeedbackRecord,
    FeedbackType, LearnedPattern, IntelligenceSharing,
)
from .orchestrator import (
    AIOrchestrator, AIEnhancedOrchestrator, AIScanConfig, AIScanResult,
    run_ai_enhanced_scan, enhance_vulnforge_findings,
)

__all__ = [
    "LLMClientBase", "LLMClientFactory", "LLMConfig", "LLMProvider",
    "LLMMessage", "LLMResponse", "create_llm_client", "DEFAULT_MODEL_CONFIGS",

    "SemanticAnalyzer", "SemanticFinding", "CodeLocation", "LanguageAnalyzer",
    "JavaScriptAnalyzer", "PythonAnalyzer", "GoAnalyzer", "JavaAnalyzer",
    "CSharpAnalyzer", "RustAnalyzer", "FrameworkIntelligence", "FrameworkPattern",

    "GenerativePayloadEngine", "PayloadContextInfo", "PayloadContext",
    "EncodingType", "GeneratedPayload", "PayloadTemplate",
    "ReactPayloadGenerator", "AngularPayloadGenerator", "VuePayloadGenerator",
    "GraphQLPayloadGenerator", "SSRFPayloadGenerator",

    "AttackChainReasoner", "AttackChain", "AttackStep", "AttackGraph",
    "AttackAsset", "AttackState", "MCTSNode", "AttackObjective",
    "PrivilegeLevel", "AssetType", "BusinessLogicChainLibrary",
    "AttackChainVisualizer",

    "ContinuousLearningEngine", "LearningDatabase", "FeedbackRecord",
    "FeedbackType", "LearnedPattern", "IntelligenceSharing",

    "AIOrchestrator", "AIEnhancedOrchestrator", "AIScanConfig",
    "AIScanResult", "run_ai_enhanced_scan", "enhance_vulnforge_findings",
]
