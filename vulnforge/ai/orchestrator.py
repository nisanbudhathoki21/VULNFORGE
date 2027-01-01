"""
VulnForge AI Orchestrator - The central coordination layer for all AI capabilities.

This module integrates:
- Semantic code analysis
- Generative payload generation
- Attack chain reasoning
- Continuous learning
- Framework intelligence
- LLM clients

Into a unified AI engine that enhances the entire VulnForge pipeline.
"""
from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Union

from .llm_client import LLMClientBase, LLMConfig, create_llm_client, LLMProvider, DEFAULT_MODEL_CONFIGS
from .semantic_analyzer import SemanticAnalyzer, SemanticFinding, FrameworkIntelligence
from .payload_generator import GenerativePayloadEngine, PayloadContextInfo, PayloadContext, EncodingType
from .attack_chain_reasoner import (
    AttackChainReasoner, AttackChain, AttackObjective, AttackGraph,
    BusinessLogicChainLibrary, AttackChainVisualizer,
    SemanticFinding, CodeLocation, PrivilegeLevel
)
from .learning_engine import ContinuousLearningEngine, FeedbackType, LearningDatabase


@dataclass
class AIScanConfig:
    """Configuration for AI-enhanced scan."""
    # LLM settings
    llm_provider: str = "vllm"
    llm_model: str = "codellama-70b"
    llm_base_url: str = "http://localhost:8000"
    llm_api_key: Optional[str] = None

    # Feature toggles
    enable_semantic_analysis: bool = True
    enable_payload_generation: bool = True
    enable_attack_chains: bool = True
    enable_learning: bool = True
    enable_llm_enhancement: bool = True

    # Analysis depth
    max_files_analyze: int = 500
    max_payloads_per_context: int = 50
    mcts_iterations: int = 500
    max_attack_chains: int = 10

    # Learning
    learning_db_path: str = "./vulnforge_learning"
    auto_save_interval: int = 300

    # Targets
    target_frameworks: List[str] = field(default_factory=lambda: ["react", "angular", "vue", "nextjs", "graphql", "django", "flask", "fastapi"])


@dataclass
class AIScanResult:
    """Results from AI-enhanced scan."""
    scan_id: str
    target_url: str
    timestamp: float

    # Semantic findings
    semantic_findings: List[Any] = field(default_factory=list)  # SemanticFinding

    # Attack chains
    attack_chains: List[Any] = field(default_factory=list)  # AttackChain

    # Generated payloads
    generated_payloads: Dict[str, List[Any]] = field(default_factory=dict)  # context -> GeneratedPayload

    # Learning insights
    learning_insights: Dict[str, Any] = field(default_factory=dict)

    # Framework intelligence
    detected_frameworks: List[str] = field(default_factory=list)
    framework_findings: Dict[str, List[Any]] = field(default_factory=dict)

    # Statistics
    stats: Dict[str, Any] = field(default_factory=dict)

    # Execution time
    execution_time: float = 0.0


class AIOrchestrator:
    """
    Central AI orchestrator for VulnForge.

    Coordinates all AI components to provide:
    - Deep semantic code analysis
    - Intelligent payload generation
    - Attack chain discovery
    - Continuous learning
    - Framework-specific intelligence
    """

    def __init__(self, config: AIScanConfig):
        self.config = config
        self.scan_id = f"ai-scan-{uuid.uuid4().hex[:12]}"
        self.start_time = time.time()

        # LLM Configuration
        self.llm_config = LLMConfig(
            provider=LLMProvider(config.llm_provider),
            model=config.llm_model,
            base_url=config.llm_base_url,
            api_key=config.llm_api_key,
            temperature=0.1,
            max_tokens=8192,
        )

        # Components (initialized lazily)
        self._semantic_analyzer: Optional[SemanticAnalyzer] = None
        self._payload_generator: Optional[GenerativePayloadEngine] = None
        self._attack_chain_reasoner: Optional[AttackChainReasoner] = None
        self._learning_engine: Optional[ContinuousLearningEngine] = None
        self._framework_intelligence: Optional[FrameworkIntelligence] = None

        # State
        self.target_url: Optional[str] = None
        self.target_root_path: Optional[Path] = None
        self.findings: List[SemanticFinding] = []
        self.attack_chains: List[Any] = []
        self.generated_payloads: Dict[str, List[Any]] = {}
        self.detected_frameworks: List[str] = []

    # ============================================================
    # Component Initialization
    # ============================================================

    @property
    def semantic_analyzer(self) -> SemanticAnalyzer:
        if self._semantic_analyzer is None:
            self._semantic_analyzer = SemanticAnalyzer(
                llm_config=self.llm_config if self.config.enable_llm_enhancement else None,
                enable_llm_analysis=self.config.enable_llm_enhancement,
            )
        return self._semantic_analyzer

    @property
    def payload_generator(self) -> GenerativePayloadEngine:
        if self._payload_generator is None:
            self._payload_generator = GenerativePayloadEngine(
                llm_config=self.llm_config if self.config.enable_llm_enhancement else None,
                enable_llm_enhancement=self.config.enable_llm_enhancement,
            )
        return self._payload_generator

    @property
    def attack_chain_reasoner(self) -> AttackChainReasoner:
        if self._attack_chain_reasoner is None:
            self._attack_chain_reasoner = AttackChainReasoner(
                llm_config=self.llm_config if self.config.enable_llm_enhancement else None,
                enable_llm_guidance=self.config.enable_llm_enhancement,
                mcts_iterations=self.config.mcts_iterations,
                max_depth=10,
            )
        return self._attack_chain_reasoner

    @property
    def learning_engine(self) -> ContinuousLearningEngine:
        if self._learning_engine is None:
            self._learning_engine = ContinuousLearningEngine(
                db_path=Path(self.config.learning_db_path),
                llm_config=self.llm_config if self.config.enable_llm_enhancement else None,
                enable_llm_analysis=self.config.enable_llm_enhancement,
                auto_save_interval=self.config.auto_save_interval,
            )
        return self._learning_engine

    @property
    def framework_intelligence(self) -> FrameworkIntelligence:
        if self._framework_intelligence is None:
            self._framework_intelligence = FrameworkIntelligence()
        return self._framework_intelligence

    # ============================================================
    # Main Orchestration Methods
    # ============================================================

    async def run_ai_scan(
        self,
        target_url: str,
        target_root_path: Optional[Path] = None,
        objectives: Optional[List[AttackObjective]] = None,
        source_code_paths: Optional[List[Path]] = None,
    ) -> AIScanResult:
        """
        Run complete AI-enhanced scan.

        This orchestrates all AI components:
        1. Semantic code analysis (if source code available)
        2. Framework detection and intelligence
        3. Attack chain reasoning
        4. Payload generation for discovered contexts
        5. Learning from results
        """
        self.target_url = target_url
        self.target_root_path = target_root_path or Path(".")

        result = AIScanResult(
            scan_id=self.scan_id,
            target_url=target_url,
            timestamp=time.time(),
        )

        try:
            # Phase 1: Framework Detection & Intelligence
            if self.config.enable_semantic_analysis:
                await self._run_framework_intelligence(target_url, result)

            # Phase 2: Semantic Code Analysis
            if self.config.enable_semantic_analysis and source_code_paths:
                await self._run_semantic_analysis(source_code_paths, result)

            # Phase 3: Attack Chain Reasoning
            if self.config.enable_attack_chains and self.findings:
                await self._run_attack_chain_reasoning(objectives, result)

            # Phase 4: Payload Generation
            if self.config.enable_payload_generation and self.findings:
                await self._run_payload_generation(result)

            # Phase 5: Learning
            if self.config.enable_learning:
                await self._run_learning(target_url, result)

            # Compile final stats
            result.stats = self._compile_stats()
            result.execution_time = time.time() - self.start_time

            return result

        except Exception as e:
            result.stats["error"] = str(e)
            result.execution_time = time.time() - self.start_time
            return result

    async def _run_framework_intelligence(self, target_url: str, result: AIScanResult):
        """Detect frameworks and gather framework-specific intelligence."""
        # For now, detect from target URL patterns
        # In production, this would analyze responses, JS, etc.
        self.detected_frameworks = self.framework_intelligence.detect_frameworks(self.target_root_path)
        result.detected_frameworks = self.detected_frameworks

        # Get framework-specific patterns
        for fw in self.detected_frameworks:
            patterns = self.framework_intelligence.get_patterns(fw)
            if patterns:
                result.framework_findings[fw] = [p.__dict__ for p in patterns]

    async def _run_semantic_analysis(self, source_paths: List[Path], result: AIScanResult):
        """Run deep semantic code analysis."""
        all_findings = []

        for path in source_paths:
            if not path.exists():
                continue

            findings = await self.semantic_analyzer.analyze_codebase(
                path,
                max_files=self.config.max_files_analyze,
            )
            all_findings.extend(findings)

        # Deduplicate findings
        self.findings = self._deduplicate_findings(all_findings)
        result.semantic_findings = self.findings

        # Convert to dict for result
        result.semantic_findings = [f.to_dict() for f in self.findings]

    async def _run_attack_chain_reasoning(
        self,
        objectives: Optional[List[AttackObjective]],
        result: AIScanResult,
    ):
        """Run attack chain reasoning."""
        if not objectives:
            objectives = [
                AttackObjective.RCE,
                AttackObjective.DATA_EXFILTRATION,
                AttackObjective.PRIVILEGE_ESCALATION,
                AttackObjective.ACCOUNT_TAKEOVER,
                AttackObjective.BUSINESS_LOGIC_ABUSE,
            ]

        # Build framework info for attack graph
        framework_info = {
            "frameworks": self.detected_frameworks,
        }

        # Find attack chains
        chains = await self.attack_chain_reasoner.find_attack_chains(
            findings=self.findings,
            target_url=self.target_url,
            framework_info=framework_info,
            objectives=objectives,
            max_chains=self.config.max_attack_chains,
        )

        self.attack_chains = chains
        result.attack_chains = [c.to_dict() for c in chains]

        # Also get business logic chains
        vuln_categories = list(set(f.category for f in self.findings))
        bl_chains = BusinessLogicChainLibrary.get_chains_for_vulnerabilities(vuln_categories)
        for chain_data in bl_chains:
            result.attack_chains.append({
                "id": chain_data["id"],
                "name": chain_data["name"],
                "objective": chain_data["objective"].value,
                "description": chain_data["description"],
                "steps": chain_data["steps"],
                "type": "business_logic_template",
            })

    async def _run_payload_generation(self, result: AIScanResult):
        """Generate intelligent payloads for discovered contexts."""
        # Map findings to payload contexts
        context_map = self._map_findings_to_contexts()

        all_payloads = {}
        for context_name, context_info in context_map.items():
            payloads = self.payload_generator.generate_payloads(
                context_info,
                max_payloads=self.config.max_payloads_per_context,
            )

            # Also get adaptive payloads from learning
            if self.config.enable_learning:
                adaptive = self.payload_generator.get_adaptive_payloads(
                    context_info,
                    max_payloads=self.config.max_payloads_per_context // 2,
                )
                # Merge
                seen = set()
                for p in payloads + adaptive:
                    if p.payload not in seen:
                        seen.add(p.payload)

            all_payloads[context_name] = [p.__dict__ for p in payloads]
            self.generated_payloads[context_name] = payloads

        result.generated_payloads = all_payloads

    async def _run_learning(self, target_url: str, result: AIScanResult):
        """Run learning from scan results."""
        # Record scan feedback
        self.learning_engine.record_scan_feedback(
            findings=self.findings,
            scan_results={
                "attack_chains": len(self.attack_chains),
                "payloads_generated": sum(len(p) for p in self.generated_payloads.values()),
                "frameworks": self.detected_frameworks,
            },
            target_url=target_url,
        )

        # Mine attack patterns
        if self.config.enable_llm_enhancement:
            patterns = await self.learning_engine.mine_attack_patterns()
            result.learning_insights["mined_patterns"] = len(patterns)

        # Get learning stats
        result.learning_insights["stats"] = self.learning_engine.get_learning_stats()

        # Predict undiscovered vulnerabilities
        if self.config.enable_llm_enhancement:
            predictions = await self.learning_engine.predict_vulnerability_likelihood(
                target_url=target_url,
                technology_stack=self.detected_frameworks,
                findings_so_far=[f.category for f in self.findings],
            )
            result.learning_insights["vulnerability_predictions"] = predictions

    # ============================================================
    # Helper Methods
    # ============================================================

    def _map_findings_to_contexts(self) -> Dict[str, PayloadContextInfo]:
        """Map semantic findings to payload generation contexts."""
        context_map = {}

        for finding in self.findings:
            context = self._finding_to_payload_context(finding)
            if context:
                key = f"{context.context.value}_{finding.category}"
                if key not in context_map:
                    context_map[key] = context

        return context_map

    def _finding_to_payload_context(self, finding: SemanticFinding) -> Optional[PayloadContextInfo]:
        """Convert a semantic finding to a payload generation context."""
        category_to_context = {
            "xss": PayloadContext.HTML_BODY,
            "sqli": PayloadContext.SQL_MYSQL,
            "nosqli": PayloadContext.MONGODB,
            "rce": PayloadContext.SHELL_BASH,
            "command_injection": PayloadContext.SHELL_BASH,
            "ssti": PayloadContext.JINJA2,
            "deserialization": PayloadContext.PYTHON_PICKLE,
            "xxe": PayloadContext.XXE_XML,
            "ssrf": PayloadContext.CLOUD_METADATA,
            "path_traversal": PayloadContext.SHELL_BASH,
            "header_injection": PayloadContext.SHELL_BASH,
            "oauth_flaw": PayloadContext.HTTP_URL,
            "mfa_bypass": PayloadContext.SHELL_BASH,
            "token_rotation": PayloadContext.HTTP_URL,
            "password_reset": PayloadContext.HTTP_URL,
        }

        context = category_to_context.get(finding.category)
        if not context:
            return None

        # Determine framework from finding location or detected frameworks
        framework = None
        for fw in self.detected_frameworks:
            if fw in finding.location.file_path:
                framework = fw
                break

        return PayloadContextInfo(
            context=context,
            framework=framework,
            waf_detected=None,  # Would be detected during scanning
            parameter_name=finding.location.file_path.split("/")[-1],
            surrounding_code="",  # Would be extracted from source
        )

    def _deduplicate_findings(self, findings: List[SemanticFinding]) -> List[SemanticFinding]:
        """Deduplicate findings by location and type."""
        seen = set()
        unique = []
        for f in findings:
            key = (f.location.file_path, f.location.start_line, f.category)
            if key not in seen:
                seen.add(key)
                unique.append(f)
        return unique

    def _compile_stats(self) -> Dict[str, Any]:
        """Compile scan statistics."""
        return {
            "scan_id": self.scan_id,
            "target_url": self.target_url,
            "execution_time": time.time() - self.start_time,
            "findings": {
                "total": len(self.findings),
                "by_category": self._count_by_category(),
                "by_severity": self._count_by_severity(),
            },
            "attack_chains": {
                "total": len(self.attack_chains),
                "by_objective": self._count_chains_by_objective(),
            },
            "payloads": {
                "contexts": len(self.generated_payloads),
                "total_payloads": sum(len(p) for p in self.generated_payloads.values()),
            },
            "frameworks": {
                "detected": self.detected_frameworks,
                "framework_findings": {fw: len(f) for fw, f in self.framework_intelligence.FRAMEWORK_PATTERNS.items() if fw in self.detected_frameworks},
            },
            "learning": self.learning_engine.get_learning_stats() if self._learning_engine else {},
        }

    def _count_by_category(self) -> Dict[str, int]:
        counts = defaultdict(int)
        for f in self.findings:
            counts[f.category] += 1
        return dict(counts)

    def _count_by_severity(self) -> Dict[str, int]:
        counts = defaultdict(int)
        for f in self.findings:
            counts[f.severity] += 1
        return dict(counts)

    def _count_chains_by_objective(self) -> Dict[str, int]:
        counts = defaultdict(int)
        for c in self.attack_chains:
            counts[c.objective.value] += 1
        return dict(counts)

    # ============================================================
    # Integration with Main VulnForge Pipeline
    # ============================================================

    async def enhance_findings_with_ai(
        self,
        existing_findings: List[Any],
        target_url: str,
        source_paths: Optional[List[Path]] = None,
    ) -> List[Any]:
        """
        Enhance existing VulnForge findings with AI analysis.

        This is the main integration point with the main pipeline.
        """
        # Run AI scan
        ai_result = await self.run_ai_scan(
            target_url=target_url,
            source_code_paths=source_paths,
        )

        # Merge AI findings with existing findings
        enhanced_findings = list(existing_findings)

        # Add semantic findings as new findings
        for sem_finding in ai_result.semantic_findings:
            # Convert to VulnForge finding format
            enhanced_findings.append(self._semantic_to_vulnforge_finding(sem_finding))

        # Add attack chain findings
        for chain in ai_result.attack_chains:
            if chain.get("type") != "business_logic_template":
                enhanced_findings.append(self._chain_to_vulnforge_finding(chain))

        return enhanced_findings

    def _semantic_to_vulnforge_finding(self, sem_finding: Dict) -> Any:
        """Convert semantic finding to VulnForge finding format."""
        # This would create a proper VulnForge Finding object
        # For now, return the dict with metadata
        return {
            **sem_finding,
            "source": "ai_semantic_analysis",
            "ai_enhanced": True,
        }

    def _chain_to_vulnforge_finding(self, chain: Dict) -> Any:
        """Convert attack chain to VulnForge finding format."""
        return {
            "title": f"Attack Chain: {chain.get('name', 'Unknown')}",
            "category": "attack_chain",
            "severity": "HIGH",
            "description": chain.get("description", ""),
            "endpoint": self.target_url,
            "evidence": chain,
            "source": "ai_attack_chain_reasoning",
            "ai_enhanced": True,
        }

    async def generate_exploit_for_finding(
        self,
        finding: Any,
        target_url: str,
    ) -> Optional[str]:
        """
        Generate a complete exploit script for a finding.
        """
        # Map finding to payload context
        context = self._finding_to_exploit_context(finding)
        if not context:
            return None

        # Generate payloads
        payloads = self.payload_generator.generate_payloads(context, max_payloads=10)

        if not payloads:
            return None

        # Generate exploit script using LLM
        if self.config.enable_llm_enhancement and self.attack_chain_reasoner.llm_client:
            return await self._generate_exploit_script(finding, payloads[0], target_url)

        return None

    def _finding_to_exploit_context(self, finding: Any) -> Optional[PayloadContextInfo]:
        """Convert finding to exploit context."""
        # Similar to _finding_to_payload_context but for exploit generation
        return None

    async def _generate_exploit_script(
        self,
        finding: Any,
        payload: Any,
        target_url: str,
    ) -> str:
        """Generate complete exploit script using LLM."""
        # This would use the LLM to generate a complete exploit
        return f"# Exploit for {finding.get('title', 'vulnerability')}\n# Target: {target_url}\n# Payload: {payload.payload}"

    async def close(self):
        """Cleanup resources."""
        if self._semantic_analyzer:
            await self._semantic_analyzer.close()
        if self._payload_generator:
            await self._payload_generator.close()
        if self._attack_chain_reasoner:
            await self._attack_chain_reasoner.close()
        if self._learning_engine:
            await self._learning_engine.close()


# ============================================================
# Integration with VulnForge Orchestrator
# ============================================================

class AIEnhancedOrchestrator:
    """
    Wrapper that integrates AI orchestrator with VulnForge's main orchestrator.

    This replaces/enhances the VerificationStage and AgentVerificationStage
    with AI-powered capabilities.
    """

    def __init__(self, ai_config: AIScanConfig):
        self.ai_orchestrator = AIOrchestrator(ai_config)

    async def run_ai_verification(
        self,
        ctx: Any,  # ScanContext
        hypotheses: List[Any],
    ) -> List[Any]:
        """
        Run AI-enhanced verification for hypotheses.

        This replaces the traditional verification with AI-powered:
        - Semantic analysis of hypothesis context
        - Intelligent payload generation
        - Attack chain reasoning
        - Adaptive learning
        """
        target_url = ctx.config.target

        # Get source code paths if available
        source_paths = getattr(ctx, "source_code_paths", None)

        # Run AI scan
        ai_result = await self.ai_orchestrator.run_ai_scan(
            target_url=target_url,
            source_code_paths=source_paths,
        )

        # Convert AI results to verification results
        verified_hypotheses = []
        for hypothesis in hypotheses:
            # Check if AI findings support this hypothesis
            supported = self._check_hypothesis_supported(hypothesis, ai_result)
            if supported:
                hypothesis.status = "VERIFIED"
                hypothesis.ai_evidence = ai_result
                verified_hypotheses.append(hypothesis)

        # Store AI results in context for reporting
        ctx.ai_scan_result = ai_result

        return verified_hypotheses

    def _check_hypothesis_supported(self, hypothesis: Any, ai_result: Any) -> bool:
        """Check if AI findings support a hypothesis."""
        # Match hypothesis category to AI findings
        hyp_category = getattr(hypothesis, "category", "")

        for finding in ai_result.semantic_findings:
            if finding.get("category") == hyp_category:
                return True

        for chain in ai_result.attack_chains:
            for step in chain.get("steps", []):
                if hyp_category in step.get("technique", "").lower():
                    return True

        return False

    async def run_ai_reconnaissance(
        self,
        ctx: Any,
    ) -> Dict[str, Any]:
        """
        Run AI-enhanced reconnaissance.

        Uses semantic analysis to discover:
        - Hidden endpoints from code analysis
        - Framework-specific attack surface
        - Technology-specific vulnerabilities
        """
        target_url = ctx.config.target
        source_paths = getattr(ctx, "source_code_paths", None)

        # Quick AI scan focused on recon
        ai_config = self.ai_orchestrator.config
        ai_config.enable_attack_chains = False
        ai_config.enable_payload_generation = False
        ai_config.max_files_analyze = 200

        recon_orchestrator = AIOrchestrator(ai_config)
        result = await recon_orchestrator.run_ai_scan(
            target_url=target_url,
            source_code_paths=source_paths,
        )

        return {
            "detected_frameworks": result.detected_frameworks,
            "semantic_findings": result.semantic_findings,
            "attack_surface": result.framework_findings,
            "vulnerability_predictions": result.learning_insights.get("vulnerability_predictions", {}),
        }

    async def close(self):
        await self.ai_orchestrator.close()


# ============================================================
# Convenience Functions
# ============================================================

async def run_ai_enhanced_scan(
    target_url: str,
    source_paths: Optional[List[Path]] = None,
    config: Optional[AIScanConfig] = None,
) -> AIScanResult:
    """Convenience function to run AI-enhanced scan."""
    if config is None:
        config = AIScanConfig()

    orchestrator = AIOrchestrator(config)
    try:
        return await orchestrator.run_ai_scan(target_url, source_paths)
    finally:
        await orchestrator.close()


async def enhance_vulnforge_findings(
    findings: List[Any],
    target_url: str,
    source_paths: Optional[List[Path]] = None,
    config: Optional[AIScanConfig] = None,
) -> List[Any]:
    """Convenience function to enhance existing findings with AI."""
    if config is None:
        config = AIScanConfig()

    orchestrator = AIOrchestrator(config)
    try:
        return await orchestrator.enhance_findings_with_ai(findings, target_url, source_paths)
    finally:
        await orchestrator.close()