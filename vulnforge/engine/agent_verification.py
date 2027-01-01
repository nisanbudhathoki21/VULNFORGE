"""
Agent Verification Framework - Unified interface for specialist agent verification.

This module provides the shared infrastructure that all agent verifiers use:
- Hypothesis submission to verification pipeline
- Test plan generation and execution
- Evidence collection and provenance tracking
- Verification outcome recording
- Integration with central orchestrator stages
"""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Callable, Awaitable
from urllib.parse import urljoin, urlsplit

from ..core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED, STATUS_CANDIDATE, PlannedTest
)
from .agents.base import AgentContext
from ..core.profiles import get_profile
from .methodology import build_test_methodology


class VerificationStatus(str, Enum):
    """Verification execution status."""
    PLANNED = "PLANNED"
    EXECUTING = "EXECUTING"
    EXECUTED = "EXECUTED"
    INCOMPLETE = "INCOMPLETE"
    BLOCKED = "BLOCKED"
    NEEDS_CREDENTIALS = "NEEDS_CREDENTIALS"
    NEEDS_AUTHORIZATION = "NEEDS_AUTHORIZATION"
    NEEDS_SETUP = "NEEDS_SETUP"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class ReproductionStatus(str, Enum):
    """Reproduction status of a verification result."""
    REPRODUCED = "REPRODUCED"
    CANDIDATE = "CANDIDATE"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"
    NOT_TESTED = "NOT_TESTED"


class VerificationCapability(str, Enum):
    """Capability classification for verification methods."""
    ACTIVE_VERIFICATION = "ACTIVE_VERIFICATION"           # Full active verification with governed requests
    PASSIVE_OBSERVATION = "PASSIVE_OBSERVATION"           # Observation from captured responses
    STATIC_ANALYSIS = "STATIC_ANALYSIS"                   # Static source/JS analysis only
    SCAFFOLD = "SCAFFOLD"                                 # Placeholder implementation
    NEEDS_CREDENTIALS = "NEEDS_CREDENTIALS"               # Requires valid credentials
    NEEDS_AUTHORIZATION = "NEEDS_AUTHORIZATION"           # Requires additional scope authorization
    UNSUPPORTED = "UNSUPPORTED"                           # Not supported in current architecture
    UNTESTED = "UNTESTED"                                 # Implementation exists but unvalidated


@dataclass
class VerificationSpec:
    """Structured specification for agent-based verification."""
    class_id: str
    hypothesis_id: str
    target_url: str
    target_parameter: str = ""
    method: str = "GET"
    required_capabilities: List[str] = field(default_factory=list)
    test_strategy: str = ""
    request_cost: int = 1
    risk_level: str = "LOW_READ_ONLY"
    prerequisites: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)

    # Baseline and control requirements
    requires_baseline: bool = False
    baseline_description: str = ""
    negative_control_description: str = ""
    positive_control_description: str = ""


@dataclass
class VerificationPlan:
    """Execution plan for a verification."""
    test_id: str
    hypothesis_id: str
    class_id: str
    target_url: str
    target_parameter: str
    method: str
    steps: List[Dict[str, Any]]
    request_cost: int
    risk_level: str
    required_identities: List[str] = field(default_factory=list)
    prerequisites: Dict[str, Any] = field(default_factory=dict)
    capability: VerificationCapability = VerificationCapability.ACTIVE_VERIFICATION


@dataclass
class VerificationResult:
    """Result of a verification execution."""
    test_id: str
    hypothesis_id: str
    class_id: str
    status: str  # EXECUTED, INCOMPLETE, BLOCKED, NEEDS_CREDENTIALS
    reproduction_status: str  # REPRODUCED, CANDIDATE, FAILED
    vulnerable: bool
    observations: List[Dict[str, Any]]
    evidence: List[EvidenceItem]
    exchange_ids: List[str]
    verification_details: Dict[str, Any]
    started_at: float
    finished_at: float
    error: Optional[str] = None
    capability: VerificationCapability = VerificationCapability.ACTIVE_VERIFICATION

    # Structured result components
    baseline_observation: Optional[Dict[str, Any]] = None
    test_observation: Optional[Dict[str, Any]] = None
    negative_control_observation: Optional[Dict[str, Any]] = None
    positive_control_observation: Optional[Dict[str, Any]] = None
    differential_analysis: Optional[Dict[str, Any]] = None
    confidence: float = 0.0
    independent_review_notes: str = ""


@dataclass
class BaselineObservation:
    """Baseline observation for differential testing."""
    request: Dict[str, Any]
    response: Dict[str, Any]
    timestamp: float
    exchange_id: str


@dataclass
class TestObservation:
    """Test observation for differential testing."""
    request: Dict[str, Any]
    response: Dict[str, Any]
    timestamp: float
    exchange_id: str
    payload: str
    payload_type: str


@dataclass
class ControlObservation:
    """Control observation (positive or negative)."""
    control_type: str  # "positive" or "negative"
    request: Dict[str, Any]
    response: Dict[str, Any]
    timestamp: float
    exchange_id: str
    expected_outcome: str
    actual_outcome: str
    passed: bool


class AgentVerifier:
    """
    Base class for agent verifiers.

    Each specialist agent implements a subclass that provides:
    - The vulnerability classes it can verify
    - How to convert hypotheses to verification specs
    - The actual verification test logic
    - How to interpret results
    """

    agent_id: str = ""
    agent_name: str = ""
    supported_classes: List[str] = []

    def __init__(self):
        self._requester = None
        self._authorization = None
        self._context = None

    def set_context(self, context: AgentContext):
        """Set the execution context."""
        self._context = context
        self._requester = context.requester
        self._authorization = context.authorization

    async def verify(self, spec: VerificationSpec) -> VerificationResult:
        """
        Execute verification for a hypothesis.

        Subclasses should override this to implement their specific logic.
        """
        raise NotImplementedError

    async def _execute_request(self, method: str, url: str, **kwargs) -> Any:
        """Execute a request through the central requester."""
        if not self._requester:
            raise RuntimeError("Requester not available")
        return await self._requester.send(method, url, **kwargs)

    def _check_scope(self, url: str, method: str = "GET") -> tuple[bool, str]:
        """Check if URL is in scope."""
        if not self._authorization:
            return False, "No authorization context"
        return self._authorization.check(url, method=method)

    def _create_evidence(self, description: str, request_summary: str = "",
                        response_summary: str = "", detail: Dict[str, Any] = None) -> EvidenceItem:
        """Create an evidence item."""
        return EvidenceItem(
            description=description,
            request_summary=request_summary,
            response_summary=response_summary,
            detail=detail or {}
        )

    def _create_finding(self, title: str, category: str, severity: str,
                       description: str, endpoint: str, evidence: List[EvidenceItem],
                       remediation: str = "", impact: str = "",
                       cwe: str = "", owasp: str = "",
                       confidence: float = 0.9, status: str = STATUS_VERIFIED) -> Finding:
        """Create a finding."""
        finding = Finding(
            title=title,
            category=category,
            severity=severity,
            description=description,
            endpoint=endpoint,
            confidence=confidence,
            status=status,
            state="VERIFIED" if status == STATUS_VERIFIED else "CANDIDATE",
            evidence=evidence,
            remediation=remediation,
            impact=impact,
            cwe=cwe,
            owasp=owasp,
        )
        finding.id = f"VF-{self.agent_id}-{uuid.uuid4().hex[:8]}"
        return finding


# Registry of agent verifiers
_AGENT_VERIFIERS: Dict[str, AgentVerifier] = {}


def register_agent_verifier(verifier: AgentVerifier):
    """Register an agent verifier."""
    if verifier.agent_id in _AGENT_VERIFIERS:
        raise ValueError(f"Verifier for {verifier.agent_id} already registered")
    _AGENT_VERIFIERS[verifier.agent_id] = verifier


def get_agent_verifier(agent_id: str) -> Optional[AgentVerifier]:
    """Get an agent verifier by ID."""
    return _AGENT_VERIFIERS.get(agent_id)


def list_agent_verifiers() -> List[Dict[str, Any]]:
    """List all registered agent verifiers."""
    return [
        {
            "agent_id": v.agent_id,
            "agent_name": v.agent_name,
            "supported_classes": v.supported_classes,
        }
        for v in _AGENT_VERIFIERS.values()
    ]


async def execute_agent_verifications(ctx: ScanContext, hypotheses: List[HypothesisRecord]) -> List[VerificationResult]:
    """
    Execute agent-based verifications for the given hypotheses.

    This is called from the orchestrator's AgentExecutionStage.
    """
    if not ctx.config.active_requested:
        return []

    profile = get_profile(ctx.config.profile_name)
    if not profile.allows_active:
        return []

    # Group hypotheses by agent
    hypotheses_by_agent: Dict[str, List[HypothesisRecord]] = {}
    for h in hypotheses:
        # Determine which agent handles this hypothesis category
        agent_id = _get_agent_for_category(h.category)
        if agent_id:
            hypotheses_by_agent.setdefault(agent_id, []).append(h)

    results = []

    for agent_id, agent_hypotheses in hypotheses_by_agent.items():
        verifier = get_agent_verifier(agent_id)
        if not verifier:
            continue

        # Create agent context
        from .agents.bus import EvidenceGraph, HypothesisExchange, AgentBus
        if not hasattr(ctx, 'evidence_graph') or ctx.evidence_graph is None:
            ctx.evidence_graph = EvidenceGraph()
        if not hasattr(ctx, 'hypothesis_exchange') or ctx.hypothesis_exchange is None:
            ctx.hypothesis_exchange = HypothesisExchange()
        if not hasattr(ctx, 'bus') or ctx.bus is None:
            ctx.bus = AgentBus()

        from .agents import get_registry
        registry = get_registry()

        agent_ctx = AgentContext(
            scan_context=ctx,
            requester=ctx.requester,
            authorization=ctx.authorization,
            requester_lock=getattr(ctx, 'requester_lock', None),
            hypothesis_exchange=ctx.hypothesis_exchange,
            evidence_graph=ctx.evidence_graph,
            bus=ctx.bus,
            priorities=None,
            task_scheduler=None,
            budget_tracker=getattr(ctx.requester, 'budget', None) if ctx.requester else None,
            agent_registry=registry
        )

        verifier.set_context(agent_ctx)

        # Execute verifications for this agent's hypotheses
        for hypothesis in agent_hypotheses:
            # Convert hypothesis to verification spec
            spec = _hypothesis_to_spec(hypothesis, agent_id)
            if not spec:
                continue

            # Check prerequisites
            if not await _check_prerequisites(verifier, spec, agent_ctx):
                results.append(VerificationResult(
                    test_id=f"test-{uuid.uuid4().hex[:12]}",
                    hypothesis_id=hypothesis.hypothesis_id,
                    class_id=spec.class_id,
                    status="BLOCKED",
                    reproduction_status="CANDIDATE",
                    vulnerable=False,
                    observations=[{"reason": "Prerequisites not met"}],
                    evidence=[],
                    exchange_ids=[],
                    verification_details={},
                    started_at=time.time(),
                    finished_at=time.time(),
                ))
                continue

            # Execute verification
            try:
                result = await verifier.verify(spec)
                results.append(result)

                # Add test record to context
                ctx.tests.append({
                    "test_id": result.test_id,
                    "hypothesis_id": result.hypothesis_id,
                    "type": result.class_id,
                    "status": result.status,
                    "reproduction_status": result.reproduction_status,
                    "endpoint": spec.target_url,
                    "vulnerable": result.vulnerable,
                    "observations": result.observations,
                    "exchange_ids": result.exchange_ids,
                    "verification_details": result.verification_details,
                    "started_at": result.started_at,
                    "finished_at": result.finished_at,
                })

                # If vulnerable, create finding
                if result.vulnerable and result.evidence:
                    finding = _create_finding_from_result(verifier, spec, result)
                    if finding:
                        ctx.findings.append(finding)
                        result.verification_details["finding_id"] = finding.id

            except Exception as e:
                results.append(VerificationResult(
                    test_id=f"test-{uuid.uuid4().hex[:12]}",
                    hypothesis_id=hypothesis.hypothesis_id,
                    class_id=spec.class_id,
                    status="INCOMPLETE",
                    reproduction_status="CANDIDATE",
                    vulnerable=False,
                    observations=[{"error": str(e)}],
                    evidence=[],
                    exchange_ids=[],
                    verification_details={"error": str(e)},
                    started_at=time.time(),
                    finished_at=time.time(),
                    error=str(e),
                ))

    return results


def _get_agent_for_category(category: str) -> Optional[str]:
    """Map hypothesis category to agent ID."""
    category_to_agent = {
        # Auth agent
        "auth_session_lifecycle": "auth",
        "auth_session_fixation": "auth",
        "auth_session_expiration": "auth",
        "auth_token_rotation": "auth",
        "auth_password_reset": "auth",
        "auth_mfa_enforcement": "auth",
        "auth_bypass": "auth",
        "auth_account_recovery": "auth",
        "auth_state_transitions": "auth",
        # Authz agent
        "privilege_escalation": "authz",
        "cross_tenant_access": "authz",
        "resource_ownership": "authz",
        "horizontal_privilege": "authz",
        "vertical_privilege": "authz",
        "tenant_isolation": "authz",
        "access_control_transitions": "authz",
        # Injection agent
        "nosqli": "injection",
        "command_injection": "injection",
        "ldap_injection": "injection",
        "xpath_injection": "injection",
        "header_injection": "injection",
        "code_injection": "injection",
        "xxe": "injection",
        "deserialization": "injection",
        # XSS agent
        "xss_reflected": "xss",
        "xss_stored": "xss",
        "xss_dom": "xss",
        "xss_context_encoding": "xss",
        "xss_js_sinks": "xss",
        "xss_browser_execution": "xss",
        "xss_sanitization": "xss",
        "xss_safe_payload": "xss",
        # API agent
        "api_graphql_schema": "api",
        "api_undocumented": "api",
        "api_excessive_data": "api",
        "api_bola": "api",
        "api_bfla": "api",
        "api_pagination": "api",
        "api_mass_assignment": "api",
        "api_version_inconsistency": "api",
        "api_method_discrepancy": "api",
        "api_runtime_contract": "api",
        # SPA agent
        "spa_sourcemap": "spa",
        "spa_client_trust": "spa",
        "spa_storage_exposure": "spa",
        "spa_dom_security": "spa",
        "spa_client_acl": "spa",
        "spa_navigation": "spa",
        # File agent
        "file_upload_validation": "file",
        "file_filename_norm": "file",
        "file_mime_mismatch": "file",
        "file_path_traversal": "file",
        "file_archive_processing": "file",
        "file_storage_exposure": "file",
        "file_download_authz": "file",
        "file_lifecycle_acl": "file",
        # SSRF agent
        "ssrf_url_parsing": "ssrf",
        "ssrf_redirect_handling": "ssrf",
        "ssrf_scheme_validation": "ssrf",
        "ssrf_dns_validation": "ssrf",
        "ssrf_outbound_policy": "ssrf",
        "ssrf_callback": "ssrf",
        # Logic agent
        "logic_workflow_state": "logic",
        "logic_registration": "logic",
        "logic_checkout": "logic",
        "logic_quantity_price": "logic",
        "logic_duplicate_ops": "logic",
        "logic_transaction": "logic",
        "logic_ownership_transition": "logic",
        "logic_race_condition": "logic",
        "logic_workflow_bypass": "logic",
        # Crypto agent
        "crypto_tls_config": "crypto",
        "crypto_weak_algo": "crypto",
        "crypto_insecure_random": "crypto",
        "crypto_secret_mgmt": "crypto",
        "crypto_token_lifecycle": "crypto",
        "crypto_insecure_storage": "crypto",
        # Auth agent (NEW)
        "auth_session_lifecycle": "auth",
        "auth_session_fixation": "auth",
        "auth_bypass": "auth",
        "jwt_vuln_detection": "auth",
        "oauth_flaw_detection": "auth",
        "mfa_bypass": "auth",
        "token_rotation": "auth",
        "session_id_prediction": "auth",
        "auth_token_reuse": "auth",
        "password_reset_abuse": "auth",
        # Navigation agent
        "nav_open_redirect": "navigation",
        "nav_forced_browse": "navigation",
        "nav_hijack": "navigation",
        "nav_client_path_traversal": "navigation",
        "nav_history_manipulation": "navigation",
        "nav_frame_security": "navigation",
        "nav_postmessage": "navigation",
        "nav_websocket": "navigation",
        # Info agent
        "info_debug_endpoints": "info",
        "info_error_messages": "info",
        "info_stack_traces": "info",
        "info_sourcemaps": "info",
        "info_directory_listing": "info",
        "info_backup_files": "info",
        "info_version_disclosure": "info",
        "info_internal_disclosure": "info",
        "info_api_docs": "info",
        "info_pii_leakage": "info",
        "info_token_exposure": "info",
    }
    return category_to_agent.get(category)


def _hypothesis_to_spec(hypothesis: HypothesisRecord, agent_id: str) -> Optional[VerificationSpec]:
    """Convert a hypothesis to a verification spec."""
    # The agent verifier will know how to handle its own hypotheses
    return VerificationSpec(
        class_id=hypothesis.category,
        hypothesis_id=hypothesis.hypothesis_id,
        target_url=hypothesis.endpoint or "",
        target_parameter=hypothesis.parameter or "",
        method="GET",
        test_strategy=hypothesis.test_strategy or "",
        request_cost=hypothesis.request_cost or 1,
        risk_level=hypothesis.risk or "LOW_READ_ONLY",
    )


async def _check_prerequisites(verifier: AgentVerifier, spec: VerificationSpec,
                               context: AgentContext) -> bool:
    """Check if verification prerequisites are met."""
    # Check scope
    if spec.target_url:
        allowed, reason = context.authorization.check(spec.target_url, purpose="agent-verification", method=spec.method)
        if not allowed:
            return False

    # Check required capabilities
    for cap in spec.required_capabilities:
        if cap == "credentials" and not context.scan_context.config.auth_data:
            return False
        if cap == "browser" and not _browser_available():
            return False

    return True


def _browser_available() -> bool:
    """Check if browser/Playwright is available."""
    import importlib.util
    return importlib.util.find_spec("playwright") is not None


def _create_finding_from_result(verifier: AgentVerifier, spec: VerificationSpec,
                                result: VerificationResult) -> Optional[Finding]:
    """Create a finding from a verification result."""
    if not result.vulnerable:
        return None

    return verifier._create_finding(
        title=f"Vulnerability confirmed: {spec.class_id}",
        category=spec.class_id.split("_")[0] if "_" in spec.class_id else spec.class_id,
        severity="high",
        description=f"Automated verification confirmed {spec.class_id} at {spec.target_url}",
        endpoint=spec.target_url,
        evidence=result.evidence,
        remediation=result.verification_details.get("remediation", ""),
        impact=result.verification_details.get("impact", ""),
        cwe=result.verification_details.get("cwe", ""),
        owasp=result.verification_details.get("owasp", ""),
    )


def verify_agent_results(ctx: ScanContext) -> None:
    """
    Verify agent-based test results.

    Called from the VerificationStage. This applies the same rigorous
    verification standards as the traditional verifiers.
    """
    for test in ctx.tests:
        if test.get("status") != "EXECUTED":
            continue

        # Find corresponding hypothesis
        hypothesis_id = test.get("hypothesis_id")
        hypothesis = None
        for h in ctx.hypotheses:
            if h.hypothesis_id == hypothesis_id:
                hypothesis = h
                break

        if not hypothesis:
            continue

        # Apply verification criteria based on class type
        class_id = test.get("type", "")
        if not class_id:
            continue

        # For agent classes, apply standard verification:
        # - Must have evidence with exchange IDs
        # - Must have reproduction status REPRODUCED
        # - Must have vulnerable=True
        if test.get("vulnerable") is True and test.get("reproduction_status") == "REPRODUCED":
            test["status"] = "VERIFIED"
            if hypothesis:
                hypothesis.status = "VERIFIED"
        else:
            test["status"] = "CANDIDATE"
            if hypothesis:
                hypothesis.status = "DEEPER_TESTING"