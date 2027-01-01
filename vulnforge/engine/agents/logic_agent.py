"""
Business Logic Intelligence Agent.

Covers:
- Workflow state-machine analysis
- Registration and recovery flows
- Checkout and payment invariants
- Quantity and price validation
- Duplicate operation handling
- Transaction consistency
- Ownership transitions
- Race-condition indicators
- Workflow bypass
"""
from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, List, Optional

from ...core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED, STATUS_CANDIDATE
)
from ..agents.base import SpecialistAgent, AgentContext, AgentResult, AgentPriority, agent_domain, agent_priority


@agent_domain("logic")
@agent_priority(AgentPriority.HIGH)
class LogicAgent(SpecialistAgent):
    """Business Logic intelligence specialist agent."""

    agent_id = "logic"
    agent_name = "Business Logic Intelligence"
    domain = "logic"
    priority = AgentPriority.HIGH
    supported_vulnerability_classes = [
        "logic_workflow_state",
        "logic_registration",
        "logic_checkout",
        "logic_quantity_price",
        "logic_duplicate_ops",
        "logic_transaction",
        "logic_ownership_transition",
        "logic_race_condition",
        "logic_workflow_bypass",
    ]

    async def execute(self, context: AgentContext) -> AgentResult:
        """Execute business logic intelligence checks."""
        results = AgentResult(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            status="RUNNING"
        )

        checks = [
            self._check_workflow_state(context),
            self._check_registration_recovery(context),
            self._check_checkout_payment(context),
            self._check_quantity_price(context),
            self._check_duplicate_operations(context),
            self._check_transaction_consistency(context),
            self._check_ownership_transitions(context),
            self._check_race_conditions(context),
            self._check_workflow_bypass(context),
        ]

        check_results = await asyncio.gather(*checks, return_exceptions=True)

        for i, result in enumerate(check_results):
            if isinstance(result, Exception):
                results.errors.append(f"Check {i} failed: {result}")
            elif result:
                results.findings.extend(result.get("findings", []))
                results.hypotheses_generated.extend(result.get("hypotheses", []))
                results.evidence_added.extend(result.get("evidence", []))
                results.tests_executed.extend(result.get("tests", []))
                results.coverage_areas.extend(result.get("coverage", []))

        results.status = "COMPLETED"
        return results

    # ============================================================
    # Workflow State-Machine Analysis
    # ============================================================

    async def _check_workflow_state(self, context: AgentContext) -> Dict[str, Any]:
        """Analyze workflow state machines."""
        findings = []
        hypotheses = []
        coverage = ["logic_workflow_state"]

        # Identify multi-step workflows
        workflow_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and
            any(kw in ep.url.lower() for kw in ("/checkout", "/order", "/signup", "/register", "/wizard", "/step", "/flow", "/process"))
        ]

        for ep in workflow_endpoints[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-logic-workflow-{ep.url.split('/')[-1]}",
                category="logic_workflow_state",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Multi-step workflow endpoint: {ep.url}",
                evidence=[ep.url],
                confidence=0.6,
                test_strategy="Map state transitions, test invalid transitions, skip steps, replay steps",
                request_cost=4,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Registration and Recovery Flows
    # ============================================================

    async def _check_registration_recovery(self, context: AgentContext) -> Dict[str, Any]:
        """Test registration and account recovery flows."""
        findings = []
        hypotheses = []
        coverage = ["logic_registration"]

        # Registration
        reg_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.method == "POST" and
            any(kw in ep.url.lower() for kw in ("/register", "/signup", "/create-account", "/join"))
        ]

        for ep in reg_endpoints[:3]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-logic-reg-{ep.url.split('/')[-1]}",
                category="logic_registration",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Registration endpoint: {ep.url}",
                evidence=[ep.url],
                confidence=0.6,
                test_strategy="Test duplicate registration, email verification bypass, weak passwords, auto-login",
                request_cost=4,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        # Recovery
        recovery_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and
            any(kw in ep.url.lower() for kw in ("/recover", "/reset", "/forgot", "/unlock"))
        ]

        for ep in recovery_endpoints[:3]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-logic-recovery-{ep.url.split('/')[-1]}",
                category="logic_registration",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Account recovery endpoint: {ep.url}",
                evidence=[ep.url],
                confidence=0.6,
                test_strategy="Test token predictability, reuse, expiration, user enumeration",
                request_cost=4,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Checkout and Payment Invariants
    # ============================================================

    async def _check_checkout_payment(self, context: AgentContext) -> Dict[str, Any]:
        """Test checkout and payment invariants."""
        findings = []
        hypotheses = []
        coverage = ["logic_checkout"]

        checkout_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and
            any(kw in ep.url.lower() for kw in ("/checkout", "/payment", "/pay", "/purchase", "/order", "/cart"))
        ]

        for ep in checkout_endpoints[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-logic-checkout-{ep.url.split('/')[-1]}",
                category="logic_checkout",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Checkout/payment endpoint: {ep.url}",
                evidence=[ep.url],
                confidence=0.7,
                test_strategy="Test price manipulation, quantity overflow, coupon abuse, payment bypass, order modification",
                request_cost=5,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Quantity and Price Validation
    # ============================================================

    async def _check_quantity_price(self, context: AgentContext) -> Dict[str, Any]:
        """Test quantity and price validation."""
        findings = []
        hypotheses = []
        coverage = ["logic_quantity_price"]

        price_params = [
            p for p in context.scan_context.parameters.values()
            if p.name.lower() in {"price", "amount", "total", "qty", "quantity", "discount", "coupon", "subtotal", "tax", "shipping"}
        ]

        for param in price_params[:10]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-logic-price-{param.endpoint_url.split('/')[-1]}-{param.name}",
                category="logic_quantity_price",
                status="ACTIVE",
                endpoint=param.endpoint_url,
                parameter=param.name,
                reason=f"Price/quantity parameter '{param.name}' may allow manipulation",
                evidence=[param.source],
                confidence=0.7,
                test_strategy="Test negative values, zero, overflow, precision, type confusion, coupon stacking",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Duplicate Operation Handling
    # ============================================================

    async def _check_duplicate_operations(self, context: AgentContext) -> Dict[str, Any]:
        """Test duplicate operation handling (idempotency)."""
        findings = []
        hypotheses = []
        coverage = ["logic_duplicate_ops"]

        mutating_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.method in ("POST", "PUT", "PATCH")
        ]

        for ep in mutating_endpoints[:10]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-logic-dup-{ep.url.split('/')[-1]}",
                category="logic_duplicate_ops",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Mutating endpoint {ep.method} {ep.url} - test idempotency",
                evidence=[ep.url],
                confidence=0.6,
                test_strategy="Send identical request twice; verify idempotency key handling, duplicate prevention",
                request_cost=2,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Transaction Consistency
    # ============================================================

    async def _check_transaction_consistency(self, context: AgentContext) -> Dict[str, Any]:
        """Test transaction consistency."""
        findings = []
        hypotheses = []
        coverage = ["logic_transaction"]

        hypothesis = HypothesisRecord(
            hypothesis_id="hyp-logic-transaction",
            category="logic_transaction",
            status="ACTIVE",
            endpoint="",
            reason="Test transaction atomicity and consistency",
            evidence=[],
            confidence=0.5,
            test_strategy="Test partial failure rollback, concurrent modification, isolation levels",
            request_cost=4,
            risk="LOW_READ_ONLY"
        )
        hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Ownership Transitions
    # ============================================================

    async def _check_ownership_transitions(self, context: AgentContext) -> Dict[str, Any]:
        """Test ownership transitions."""
        findings = []
        hypotheses = []
        coverage = ["logic_ownership_transition"]

        transfer_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.method in ("POST", "PUT", "PATCH") and
            any(kw in ep.url.lower() for kw in ("/transfer", "/assign", "/owner", "/share", "/delegate"))
        ]

        for ep in transfer_endpoints[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-logic-ownership-{ep.url.split('/')[-1]}",
                category="logic_ownership_transition",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Ownership transfer endpoint: {ep.url}",
                evidence=[ep.url],
                confidence=0.6,
                test_strategy="Test unauthorized transfer, self-transfer, circular transfer, permission validation",
                request_cost=4,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Race Conditions
    # ============================================================

    async def _check_race_conditions(self, context: AgentContext) -> Dict[str, Any]:
        """Test for race conditions."""
        findings = []
        hypotheses = []
        coverage = ["logic_race_condition"]

        # Endpoints likely to have race conditions
        race_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.method in ("POST", "PUT", "PATCH", "DELETE") and
            any(kw in ep.url.lower() for kw in ("/redeem", "/claim", "/coupon", "/voucher", "/gift", "/withdraw", "/transfer", "/vote", "/apply", "/checkout", "/purchase"))
        ]

        for ep in race_endpoints[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-logic-race-{ep.url.split('/')[-1]}",
                category="logic_race_condition",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"State-changing endpoint {ep.url} - test concurrent access",
                evidence=[ep.url],
                confidence=0.6,
                test_strategy="Concurrent requests (10+); verify atomicity, check for over-redemption, double-spending",
                request_cost=10,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Workflow Bypass
    # ============================================================

    async def _check_workflow_bypass(self, context: AgentContext) -> Dict[str, Any]:
        """Test workflow bypass vulnerabilities."""
        findings = []
        hypotheses = []
        coverage = ["logic_workflow_bypass"]

        workflow_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and
            any(kw in ep.url.lower() for kw in ("/step", "/stage", "/phase", "/wizard", "/flow", "/process", "/multi"))
        ]

        for ep in workflow_endpoints[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-logic-bypass-{ep.url.split('/')[-1]}",
                category="logic_workflow_bypass",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Multi-step workflow: {ep.url} - test step skipping, back-navigation, parameter tampering",
                evidence=[ep.url],
                confidence=0.6,
                test_strategy="Skip steps, go backwards, manipulate step parameters, test final submission without all steps",
                request_cost=4,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}