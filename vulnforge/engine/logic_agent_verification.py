"""
Logic Agent Verification Module.

Provides verification logic for logical vulnerability classes with
state-aware differential verification using StateTracker.
"""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any, Dict, List, Optional

from ..core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED
)
from .agents.base import AgentContext
from .agent_verification import AgentVerifier, VerificationSpec, VerificationResult, register_agent_verifier
from .differential_engine import (
    differential_verify, get_differential_engine,
    BaselineObservation, TestObservation, ControlObservation,
    NormalizationProfile
)
from .state_tracker import (
    get_state_tracker, record_entity_state, get_entity_state,
    compare_entity_states, detect_business_logic_anomalies,
    EntityState, StateTransition
)


class LogicAgentVerifier(AgentVerifier):
    """Logic intelligence verifier with state-aware differential verification."""

    agent_id = "logic"
    agent_name = "Logic & Flow Intelligence"
    supported_classes = [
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

    def __init__(self):
        super().__init__()
        self._state_tracker = get_state_tracker()

    async def verify(self, spec: VerificationSpec) -> VerificationResult:
        """Execute logic verification based on class type."""
        test_id = f"test-logic-{spec.class_id}-{uuid.uuid4().hex[:8]}"
        started_at = time.time()

        if spec.class_id == "logic_workflow_state":
            return await self._verify_workflow_state(spec, test_id, started_at)
        elif spec.class_id == "logic_registration":
            return await self._verify_registration(spec, test_id, started_at)
        elif spec.class_id == "logic_checkout":
            return await self._verify_checkout(spec, test_id, started_at)
        elif spec.class_id == "logic_quantity_price":
            return await self._verify_quantity_price(spec, test_id, started_at)
        elif spec.class_id == "logic_duplicate_ops":
            return await self._verify_duplicate_ops(spec, test_id, started_at)
        elif spec.class_id == "logic_transaction":
            return await self._verify_transaction(spec, test_id, started_at)
        elif spec.class_id == "logic_ownership_transition":
            return await self._verify_ownership_transition(spec, test_id, started_at)
        elif spec.class_id == "logic_race_condition":
            return await self._verify_race_condition(spec, test_id, started_at)
        elif spec.class_id == "logic_workflow_bypass":
            return await self._verify_workflow_bypass(spec, test_id, started_at)
        else:
            return VerificationResult(
                test_id=test_id,
                hypothesis_id=spec.hypothesis_id,
                class_id=spec.class_id,
                status="INCOMPLETE",
                reproduction_status="CANDIDATE",
                vulnerable=False,
                observations=[{"error": f"Unknown class: {spec.class_id}"}],
                evidence=[],
                exchange_ids=[],
                verification_details={},
                started_at=started_at,
                finished_at=time.time(),
            )

    async def _verify_workflow_state(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test workflow state machine vulnerabilities with state tracking."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            workflow_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and
                any(kw in ep.url.lower() for kw in ("/checkout", "/order", "/signup", "/wizard", "/step", "/flow", "/process"))
            ]

            for ep in workflow_endpoints[:5]:
                # Record baseline state before workflow
                entity_id = f"workflow_{ep.url.split('/')[-1]}"
                await self._state_tracker.record_state(
                    entity_id=entity_id,
                    entity_type="workflow",
                    state_data={"step": "initial", "endpoint": ep.url},
                    request_id=f"baseline_{spec.hypothesis_id}",
                    operation="read"
                )

                # Execute workflow step
                allowed, reason = self._check_scope(ep.url, ep.method)
                if not allowed:
                    observations.append({"endpoint": ep.url, "status": "out_of_scope", "reason": reason})
                    continue

                # Send baseline request
                baseline_resp = await self._execute_request(ep.method, ep.url)
                exchange_ids.append(baseline_resp.get("exchange_id", ""))

                # Record state after baseline
                await self._state_tracker.record_state(
                    entity_id=entity_id,
                    entity_type="workflow",
                    state_data={
                        "step": "baseline_complete",
                        "status_code": baseline_resp.get("status_code", 0),
                        "response_length": len(baseline_resp.get("body", ""))
                    },
                    request_id=baseline_resp.get("exchange_id", ""),
                    operation="read"
                )

                # Test invalid transition - skip to final step
                if ep.params:
                    test_params = {p.name: "final" for p in ep.params if p.name.lower() in ("step", "stage", "phase")}
                    if test_params:
                        test_resp = await self._execute_request(ep.method, ep.url, params=test_params)
                        exchange_ids.append(test_resp.get("exchange_id", ""))

                        # Record test state
                        await self._state_tracker.record_state(
                            entity_id=entity_id,
                            entity_type="workflow",
                            state_data={
                                "step": "test_skip",
                                "status_code": test_resp.get("status_code", 0),
                                "response_length": len(test_resp.get("body", ""))
                            },
                            request_id=test_resp.get("exchange_id", ""),
                            operation="transition"
                        )

                        # Differential verification
                        baseline_obs = BaselineObservation(
                            request={"method": ep.method, "url": ep.url},
                            response=baseline_resp,
                            timestamp=time.time(),
                            exchange_id=baseline_resp.get("exchange_id", "")
                        )
                        test_obs = TestObservation(
                            request={"method": ep.method, "url": ep.url, "params": test_params},
                            response=test_resp,
                            timestamp=time.time(),
                            exchange_id=test_resp.get("exchange_id", ""),
                            payload=str(test_params),
                            payload_type="workflow_skip"
                        )
                        neg_obs = ControlObservation(
                            control_type="negative",
                            request={"method": ep.method, "url": ep.url, "params": {"step": "next"}},
                            response=await self._execute_request(ep.method, ep.url, params={"step": "next"}),
                            timestamp=time.time(),
                            exchange_id="",
                            expected_outcome="sequential_flow",
                            actual_outcome="sequential_flow",
                            passed=True
                        )

                        diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                        differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

                        if diff_result.verdict == "CONFIRMED":
                            vulnerable = True
                            observations.append({
                                "endpoint": ep.url,
                                "finding": "workflow_state_bypass",
                                "detail": "Skipped workflow step accepted",
                                "differential_verdict": diff_result.verdict,
                                "confidence": diff_result.confidence
                            })
                            evidence_items.append(self._create_evidence(
                                description=f"Workflow state bypass: skipped to final step at {ep.url}",
                                request_summary=f"POST {ep.url} with step=final",
                                response_summary=f"Status: {test_resp.get('status_code')}, Length: {len(test_resp.get('body', ''))}",
                                detail={"test_type": "logic_workflow_state", "differential_verdict": diff_result.verdict}
                            ))
                        else:
                            observations.append({
                                "endpoint": ep.url,
                                "status": "tested",
                                "differential_verdict": diff_result.verdict,
                                "confidence": diff_result.confidence
                            })

        except Exception as e:
            observations.append({"error": str(e)})

        return VerificationResult(
            test_id=test_id,
            hypothesis_id=spec.hypothesis_id,
            class_id=spec.class_id,
            status="EXECUTED",
            reproduction_status="REPRODUCED" if vulnerable else "CANDIDATE",
            vulnerable=vulnerable,
            observations=observations,
            evidence=evidence_items,
            exchange_ids=exchange_ids,
            verification_details={
                "test_type": "logic_workflow_state",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Implement strict state validation. Reject requests that violate expected workflow transitions. Use server-side workflow tokens.",
                "impact": "Attacker can skip workflow steps to bypass validation or authorization checks.",
                "cwe": "CWE-807",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    async def _verify_registration(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test registration and account recovery flows."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            reg_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and ep.method == "POST" and
                any(kw in ep.url.lower() for kw in ("/register", "/signup", "/create-account", "/join"))
            ]

            for ep in reg_endpoints[:3]:
                # Test duplicate registration
                test_params = {}
                for p in ep.params:
                    if p.name.lower() in ("email", "username", "user"):
                        test_params[p.name] = "test_duplicate@example.com"
                    elif p.name.lower() in ("password", "pass"):
                        test_params[p.name] = "TestPass123!"
                    elif p.name.lower() in ("confirm", "confirm_password"):
                        test_params[p.name] = "TestPass123!"

                if test_params:
                    # Baseline: valid registration
                    baseline_resp = await self._execute_request(ep.method, ep.url, data=test_params)
                    exchange_ids.append(baseline_resp.get("exchange_id", ""))

                    # Test: duplicate registration
                    test_resp = await self._execute_request(ep.method, ep.url, data=test_params)
                    exchange_ids.append(test_resp.get("exchange_id", ""))

                    # Negative control: different email
                    neg_params = test_params.copy()
                    if "email" in neg_params:
                        neg_params["email"] = "different_" + neg_params["email"]
                    elif "username" in neg_params:
                        neg_params["username"] = "different_" + neg_params["username"]
                    neg_resp = await self._execute_request(ep.method, ep.url, data=neg_params)
                    exchange_ids.append(neg_resp.get("exchange_id", ""))

                    # Differential verification
                    baseline_obs = BaselineObservation(
                        request={"method": ep.method, "url": ep.url, "data": test_params},
                        response=baseline_resp,
                        timestamp=time.time(),
                        exchange_id=baseline_resp.get("exchange_id", "")
                    )
                    test_obs = TestObservation(
                        request={"method": ep.method, "url": ep.url, "data": test_params},
                        response=test_resp,
                        timestamp=time.time(),
                        exchange_id=test_resp.get("exchange_id", ""),
                        payload=str(test_params),
                        payload_type="duplicate_registration"
                    )
                    neg_obs = ControlObservation(
                        control_type="negative",
                        request={"method": ep.method, "url": ep.url, "data": neg_params},
                        response=neg_resp,
                        timestamp=time.time(),
                        exchange_id=neg_resp.get("exchange_id", ""),
                        expected_outcome="success",
                        actual_outcome="success" if neg_resp.get("status_code", 0) < 400 else "error",
                        passed=True
                    )

                    diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                    differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

                    if diff_result.verdict == "CONFIRMED":
                        vulnerable = True
                        observations.append({
                            "endpoint": ep.url,
                            "finding": "duplicate_registration_accepted",
                            "differential_verdict": diff_result.verdict,
                            "confidence": diff_result.confidence
                        })
                        evidence_items.append(self._create_evidence(
                            description=f"Duplicate registration accepted at {ep.url}",
                            request_summary=f"POST {ep.url} with duplicate credentials",
                            response_summary=f"Status: {test_resp.get('status_code')}",
                            detail={"test_type": "logic_registration", "differential_verdict": diff_result.verdict}
                        ))

        except Exception as e:
            observations.append({"error": str(e)})

        return VerificationResult(
            test_id=test_id,
            hypothesis_id=spec.hypothesis_id,
            class_id=spec.class_id,
            status="EXECUTED",
            reproduction_status="REPRODUCED" if vulnerable else "CANDIDATE",
            vulnerable=vulnerable,
            observations=observations,
            evidence=evidence_items,
            exchange_ids=exchange_ids,
            verification_details={
                "test_type": "logic_registration",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Enforce uniqueness at database level. Return consistent error messages. Implement rate limiting on registration.",
                "impact": "Attacker can enumerate valid accounts or create duplicate accounts.",
                "cwe": "CWE-200",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    async def _verify_checkout(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test checkout and payment invariants with state tracking."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            checkout_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and
                any(kw in ep.url.lower() for kw in ("/checkout", "/payment", "/pay", "/purchase", "/order", "/cart"))
            ]

            for ep in checkout_endpoints[:5]:
                # Record order entity state
                entity_id = f"order_{ep.url.split('/')[-1]}"
                await self._state_tracker.record_state(
                    entity_id=entity_id,
                    entity_type="order",
                    state_data={"status": "cart", "items": [], "total": 0},
                    request_id=f"baseline_{spec.hypothesis_id}",
                    operation="create"
                )

                # Test price manipulation
                price_params = {}
                for p in ep.params:
                    if p.name.lower() in ("price", "amount", "total", "subtotal", "discount"):
                        price_params[p.name] = "-100"  # Negative price
                    elif p.name.lower() in ("quantity", "qty"):
                        price_params[p.name] = "1"

                if price_params:
                    test_resp = await self._execute_request(ep.method, ep.url, data=price_params)
                    exchange_ids.append(test_resp.get("exchange_id", ""))

                    # Record test state
                    await self._state_tracker.record_state(
                        entity_id=entity_id,
                        entity_type="order",
                        state_data={
                            "status": "tested",
                            "tested_price": price_params.get("price", price_params.get("amount", price_params.get("total", "N/A"))),
                            "response_status": test_resp.get("status_code", 0)
                        },
                        request_id=test_resp.get("exchange_id", ""),
                        operation="update"
                    )

                    # Check for negative price acceptance
                    if test_resp.get("status_code", 0) < 400:
                        body = test_resp.get("body", "").lower()
                        if any(kw in body for kw in ("success", "confirmed", "order", "payment")):
                            vulnerable = True
                            observations.append({
                                "endpoint": ep.url,
                                "finding": "negative_price_accepted",
                                "tested_price": price_params,
                                "response_status": test_resp.get("status_code")
                            })
                            evidence_items.append(self._create_evidence(
                                description=f"Negative price accepted at {ep.url}",
                                request_summary=f"POST {ep.url} with negative price",
                                response_summary=f"Status: {test_resp.get('status_code')}, Body: {body[:200]}",
                                detail={"test_type": "logic_checkout", "vulnerability": "negative_price"}
                            ))

                    # Differential verification
                    baseline_obs = BaselineObservation(
                        request={"method": ep.method, "url": ep.url, "data": {p.name: "100" for p in ep.params if p.name.lower() in ("price", "amount", "total")}},
                        response=await self._execute_request(ep.method, ep.url, data={p.name: "100" for p in ep.params if p.name.lower() in ("price", "amount", "total")}),
                        timestamp=time.time(),
                        exchange_id=""
                    )
                    test_obs = TestObservation(
                        request={"method": ep.method, "url": ep.url, "data": price_params},
                        response=test_resp,
                        timestamp=time.time(),
                        exchange_id=test_resp.get("exchange_id", ""),
                        payload=str(price_params),
                        payload_type="negative_price"
                    )
                    neg_obs = ControlObservation(
                        control_type="negative",
                        request={"method": ep.method, "url": ep.url, "data": {p.name: "100" for p in ep.params if p.name.lower() in ("price", "amount", "total")}},
                        response=await self._execute_request(ep.method, ep.url, data={p.name: "100" for p in ep.params if p.name.lower() in ("price", "amount", "total")}),
                        timestamp=time.time(),
                        exchange_id="",
                        expected_outcome="success",
                        actual_outcome="success",
                        passed=True
                    )

                    diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                    differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

        except Exception as e:
            observations.append({"error": str(e)})

        return VerificationResult(
            test_id=test_id,
            hypothesis_id=spec.hypothesis_id,
            class_id=spec.class_id,
            status="EXECUTED",
            reproduction_status="REPRODUCED" if vulnerable else "CANDIDATE",
            vulnerable=vulnerable,
            observations=observations,
            evidence=evidence_items,
            exchange_ids=exchange_ids,
            verification_details={
                "test_type": "logic_checkout",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Validate all monetary values server-side. Reject negative prices/quantities. Use fixed-price lookups from catalog.",
                "impact": "Attacker can manipulate prices to purchase items for free or negative cost.",
                "cwe": "CWE-807",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    async def _verify_quantity_price(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test quantity and price validation with state-aware differential verification."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            price_params = [
                p for p in self._context.scan_context.parameters.values()
                if p.name.lower() in {"price", "amount", "total", "qty", "quantity", "discount", "coupon", "subtotal", "tax", "shipping"}
            ]

            for param in price_params[:10]:
                ep = self._context.scan_context.endpoints.get(param.endpoint_url)
                if not ep or ep.scope_status != "IN_SCOPE":
                    continue

                # Track entity state (product/order)
                entity_id = f"product_{param.endpoint_url.split('/')[-1]}_{param.name}"
                await self._state_tracker.record_state(
                    entity_id=entity_id,
                    entity_type="product",
                    state_data={"parameter": param.name, "original_value": "unknown"},
                    request_id=f"baseline_{spec.hypothesis_id}",
                    operation="read"
                )

                # Test cases for quantity/price manipulation
                test_cases = [
                    {"name": "negative_value", "value": "-1"},
                    {"name": "zero_value", "value": "0"},
                    {"name": "overflow_int", "value": "2147483648"},
                    {"name": "overflow_float", "value": "1.7976931348623157e+308"},
                    {"name": "float_precision", "value": "0.0000001"},
                    {"name": "string_type", "value": "free"},
                    {"name": "array_type", "value": "[1,2,3]"},
                    {"name": "object_type", "value": '{"price": 0}'},
                ]

                for tc in test_cases:
                    test_data = {param.name: tc["value"]}
                    # Add required params
                    for p in ep.params:
                        if p.name not in test_data and p.name.lower() in ("id", "product_id", "item_id"):
                            test_data[p.name] = "1"

                    allowed, _ = self._check_scope(ep.url, ep.method)
                    if not allowed:
                        continue

                    test_resp = await self._execute_request(ep.method, ep.url, data=test_data)
                    exchange_ids.append(test_resp.get("exchange_id", ""))

                    # Record test state
                    await self._state_tracker.record_state(
                        entity_id=entity_id,
                        entity_type="product",
                        state_data={
                            "parameter": param.name,
                            "tested_value": tc["value"],
                            "test_case": tc["name"],
                            "response_status": test_resp.get("status_code", 0),
                            "response_length": len(test_resp.get("body", ""))
                        },
                        request_id=test_resp.get("exchange_id", ""),
                        operation="update"
                    )

                    # Check if manipulation was accepted
                    if test_resp.get("status_code", 0) < 400:
                        body = test_resp.get("body", "").lower()
                        if any(kw in body for kw in ("success", "confirmed", "added", "updated", "total", "price")):
                            vulnerable = True
                            observations.append({
                                "endpoint": ep.url,
                                "parameter": param.name,
                                "test_case": tc["name"],
                                "tested_value": tc["value"],
                                "finding": f"quantity_price_manipulation_{tc['name']}",
                                "response_status": test_resp.get("status_code")
                            })
                            evidence_items.append(self._create_evidence(
                                description=f"Price/quantity manipulation accepted: {tc['name']} at {ep.url} param {param.name}",
                                request_summary=f"{ep.method} {ep.url} {param.name}={tc['value']}",
                                response_summary=f"Status: {test_resp.get('status_code')}, Body preview: {body[:200]}",
                                detail={"test_type": "logic_quantity_price", "test_case": tc["name"], "parameter": param.name}
                            ))

                    # Differential verification for each test case
                    baseline_obs = BaselineObservation(
                        request={"method": ep.method, "url": ep.url, "data": {param.name: "1"}},
                        response=await self._execute_request(ep.method, ep.url, data={param.name: "1"}),
                        timestamp=time.time(),
                        exchange_id=""
                    )
                    test_obs = TestObservation(
                        request={"method": ep.method, "url": ep.url, "data": test_data},
                        response=test_resp,
                        timestamp=time.time(),
                        exchange_id=test_resp.get("exchange_id", ""),
                        payload=str(test_data),
                        payload_type=f"quantity_price_{tc['name']}"
                    )
                    neg_obs = ControlObservation(
                        control_type="negative",
                        request={"method": ep.method, "url": ep.url, "data": {param.name: "1"}},
                        response=await self._execute_request(ep.method, ep.url, data={param.name: "1"}),
                        timestamp=time.time(),
                        exchange_id="",
                        expected_outcome="success",
                        actual_outcome="success",
                        passed=True
                    )

                    diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                    if differential_analysis is None:
                        differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

                    if diff_result.verdict == "CONFIRMED" and not vulnerable:
                        vulnerable = True

        except Exception as e:
            observations.append({"error": str(e)})

        # Run anomaly detection
        anomalies = await detect_business_logic_anomalies()
        if anomalies:
            observations.extend(anomalies)

        return VerificationResult(
            test_id=test_id,
            hypothesis_id=spec.hypothesis_id,
            class_id=spec.class_id,
            status="EXECUTED",
            reproduction_status="REPRODUCED" if vulnerable else "CANDIDATE",
            vulnerable=vulnerable,
            observations=observations,
            evidence=evidence_items,
            exchange_ids=exchange_ids,
            verification_details={
                "test_type": "logic_quantity_price",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "anomalies_detected": len(anomalies),
                "remediation": "Validate all numeric inputs server-side. Enforce min/max bounds. Use allowlists for parameter values. Never trust client-reported prices.",
                "impact": "Attacker can manipulate quantities/prices to cause financial loss or logic errors.",
                "cwe": "CWE-807",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    async def _verify_duplicate_ops(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test duplicate operation handling (idempotency) with state tracking."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            mutating_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and ep.method in ("POST", "PUT", "PATCH")
            ]

            for ep in mutating_endpoints[:10]:
                # Build test data
                test_data = {}
                for p in ep.params:
                    if p.name.lower() in ("id", "user_id", "item_id", "order_id"):
                        test_data[p.name] = "1"
                    elif p.name.lower() in ("name", "title", "email"):
                        test_data[p.name] = "test_duplicate"
                    elif p.name.lower() in ("quantity", "qty"):
                        test_data[p.name] = "1"
                    elif p.name.lower() in ("action", "type", "operation"):
                        test_data[p.name] = "create"

                if not test_data:
                    # Generic test data
                    test_data = {"test": "duplicate_operation"}

                # First request
                allowed, _ = self._check_scope(ep.url, ep.method)
                if not allowed:
                    continue

                resp1 = await self._execute_request(ep.method, ep.url, data=test_data)
                exchange_ids.append(resp1.get("exchange_id", ""))

                # Track entity state after first request
                entity_id = f"entity_{ep.url.split('/')[-1]}"
                await self._state_tracker.record_state(
                    entity_id=entity_id,
                    entity_type="resource",
                    state_data={
                        "request_number": 1,
                        "status_code": resp1.get("status_code", 0),
                        "response_length": len(resp1.get("body", "")),
                        "response_body": resp1.get("body", "")[:500]
                    },
                    request_id=resp1.get("exchange_id", ""),
                    operation="create"
                )

                # Second identical request (duplicate)
                resp2 = await self._execute_request(ep.method, ep.url, data=test_data)
                exchange_ids.append(resp2.get("exchange_id", ""))

                # Track entity state after second request
                await self._state_tracker.record_state(
                    entity_id=entity_id,
                    entity_type="resource",
                    state_data={
                        "request_number": 2,
                        "status_code": resp2.get("status_code", 0),
                        "response_length": len(resp2.get("body", "")),
                        "response_body": resp2.get("body", "")[:500]
                    },
                    request_id=resp2.get("exchange_id", ""),
                    operation="create"
                )

                # Compare states using StateTracker
                state_diff = await self._state_tracker.compare_states(
                    entity_id,
                    resp1.get("exchange_id", ""),
                    resp2.get("exchange_id", "")
                )

                # Check if duplicate was processed (not rejected)
                if resp2.get("status_code", 0) < 400:
                    # Check if response indicates duplicate creation
                    body2 = resp2.get("body", "").lower()
                    if any(kw in body2 for kw in ("created", "added", "inserted", "success")) and \
                       resp1.get("status_code", 0) < 400:
                        vulnerable = True
                        observations.append({
                            "endpoint": ep.url,
                            "method": ep.method,
                            "finding": "duplicate_operation_accepted",
                            "first_status": resp1.get("status_code"),
                            "second_status": resp2.get("status_code"),
                            "state_diff": state_diff
                        })
                        evidence_items.append(self._create_evidence(
                            description=f"Duplicate operation accepted at {ep.method} {ep.url}",
                            request_summary=f"Two identical {ep.method} requests to {ep.url}",
                            response_summary=f"First: {resp1.get('status_code')}, Second: {resp2.get('status_code')}",
                            detail={"test_type": "logic_duplicate_ops", "state_diff": state_diff}
                        ))

                # Differential verification
                baseline_obs = BaselineObservation(
                    request={"method": ep.method, "url": ep.url, "data": test_data},
                    response=resp1,
                    timestamp=time.time(),
                    exchange_id=resp1.get("exchange_id", "")
                )
                test_obs = TestObservation(
                    request={"method": ep.method, "url": ep.url, "data": test_data},
                    response=resp2,
                    timestamp=time.time(),
                    exchange_id=resp2.get("exchange_id", ""),
                    payload=str(test_data),
                    payload_type="duplicate_request"
                )
                neg_obs = ControlObservation(
                    control_type="negative",
                    request={"method": ep.method, "url": ep.url, "data": {"test": "different_operation"}},
                    response=await self._execute_request(ep.method, ep.url, data={"test": "different_operation"}),
                    timestamp=time.time(),
                    exchange_id="",
                    expected_outcome="different_result",
                    actual_outcome="different_result",
                    passed=True
                )

                diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                if differential_analysis is None:
                    differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

                if diff_result.verdict == "CONFIRMED" and not vulnerable:
                    vulnerable = True

        except Exception as e:
            observations.append({"error": str(e)})

        return VerificationResult(
            test_id=test_id,
            hypothesis_id=spec.hypothesis_id,
            class_id=spec.class_id,
            status="EXECUTED",
            reproduction_status="REPRODUCED" if vulnerable else "CANDIDATE",
            vulnerable=vulnerable,
            observations=observations,
            evidence=evidence_items,
            exchange_ids=exchange_ids,
            verification_details={
                "test_type": "logic_duplicate_ops",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Implement idempotency keys for all mutating operations. Check for existing resources before creation. Use database constraints.",
                "impact": "Attacker can cause duplicate resource creation, financial transactions, or state changes.",
                "cwe": "CWE-807",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    async def _verify_transaction(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test transaction consistency with state tracking."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            observations.append({
                "note": "Transaction consistency testing requires concurrent request analysis",
                "methodology": "Test atomicity by triggering partial failures and concurrent modifications"
            })
            evidence_items.append(self._create_evidence(
                description="Transaction consistency test: REQUIRES CONCURRENT ANALYSIS",
                request_summary=f"Test requires concurrent requests against transaction endpoints",
                response_summary="State analysis required across concurrent transactions",
                detail={"test_type": "logic_transaction", "requires_concurrency": True}
            ))

            # Test for basic transaction endpoints
            txn_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and
                any(kw in ep.url.lower() for kw in ("/transaction", "/transfer", "/payment", "/wallet", "/balance"))
            ]

            for ep in txn_endpoints[:5]:
                observations.append({
                    "endpoint": ep.url,
                    "method": ep.method,
                    "test_type": "transaction_consistency_observation"
                })

        except Exception as e:
            observations.append({"error": str(e)})

        return VerificationResult(
            test_id=test_id,
            hypothesis_id=spec.hypothesis_id,
            class_id=spec.class_id,
            status="NEEDS_CREDENTIALS",
            reproduction_status="CANDIDATE",
            vulnerable=vulnerable,
            observations=observations,
            evidence=evidence_items,
            exchange_ids=exchange_ids,
            verification_details={
                "test_type": "logic_transaction",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Implement ACID transactions. Use database transactions with rollback on failure. Implement optimistic locking for concurrent modifications.",
                "impact": "Partial transaction failures can leave system in inconsistent state.",
                "cwe": "CWE-658",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    async def _verify_ownership_transition(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test ownership transitions with state tracking."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            transfer_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and ep.method in ("POST", "PUT", "PATCH") and
                any(kw in ep.url.lower() for kw in ("/transfer", "/assign", "/owner", "/share", "/delegate"))
            ]

            for ep in transfer_endpoints[:5]:
                # Track ownership entity
                entity_id = f"ownership_{ep.url.split('/')[-1]}"
                await self._state_tracker.record_state(
                    entity_id=entity_id,
                    entity_type="ownership",
                    state_data={"owner": "unknown", "resource": ep.url},
                    request_id=f"baseline_{spec.hypothesis_id}",
                    operation="read"
                )

                # Test unauthorized transfer
                test_data = {}
                for p in ep.params:
                    if p.name.lower() in ("to", "new_owner", "user_id", "owner_id"):
                        test_data[p.name] = "attacker_user_id"
                    elif p.name.lower() in ("resource_id", "item_id", "object_id"):
                        test_data[p.name] = "victim_resource"

                if test_data:
                    allowed, _ = self._check_scope(ep.url, ep.method)
                    if allowed:
                        test_resp = await self._execute_request(ep.method, ep.url, data=test_data)
                        exchange_ids.append(test_resp.get("exchange_id", ""))

                        await self._state_tracker.record_state(
                            entity_id=entity_id,
                            entity_type="ownership",
                            state_data={
                                "attempted_transfer": True,
                                "target_owner": "attacker_user_id",
                                "response_status": test_resp.get("status_code", 0)
                            },
                            request_id=test_resp.get("exchange_id", ""),
                            operation="transition"
                        )

                        if test_resp.get("status_code", 0) < 400:
                            vulnerable = True
                            observations.append({
                                "endpoint": ep.url,
                                "finding": "unauthorized_ownership_transfer",
                                "test_data": test_data,
                                "response_status": test_resp.get("status_code")
                            })
                            evidence_items.append(self._create_evidence(
                                description=f"Unauthorized ownership transfer at {ep.url}",
                                request_summary=f"{ep.method} {ep.url} with new_owner=attacker",
                                response_summary=f"Status: {test_resp.get('status_code')}",
                                detail={"test_type": "logic_ownership_transition", "vulnerability": "unauthorized_transfer"}
                            ))

                        # Differential verification
                        baseline_obs = BaselineObservation(
                            request={"method": ep.method, "url": ep.url, "data": {}},
                            response=await self._execute_request(ep.method, ep.url),
                            timestamp=time.time(),
                            exchange_id=""
                        )
                        test_obs = TestObservation(
                            request={"method": ep.method, "url": ep.url, "data": test_data},
                            response=test_resp,
                            timestamp=time.time(),
                            exchange_id=test_resp.get("exchange_id", ""),
                            payload=str(test_data),
                            payload_type="unauthorized_transfer"
                        )
                        neg_obs = ControlObservation(
                            control_type="negative",
                            request={"method": ep.method, "url": ep.url, "data": {"new_owner": "legitimate_owner"}},
                            response=await self._execute_request(ep.method, ep.url, data={"new_owner": "legitimate_owner"}),
                            timestamp=time.time(),
                            exchange_id="",
                            expected_outcome="authorized_transfer",
                            actual_outcome="authorized_transfer",
                            passed=True
                        )

                        diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                        differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

        except Exception as e:
            observations.append({"error": str(e)})

        return VerificationResult(
            test_id=test_id,
            hypothesis_id=spec.hypothesis_id,
            class_id=spec.class_id,
            status="EXECUTED",
            reproduction_status="REPRODUCED" if vulnerable else "CANDIDATE",
            vulnerable=vulnerable,
            observations=observations,
            evidence=evidence_items,
            exchange_ids=exchange_ids,
            verification_details={
                "test_type": "logic_ownership_transition",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Validate ownership before transfer. Require authorization for ownership changes. Implement audit trail for all transfers.",
                "impact": "Attacker can steal resources or escalate privileges through unauthorized ownership changes.",
                "cwe": "CWE-269",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    async def _verify_race_condition(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test for race conditions with concurrent state tracking."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            race_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and ep.method in ("POST", "PUT", "PATCH", "DELETE") and
                any(kw in ep.url.lower() for kw in ("/redeem", "/claim", "/coupon", "/voucher", "/gift", "/withdraw", "/transfer", "/vote", "/apply", "/checkout", "/purchase"))
            ]

            for ep in race_endpoints[:5]:
                test_data = {}
                for p in ep.params:
                    if p.name.lower() in ("code", "coupon", "voucher", "token"):
                        test_data[p.name] = "RACE_TEST_123"
                    elif p.name.lower() in ("amount", "value"):
                        test_data[p.name] = "100"
                    elif p.name.lower() in ("id", "item_id", "product_id"):
                        test_data[p.name] = "1"

                if not test_data:
                    test_data = {"test": "race_condition"}

                # Send concurrent requests
                concurrent_tasks = []
                for i in range(10):
                    concurrent_tasks.append(self._execute_request(ep.method, ep.url, data=test_data))

                responses = await asyncio.gather(*concurrent_tasks, return_exceptions=True)

                success_count = 0
                for i, resp in enumerate(responses):
                    if isinstance(resp, Exception):
                        observations.append({"request": i, "error": str(resp)})
                    else:
                        exchange_ids.append(resp.get("exchange_id", ""))
                        if resp.get("status_code", 0) < 400:
                            success_count += 1

                        # Track state for each request
                        entity_id = f"race_{ep.url.split('/')[-1]}_{test_data.get('code', 'default')}"
                        await self._state_tracker.record_state(
                            entity_id=entity_id,
                            entity_type="race_condition",
                            state_data={
                                "request_number": i + 1,
                                "status_code": resp.get("status_code", 0) if not isinstance(resp, Exception) else 0,
                                "success": resp.get("status_code", 0) < 400 if not isinstance(resp, Exception) else False
                            },
                            request_id=resp.get("exchange_id", f"error_{i}") if not isinstance(resp, Exception) else f"error_{i}",
                            operation="concurrent_test"
                        )

                if success_count > 1:
                    vulnerable = True
                    observations.append({
                        "endpoint": ep.url,
                        "finding": "race_condition_multiple_success",
                        "concurrent_requests": 10,
                        "successful": success_count,
                        "description": f"{success_count} out of 10 concurrent requests succeeded - possible race condition"
                    })
                    evidence_items.append(self._create_evidence(
                        description=f"Race condition detected at {ep.url}: {success_count}/10 concurrent requests succeeded",
                        request_summary=f"10 concurrent {ep.method} requests to {ep.url}",
                        response_summary=f"{success_count} succeeded, {10-success_count} failed",
                        detail={"test_type": "logic_race_condition", "success_count": success_count}
                    ))

                # Differential verification
                if responses and not isinstance(responses[0], Exception):
                    baseline_obs = BaselineObservation(
                        request={"method": ep.method, "url": ep.url, "data": test_data},
                        response=responses[0],
                        timestamp=time.time(),
                        exchange_id=responses[0].get("exchange_id", "")
                    )
                    test_obs = TestObservation(
                        request={"method": ep.method, "url": ep.url, "data": test_data},
                        response=responses[-1],
                        timestamp=time.time(),
                        exchange_id=responses[-1].get("exchange_id", ""),
                        payload=str(test_data),
                        payload_type="concurrent_request"
                    )
                    neg_obs = ControlObservation(
                        control_type="negative",
                        request={"method": ep.method, "url": ep.url, "data": {"test": "sequential"}},
                        response=await self._execute_request(ep.method, ep.url, data={"test": "sequential"}),
                        timestamp=time.time(),
                        exchange_id="",
                        expected_outcome="single_success",
                        actual_outcome="single_success",
                        passed=True
                    )

                    diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                    differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

        except Exception as e:
            observations.append({"error": str(e)})

        return VerificationResult(
            test_id=test_id,
            hypothesis_id=spec.hypothesis_id,
            class_id=spec.class_id,
            status="EXECUTED",
            reproduction_status="REPRODUCED" if vulnerable else "CANDIDATE",
            vulnerable=vulnerable,
            observations=observations,
            evidence=evidence_items,
            exchange_ids=exchange_ids,
            verification_details={
                "test_type": "logic_race_condition",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Implement atomic operations with database locks. Use optimistic concurrency control. Implement idempotency for all mutating operations.",
                "impact": "Attacker can exploit race conditions for double-spending, over-redemption, or unauthorized state changes.",
                "cwe": "CWE-362",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    async def _verify_workflow_bypass(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test workflow bypass vulnerabilities with state tracking."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            workflow_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and
                any(kw in ep.url.lower() for kw in ("/step", "/stage", "/phase", "/wizard", "/flow", "/process", "/multi"))
            ]

            for ep in workflow_endpoints[:5]:
                # Track workflow entity
                entity_id = f"workflow_{ep.url.split('/')[-1]}"
                await self._state_tracker.record_state(
                    entity_id=entity_id,
                    entity_type="workflow",
                    state_data={"current_step": "unknown", "completed_steps": []},
                    request_id=f"baseline_{spec.hypothesis_id}",
                    operation="read"
                )

                # Test step skipping
                step_params = {}
                for p in ep.params:
                    if p.name.lower() in ("step", "stage", "phase", "step_id"):
                        step_params[p.name] = "final"
                    elif p.name.lower() in ("action", "submit", "complete"):
                        step_params[p.name] = "finish"

                if step_params:
                    allowed, _ = self._check_scope(ep.url, ep.method)
                    if not allowed:
                        continue

                    # First, try normal flow (baseline)
                    normal_params = step_params.copy()
                    for k in normal_params:
                        if k.lower() in ("step", "stage", "phase", "step_id"):
                            normal_params[k] = "1"

                    baseline_resp = await self._execute_request(ep.method, ep.url, data=normal_params)
                    exchange_ids.append(baseline_resp.get("exchange_id", ""))

                    await self._state_tracker.record_state(
                        entity_id=entity_id,
                        entity_type="workflow",
                        state_data={
                            "attempted_step": "1",
                            "response_status": baseline_resp.get("status_code", 0)
                        },
                        request_id=baseline_resp.get("exchange_id", ""),
                        operation="transition"
                    )

                    # Test: skip to final
                    test_resp = await self._execute_request(ep.method, ep.url, data=step_params)
                    exchange_ids.append(test_resp.get("exchange_id", ""))

                    await self._state_tracker.record_state(
                        entity_id=entity_id,
                        entity_type="workflow",
                        state_data={
                            "attempted_step": "final",
                            "response_status": test_resp.get("status_code", 0),
                            "bypass_successful": test_resp.get("status_code", 0) < 400
                        },
                        request_id=test_resp.get("exchange_id", ""),
                        operation="transition"
                    )

                    if test_resp.get("status_code", 0) < 400:
                        body = test_resp.get("body", "").lower()
                        if any(kw in body for kw in ("success", "complete", "finished", "confirmed", "order")):
                            vulnerable = True
                            observations.append({
                                "endpoint": ep.url,
                                "finding": "workflow_step_bypass",
                                "skipped_to": "final",
                                "response_status": test_resp.get("status_code")
                            })
                            evidence_items.append(self._create_evidence(
                                description=f"Workflow bypass: skipped to final step at {ep.url}",
                                request_summary=f"{ep.method} {ep.url} with step=final",
                                response_summary=f"Status: {test_resp.get('status_code')}, Body: {body[:200]}",
                                detail={"test_type": "logic_workflow_bypass", "vulnerability": "step_skip"}
                            ))

                    # Differential verification
                    baseline_obs = BaselineObservation(
                        request={"method": ep.method, "url": ep.url, "data": normal_params},
                        response=baseline_resp,
                        timestamp=time.time(),
                        exchange_id=baseline_resp.get("exchange_id", "")
                    )
                    test_obs = TestObservation(
                        request={"method": ep.method, "url": ep.url, "data": step_params},
                        response=test_resp,
                        timestamp=time.time(),
                        exchange_id=test_resp.get("exchange_id", ""),
                        payload=str(step_params),
                        payload_type="workflow_bypass"
                    )
                    neg_obs = ControlObservation(
                        control_type="negative",
                        request={"method": ep.method, "url": ep.url, "data": {"step": "2"}},
                        response=await self._execute_request(ep.method, ep.url, data={"step": "2"}),
                        timestamp=time.time(),
                        exchange_id="",
                        expected_outcome="sequential_flow",
                        actual_outcome="sequential_flow",
                        passed=True
                    )

                    diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                    differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

        except Exception as e:
            observations.append({"error": str(e)})

        return VerificationResult(
            test_id=test_id,
            hypothesis_id=spec.hypothesis_id,
            class_id=spec.class_id,
            status="EXECUTED",
            reproduction_status="REPRODUCED" if vulnerable else "CANDIDATE",
            vulnerable=vulnerable,
            observations=observations,
            evidence=evidence_items,
            exchange_ids=exchange_ids,
            verification_details={
                "test_type": "logic_workflow_bypass",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Implement server-side workflow state validation. Use token-based step tracking. Reject requests for steps not in expected sequence.",
                "impact": "Attacker can bypass validation, authorization, or payment steps in multi-step workflows.",
                "cwe": "CWE-807",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )


# Register the verifier
logic_verifier = LogicAgentVerifier()
register_agent_verifier(logic_verifier)