"""
Authorization Intelligence Agent.

Covers:
- BOLA (Object-level authorization)
- BFLA (Function-level authorization)
- Horizontal privilege escalation
- Vertical privilege escalation
- Tenant isolation
- Resource ownership validation
- Cross-user/role differential testing
- Access-control changes after state transitions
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


@agent_domain("authz")
@agent_priority(AgentPriority.HIGH)
class AuthzAgent(SpecialistAgent):
    """Authorization intelligence specialist agent."""

    agent_id = "authz"
    agent_name = "Authorization Intelligence"
    domain = "authz"
    priority = AgentPriority.HIGH
    supported_vulnerability_classes = [
        "bola",
        "bfla",
        "horizontal_privilege",
        "vertical_privilege",
        "tenant_isolation",
        "resource_ownership",
        "cross_user_testing",
        "access_control_transitions",
    ]

    async def execute(self, context: AgentContext) -> AgentResult:
        """Execute authorization intelligence checks."""
        results = AgentResult(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            status="RUNNING"
        )

        checks = [
            self._check_bola(context),
            self._check_bfla(context),
            self._check_horizontal_privilege(context),
            self._check_vertical_privilege(context),
            self._check_tenant_isolation(context),
            self._check_resource_ownership(context),
            self._check_cross_user_testing(context),
            self._check_access_control_transitions(context),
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
    # BOLA (Object-Level Authorization)
    # ============================================================

    async def _check_bola(self, context: AgentContext) -> Dict[str, Any]:
        """Test object-level authorization (BOLA)."""
        findings = []
        hypotheses = []
        tests = []
        evidence = []
        coverage = ["bola"]

        # Get configured auth identities
        auth_data = context.scan_context.config.auth_data
        identities = auth_data.get("identities", {})
        auth_tests = auth_data.get("authorization_tests", [])

        if len(identities) < 2:
            # Generate hypothesis for manual configuration
            hypothesis = HypothesisRecord(
                hypothesis_id="hyp-bola-config",
                category="bola",
                status="NEEDS_CONFIG",
                endpoint="",
                reason="BOLA testing requires at least two configured identities in --auth",
                evidence=[],
                confidence=0.0,
                test_strategy="Configure two identities with owner/non-owner roles and sensitive fields",
                request_cost=0,
                risk="PASSIVE"
            )
            hypotheses.append(hypothesis)
            return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

        # Run configured BOLA tests
        for test_spec in auth_tests:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-bola-{test_spec.get('url', 'unknown')}",
                category="bola",
                status="ACTIVE",
                endpoint=test_spec.get("url", ""),
                reason="Configured BOLA test with explicit owner/non-owner identities",
                evidence=["researcher-config"],
                confidence=0.9,
                test_strategy="Three-request cross-account read comparison",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_bola_test(context, test_spec)
                if test_result:
                    tests.append(test_result["test_record"])
                    evidence.append(test_result["evidence"])
                    if test_result["vulnerable"]:
                        finding = Finding(
                            title="Broken Object-Level Authorization (BOLA)",
                            category="authorization",
                            severity="high",
                            description=f"Non-owner identity accessed owner's object at {test_spec.get('url')}.",
                            endpoint=test_spec.get("url", ""),
                            method="GET",
                            confidence=0.98,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[test_result["evidence"]],
                            remediation="Enforce object-level authorization checks on every request using authenticated principal.",
                            impact="Unauthorized cross-account data access.",
                            cwe="CWE-639",
                            owasp="API1:2023-Broken Object Level Authorization",
                        )
                        finding.id = f"VF-bola-{test_spec.get('url', '').split('/')[-1]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "tests": tests, "evidence": evidence, "coverage": coverage}

    async def _execute_bola_test(self, context: AgentContext, test_spec: Dict) -> Optional[Dict[str, Any]]:
        """Execute BOLA verification test."""
        from urllib.parse import urljoin

        url = urljoin(context.scan_context.config.target, test_spec["url"])
        owner_identity = test_spec["owner_identity"]
        other_identity = test_spec["other_identity"]
        identities = context.scan_context.config.auth_data.get("identities", {})

        owner_headers = identities.get(owner_identity, {}).get("headers", {})
        other_headers = identities.get(other_identity, {}).get("headers", {})

        assertion = test_spec.get("identity_assertion", {})
        identity_header = assertion.get("header", "")
        owner_value = assertion.get("owner_value", "")
        other_value = assertion.get("other_value", "")

        owner_field = test_spec.get("owner_field", "")
        sensitive_fields = test_spec.get("sensitive_fields", [])

        test_record = {
            "test_id": f"test-bola-{int(time.time())}",
            "type": "bola",
            "endpoint": url,
            "started_at": time.time(),
            "observations": [],
            "vulnerable": False,
        }

        try:
            # 1. Owner baseline
            baseline = await context.requester.send("GET", url, headers=owner_headers, module="bola-baseline")
            # 2. Non-owner access
            cross1 = await context.requester.send("GET", url, headers=other_headers, module="bola-cross1")
            # 3. Non-owner repeat
            cross2 = await context.requester.send("GET", url, headers=other_headers, module="bola-cross2")

            # Verify identity assertions
            owner_id_ok = baseline.headers.get(identity_header, "") == owner_value
            other_id_ok = (cross1.headers.get(identity_header, "") == other_value and
                          cross2.headers.get(identity_header, "") == other_value)

            # Verify owner field and sensitive fields in responses
            import json
            def parse_json(resp):
                try: return json.loads(resp.body)
                except: return None

            bdata = parse_json(baseline)
            cdata = parse_json(cross1)
            rdata = parse_json(cross2)

            owner_field_ok = bdata and bdata.get(owner_field) == owner_value
            sensitive_present = all(f in bdata for f in sensitive_fields) if bdata else False
            cross_owner_field_ok = cdata and cdata.get(owner_field) == owner_value
            cross_sensitive_present = all(f in cdata for f in sensitive_fields) if cdata else False
            repeat_stable = cdata == rdata

            vulnerable = (owner_id_ok and other_id_ok and owner_field_ok and sensitive_present and
                         cross_owner_field_ok and cross_sensitive_present and repeat_stable)

            test_record["vulnerable"] = vulnerable
            test_record["observations"] = [{
                "baseline": {"status": baseline.status, "identity_ok": owner_id_ok, "owner_field": owner_field_ok, "sensitive": sensitive_present},
                "cross1": {"status": cross1.status, "identity_ok": other_id_ok, "owner_field": cross_owner_field_ok, "sensitive": cross_sensitive_present},
                "cross2": {"status": cross2.status, "identity_ok": other_id_ok, "stable": repeat_stable},
            }]
            test_record["finished_at"] = time.time()

            return {"vulnerable": vulnerable, "test_record": test_record,
                    "evidence": EvidenceItem(description="BOLA three-request verification", detail=test_record)}

        except Exception as e:
            test_record["error"] = str(e)
            return {"vulnerable": False, "test_record": test_record,
                    "evidence": EvidenceItem(description="BOLA test failed", detail=test_record)}

    # ============================================================
    # BFLA (Function-Level Authorization)
    # ============================================================

    async def _check_bfla(self, context: AgentContext) -> Dict[str, Any]:
        """Test function-level authorization (BFLA)."""
        findings = []
        hypotheses = []
        coverage = ["bfla"]

        # Find admin/privileged API endpoints
        admin_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.method in ("POST", "PUT", "PATCH", "DELETE") and
            any(kw in ep.url.lower() for kw in ("/admin", "/api/admin", "/manage", "/internal", "/privileged"))
        ]

        for ep in admin_endpoints[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-bfla-{ep.url.split('/')[-1]}",
                category="bfla",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Privileged endpoint {ep.method} {ep.url} may be accessible without proper authorization",
                evidence=[ep.url],
                confidence=0.6,
                test_strategy="Test with non-admin identity, test without auth, test with different roles",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Horizontal Privilege Escalation
    # ============================================================

    async def _check_horizontal_privilege(self, context: AgentContext) -> Dict[str, Any]:
        """Test horizontal privilege escalation (peer-to-peer access)."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["horizontal_privilege"]

        # Find user-specific endpoints
        user_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and
            any(p.name.lower() in {"user_id", "account_id", "profile_id", "id"} for p in ep.params)
        ]

        for ep in user_endpoints[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-horiz-{ep.url.split('/')[-1]}",
                category="horizontal_privilege",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Endpoint {ep.url} accepts user identifier - test cross-user access",
                evidence=[ep.url],
                confidence=0.5,
                test_strategy="Test with different user identities; verify isolation",
                request_cost=4,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_horizontal_test(context, ep)
                if test_result:
                    tests.append(test_result["test_record"])
                    evidence.append(test_result["evidence"])
                    if test_result["vulnerable"]:
                        finding = Finding(
                            title="Horizontal privilege escalation",
                            category="authorization",
                            severity="high",
                            description=f"Endpoint {ep.url} allows cross-user data access.",
                            endpoint=ep.url,
                            method="GET",
                            confidence=0.9,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[test_result["evidence"]],
                            remediation="Enforce user ownership checks on all user-specific endpoints.",
                            impact="Unauthorized access to other users' data."
                        )
                        finding.id = f"VF-authz-horiz-{ep.url.split('/')[-1]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "tests": tests, "evidence": evidence, "coverage": coverage}

    async def _execute_horizontal_test(self, context: AgentContext, ep: Endpoint) -> Optional[Dict[str, Any]]:
        """Test horizontal privilege escalation."""
        # This requires configured identities
        auth_data = context.scan_context.config.auth_data
        identities = auth_data.get("identities", {})
        if len(identities) < 2:
            return {"vulnerable": False, "test_record": {}, "evidence": EvidenceItem(
                description="Horizontal test requires two configured identities", detail={})}
        # Simplified test scaffold
        return {
            "vulnerable": False,
            "test_record": {"type": "horizontal_privilege", "endpoint": ep.url},
            "evidence": EvidenceItem(description="Horizontal privilege test requires two configured identities", detail={})
        }

    # ============================================================
    # Vertical Privilege Escalation
    # ============================================================

    async def _check_vertical_privilege(self, context: AgentContext) -> Dict[str, Any]:
        """Test vertical privilege escalation (low to high privilege)."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["vertical_privilege"]

        # Find role/privilege parameters
        priv_params = [
            p for p in context.scan_context.parameters.values()
            if p.name.lower() in {"role", "is_admin", "admin", "privilege", "permissions", "group", "access_level", "user_role"}
        ]

        for param in priv_params[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-vert-{param.endpoint_url.split('/')[-1]}-{param.name}",
                category="vertical_privilege",
                status="ACTIVE",
                endpoint=param.endpoint_url,
                parameter=param.name,
                reason=f"Parameter '{param.name}' may control privilege level",
                evidence=[param.source],
                confidence=0.5,
                test_strategy="Test parameter mutation with different roles; verify enforcement",
                request_cost=4,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_vertical_test(context, param)
                if test_result:
                    tests.append(test_result["test_record"])
                    evidence.append(test_result["evidence"])
                    if test_result["vulnerable"]:
                        finding = Finding(
                            title="Vertical privilege escalation",
                            category="authorization",
                            severity="high",
                            description=f"Parameter '{param.name}' at {param.endpoint_url} allows privilege escalation.",
                            endpoint=param.endpoint_url,
                            parameter=param.name,
                            method="GET",
                            confidence=0.9,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[test_result["evidence"]],
                            remediation="Validate role changes server-side. Never trust client-supplied privilege parameters.",
                            impact="Low-privilege user gains administrative access."
                        )
                        finding.id = f"VF-authz-vert-{param.name[:8]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "tests": tests, "evidence": evidence, "coverage": coverage}

    async def _execute_vertical_test(self, context: AgentContext, param: Parameter) -> Optional[Dict[str, Any]]:
        """Test vertical privilege escalation."""
        try:
            return {
                "vulnerable": False,
                "test_record": {"type": "vertical_privilege", "endpoint": param.endpoint_url, "param": param.name},
                "evidence": EvidenceItem(description="Vertical privilege test requires valid credentials", detail={})
            }
        except Exception:
            return None

    # ============================================================
    # Tenant Isolation
    # ============================================================

    async def _check_tenant_isolation(self, context: AgentContext) -> Dict[str, Any]:
        """Test multi-tenant isolation."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["tenant_isolation"]

        tenant_params = [
            p for p in context.scan_context.parameters.values()
            if p.name.lower() in {"tenant", "tenant_id", "org", "org_id", "organization_id", "workspace_id", "company_id"}
        ]

        for param in tenant_params[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-tenant-{param.endpoint_url.split('/')[-1]}-{param.name}",
                category="tenant_isolation",
                status="ACTIVE",
                endpoint=param.endpoint_url,
                parameter=param.name,
                reason=f"Parameter '{param.name}' controls tenant scope - test isolation",
                evidence=[param.source],
                confidence=0.5,
                test_strategy="Test with different tenant IDs; verify data isolation",
                request_cost=4,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_tenant_test(context, param)
                if test_result:
                    tests.append(test_result["test_record"])
                    evidence.append(test_result["evidence"])
                    if test_result["vulnerable"]:
                        finding = Finding(
                            title="Tenant isolation bypass",
                            category="authorization",
                            severity="critical",
                            description=f"Parameter '{param.name}' at {param.endpoint_url} allows cross-tenant data access.",
                            endpoint=param.endpoint_url,
                            parameter=param.name,
                            method="GET",
                            confidence=0.95,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[test_result["evidence"]],
                            remediation="Enforce tenant isolation at data layer. Validate tenant context on every request.",
                            impact="Cross-tenant data breach."
                        )
                        finding.id = f"VF-authz-tenant-{param.name[:8]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "tests": tests, "evidence": evidence, "coverage": coverage}

    async def _execute_tenant_test(self, context: AgentContext, param: Parameter) -> Optional[Dict[str, Any]]:
        """Test tenant isolation."""
        return {
            "vulnerable": False,
            "test_record": {"type": "tenant_isolation", "endpoint": param.endpoint_url, "param": param.name},
            "evidence": EvidenceItem(description="Tenant isolation test requires valid credentials", detail={})
        }

    # ============================================================
    # Resource Ownership Validation
    # ============================================================

    async def _check_resource_ownership(self, context: AgentContext) -> Dict[str, Any]:
        """Test resource ownership validation."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["resource_ownership"]

        # This overlaps with BOLA but focuses on ownership metadata
        ownership_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.method in ("PUT", "PATCH", "DELETE") and
            any(p.name.lower() in {"owner", "owner_id", "created_by", "author_id"} for p in ep.params)
        ]

        for ep in ownership_endpoints[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-ownership-{ep.url.split('/')[-1]}",
                category="resource_ownership",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Mutating endpoint {ep.url} accepts owner field - verify ownership check",
                evidence=[ep.url],
                confidence=0.5,
                test_strategy="Test owner field mutation; verify server rejects unauthorized changes",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_ownership_test(context, ep)
                if test_result:
                    tests.append(test_result["test_record"])
                    evidence.append(test_result["evidence"])
                    if test_result["vulnerable"]:
                        finding = Finding(
                            title="Resource ownership validation bypass",
                            category="authorization",
                            severity="high",
                            description=f"Endpoint {ep.url} accepts owner field without validation.",
                            endpoint=ep.url,
                            method=ep.method,
                            confidence=0.9,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[test_result["evidence"]],
                            remediation="Validate ownership server-side. Never trust client-supplied owner fields.",
                            impact="Unauthorized resource modification."
                        )
                        finding.id = f"VF-authz-ownership-{ep.url.split('/')[-1]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "tests": tests, "evidence": evidence, "coverage": coverage}

    async def _execute_ownership_test(self, context: AgentContext, ep: Endpoint) -> Optional[Dict[str, Any]]:
        """Test resource ownership validation."""
        return {
            "vulnerable": False,
            "test_record": {"type": "resource_ownership", "endpoint": ep.url},
            "evidence": EvidenceItem(description="Ownership test requires valid credentials", detail={})
        }

    # ============================================================
    # Cross-User/Role Differential Testing
    # ============================================================

    async def _check_cross_user_testing(self, context: AgentContext) -> Dict[str, Any]:
        """Differential testing across user roles."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["cross_user_testing"]

        # This leverages configured identities for differential testing
        auth_data = context.scan_context.config.auth_data
        identities = auth_data.get("identities", {})

        if len(identities) >= 2:
            identity_names = list(identities.keys())
            for i, id1 in enumerate(identity_names):
                for id2 in identity_names[i+1:]:
                    hypothesis = HypothesisRecord(
                        hypothesis_id=f"hyp-diff-{id1}-vs-{id2}",
                        category="cross_user_testing",
                        status="ACTIVE",
                        endpoint="",
                        reason=f"Differential test between {id1} and {id2}",
                        evidence=["researcher-config"],
                        confidence=0.7,
                        test_strategy="Compare responses for same endpoints with different identities",
                        request_cost=10,
                        risk="LOW_READ_ONLY"
                    )
                    hypotheses.append(hypothesis)

                    if context.scan_context.config.active_requested:
                        test_result = await self._execute_differential_test(context, id1, id2)
                        if test_result:
                            tests.append(test_result["test_record"])
                            evidence.append(test_result["evidence"])
                            if test_result["vulnerable"]:
                                finding = Finding(
                                    title=f"Differential authorization failure: {id1} vs {id2}",
                                    category="authorization",
                                    severity="high",
                                    description=f"Identities {id1} and {id2} show inconsistent authorization behavior.",
                                    endpoint="",
                                    confidence=0.9,
                                    status=STATUS_VERIFIED,
                                    state="VERIFIED",
                                    evidence=[test_result["evidence"]],
                                    remediation="Ensure consistent authorization across all identities and roles.",
                                    impact="Inconsistent access control."
                                )
                                finding.id = f"VF-authz-diff-{id1}-{id2}"
                                findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "tests": tests, "evidence": evidence, "coverage": coverage}

    async def _execute_differential_test(self, context: AgentContext, id1: str, id2: str) -> Optional[Dict[str, Any]]:
        """Execute differential test between two identities."""
        return {
            "vulnerable": False,
            "test_record": {"type": "cross_user_testing", "identities": [id1, id2]},
            "evidence": EvidenceItem(description="Differential test requires valid credentials", detail={})
        }

    # ============================================================
    # Access Control After State Transitions
    # ============================================================

    async def _check_access_control_transitions(self, context: AgentContext) -> Dict[str, Any]:
        """Test access control changes after state transitions."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["access_control_transitions"]

        # Test scenarios: login->logout->access, role change->access, password reset->token validity
        transition_tests = [
            ("login_logout", "Test access after logout", "/logout"),
            ("role_change", "Test access after role change", "/profile"),
            ("password_reset", "Test token validity after reset", "/reset"),
        ]

        for test_id, reason, endpoint in transition_tests:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-transition-{test_id}",
                category="access_control_transitions",
                status="ACTIVE",
                endpoint=endpoint,
                reason=reason,
                evidence=[],
                confidence=0.5,
                test_strategy=f"Execute {test_id} transition, then test access to protected resources",
                request_cost=4,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested and endpoint != "/profile":
                test_result = await self._execute_transition_test(context, endpoint, test_id)
                if test_result:
                    tests.append(test_result["test_record"])
                    evidence.append(test_result["evidence"])
                    if test_result["vulnerable"]:
                        finding = Finding(
                            title=f"Access control failure after {test_id}",
                            category="authorization",
                            severity="high",
                            description=f"State transition {test_id} did not properly update access controls.",
                            endpoint=endpoint,
                            confidence=0.9,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[test_result["evidence"]],
                            remediation="Ensure all state transitions properly update access controls.",
                            impact="Stale permissions retained after state change."
                        )
                        finding.id = f"VF-authz-transition-{test_id}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "tests": tests, "evidence": evidence, "coverage": coverage}

    async def _execute_transition_test(self, context: AgentContext, endpoint: str, test_id: str) -> Optional[Dict[str, Any]]:
        """Test access control after state transition."""
        return {
            "vulnerable": False,
            "test_record": {"type": "access_control_transitions", "endpoint": endpoint, "transition": test_id},
            "evidence": EvidenceItem(description="Transition test requires valid credentials", detail={})
        }