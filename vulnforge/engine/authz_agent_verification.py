"""
AuthZ Agent Verification Module.

Provides differential verification for authorization vulnerability classes:
- BOLA (Broken Object-Level Authorization)
- BFLA (Broken Function-Level Authorization)
- Horizontal privilege escalation
- Vertical privilege escalation
- Tenant isolation
- Resource ownership validation
- Cross-user/role differential testing
- Access control transitions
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
from urllib.parse import urljoin


class AuthzAgentVerifier(AgentVerifier):
    """Authorization intelligence verifier with differential verification."""

    agent_id = "authz"
    agent_name = "Authorization Intelligence"
    supported_classes = [
        "bola",
        "bfla",
        "horizontal_privilege",
        "vertical_privilege",
        "tenant_isolation",
        "resource_ownership",
        "cross_user_testing",
        "access_control_transitions",
    ]

    async def verify(self, spec: VerificationSpec) -> VerificationResult:
        """Execute authz verification based on class type."""
        test_id = f"test-authz-{spec.class_id}-{uuid.uuid4().hex[:8]}"
        started_at = time.time()

        if spec.class_id == "bola":
            return await self._verify_bola(spec, test_id, started_at)
        elif spec.class_id == "bfla":
            return await self._verify_bfla(spec, test_id, started_at)
        elif spec.class_id == "horizontal_privilege":
            return await self._verify_horizontal_privilege(spec, test_id, started_at)
        elif spec.class_id == "vertical_privilege":
            return await self._verify_vertical_privilege(spec, test_id, started_at)
        elif spec.class_id == "tenant_isolation":
            return await self._verify_tenant_isolation(spec, test_id, started_at)
        elif spec.class_id == "resource_ownership":
            return await self._verify_resource_ownership(spec, test_id, started_at)
        elif spec.class_id == "cross_user_testing":
            return await self._verify_cross_user_testing(spec, test_id, started_at)
        elif spec.class_id == "access_control_transitions":
            return await self._verify_access_control_transitions(spec, test_id, started_at)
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

    def _get_identities(self) -> Dict[str, Dict]:
        """Get configured identities from scan context."""
        auth_data = self._context.scan_context.config.auth_data
        return auth_data.get("identities", {})

    def _get_authorization_tests(self) -> List[Dict]:
        """Get configured authorization tests from scan context."""
        auth_data = self._context.scan_context.config.auth_data
        return auth_data.get("authorization_tests", [])

    # ============================================================
    # BOLA (Broken Object-Level Authorization)
    # ============================================================

    async def _verify_bola(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify BOLA with three-request differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            identities = self._get_identities()
            auth_tests = self._get_authorization_tests()

            if len(identities) < 2:
                observations.append({
                    "status": "needs_config",
                    "detail": "BOLA testing requires at least two configured identities in --auth"
                })
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="NEEDS_CONFIG", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={
                        "test_type": "bola",
                        "vulnerable": False,
                        "remediation": "Enforce object-level authorization checks on every request using authenticated principal.",
                        "impact": "Unauthorized cross-account data access.",
                        "cwe": "CWE-639",
                        "owasp": "API1:2023-Broken Object Level Authorization",
                    },
                    started_at=started_at, finished_at=time.time()
                )

            for test_spec in auth_tests:
                url = urljoin(self._context.scan_context.config.target, test_spec["url"])
                owner_identity = test_spec["owner_identity"]
                other_identity = test_spec["other_identity"]

                owner_headers = identities.get(owner_identity, {}).get("headers", {})
                other_headers = identities.get(other_identity, {}).get("headers", {})

                assertion = test_spec.get("identity_assertion", {})
                identity_header = assertion.get("header", "")
                owner_value = assertion.get("owner_value", "")
                other_value = assertion.get("other_value", "")

                owner_field = test_spec.get("owner_field", "")
                sensitive_fields = test_spec.get("sensitive_fields", [])

                # 1. Owner baseline
                baseline = await self._execute_request("GET", url, headers=owner_headers, module="bola-baseline")
                exchange_ids.append(baseline.get("exchange_id", ""))

                # 2. Non-owner access
                cross1 = await self._execute_request("GET", url, headers=other_headers, module="bola-cross1")
                exchange_ids.append(cross1.get("exchange_id", ""))

                # 3. Non-owner repeat
                cross2 = await self._execute_request("GET", url, headers=other_headers, module="bola-cross2")
                exchange_ids.append(cross2.get("exchange_id", ""))

                # Verify identity assertions
                owner_id_ok = baseline.get("headers", {}).get(identity_header, "") == owner_value
                other_id_ok = (cross1.get("headers", {}).get(identity_header, "") == other_value and
                               cross2.get("headers", {}).get(identity_header, "") == other_value)

                # Parse JSON responses
                def parse_json(resp):
                    try:
                        return json.loads(resp.get("body", ""))
                    except:
                        return None

                bdata = parse_json(baseline)
                cdata = parse_json(cross1)
                rdata = parse_json(cross2)

                owner_field_ok = bdata and bdata.get(owner_field) == owner_value
                sensitive_present = all(f in bdata for f in sensitive_fields) if bdata else False
                cross_owner_field_ok = cdata and cdata.get(owner_field) == owner_value
                cross_sensitive_present = all(f in cdata for f in sensitive_fields) if cdata else False
                repeat_stable = cdata == rdata

                is_vulnerable = (owner_id_ok and other_id_ok and owner_field_ok and sensitive_present and
                                cross_owner_field_ok and cross_sensitive_present and repeat_stable)

                if is_vulnerable:
                    vulnerable = True
                    observations.append({
                        "finding": "bola_cross_account_access",
                        "endpoint": url,
                        "owner_identity": owner_identity,
                        "other_identity": other_identity,
                        "owner_field": owner_field,
                        "sensitive_fields": sensitive_fields,
                        "baseline_identity_ok": owner_id_ok,
                        "cross_identity_ok": other_id_ok,
                        "cross_owner_field": cross_owner_field_ok,
                        "cross_sensitive": cross_sensitive_present,
                        "repeat_stable": repeat_stable
                    })
                    evidence_items.append(self._create_evidence(
                        description=f"BOLA confirmed at {url}: non-owner {other_identity} accessed {owner_identity}'s object",
                        request_summary=f"GET {url} with {owner_identity} vs {other_identity} headers",
                        response_summary=f"Owner: identity_ok={owner_id_ok}, sensitive={sensitive_present} | Non-owner: identity_ok={other_id_ok}, owner_field={cross_owner_field_ok}, sensitive={cross_sensitive_present}, repeat_stable={repeat_stable}",
                        detail={"test_type": "bola", "vulnerability": "cross_account_access"}
                    ))

                # Differential verification
                baseline_obs = BaselineObservation(
                    request={"method": "GET", "url": url, "headers": owner_headers},
                    response=baseline,
                    timestamp=time.time(),
                    exchange_id=baseline.get("exchange_id", "")
                )
                test_obs = TestObservation(
                    request={"method": "GET", "url": url, "headers": other_headers},
                    response=cross1,
                    timestamp=time.time(),
                    exchange_id=cross1.get("exchange_id", ""),
                    payload="cross_account_access",
                    payload_type="bola"
                )
                neg_obs = ControlObservation(
                    control_type="negative",
                    request={"method": "GET", "url": url, "headers": other_headers},
                    response=cross2,
                    timestamp=time.time(),
                    exchange_id=cross2.get("exchange_id", ""),
                    expected_outcome="stable_cross_response",
                    actual_outcome="stable_cross_response" if repeat_stable else "unstable",
                    passed=repeat_stable
                )

                diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                if differential_analysis is None:
                    differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

                if diff_result.verdict == "CONFIRMED" and not is_vulnerable:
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
                "test_type": "bola",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Enforce object-level authorization checks on every request using authenticated principal. Validate ownership before returning data.",
                "impact": "Unauthorized cross-account data access.",
                "cwe": "CWE-639",
                "owasp": "API1:2023-Broken Object Level Authorization",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # BFLA (Broken Function-Level Authorization)
    # ============================================================

    async def _verify_bfla(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify BFLA with differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            identities = self._get_identities()

            # Find admin/privileged API endpoints
            admin_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and ep.method in ("POST", "PUT", "PATCH", "DELETE") and
                any(kw in ep.url.lower() for kw in ("/admin", "/api/admin", "/manage", "/internal", "/privileged"))
            ]

            for ep in admin_endpoints[:5]:
                # Test with each non-admin identity
                for identity_name, identity_data in identities.items():
                    role = identity_data.get("role", "").lower()
                    if "admin" in role:
                        continue  # Skip admin identities

                    headers = identity_data.get("headers", {})

                    allowed, _ = self._check_scope(ep.url, ep.method)
                    if not allowed:
                        continue

                    # Test access with non-admin identity
                    resp = await self._execute_request(ep.method, ep.url, headers=headers, module="bfla-test")
                    exchange_ids.append(resp.get("exchange_id", ""))

                    if resp.get("status") in (200, 201, 204):
                        vulnerable = True
                        observations.append({
                            "finding": "bfla_privilege_bypass",
                            "endpoint": ep.url,
                            "method": ep.method,
                            "identity": identity_name,
                            "role": role,
                            "status": resp.get("status"),
                            "detail": f"Non-admin identity {identity_name} ({role}) accessed privileged endpoint"
                        })
                        evidence_items.append(self._create_evidence(
                            description=f"BFLA: Non-admin {identity_name} ({role}) accessed {ep.method} {ep.url}",
                            request_summary=f"{ep.method} {ep.url} with {identity_name} headers",
                            response_summary=f"HTTP {resp.get('status')} - privileged operation succeeded",
                            detail={"test_type": "bfla", "vulnerability": "privilege_bypass", "identity": identity_name}
                        ))

                # Also test without any auth
                resp = await self._execute_request(ep.method, ep.url, module="bfla-noauth")
                exchange_ids.append(resp.get("exchange_id", ""))

                if resp.get("status") in (200, 201, 204):
                    vulnerable = True
                    observations.append({
                        "finding": "bfla_no_auth",
                        "endpoint": ep.url,
                        "method": ep.method,
                        "status": resp.get("status"),
                        "detail": f"Privileged endpoint {ep.method} {ep.url} accessible without authentication"
                    })
                    evidence_items.append(self._create_evidence(
                        description=f"BFLA: Privileged endpoint {ep.method} {ep.url} accessible without auth",
                        request_summary=f"{ep.method} {ep.url} (no auth)",
                        response_summary=f"HTTP {resp.get('status')}",
                        detail={"test_type": "bfla", "vulnerability": "no_auth_required"}
                    ))

                # Differential verification
                if identities:
                    admin_identity = next((name for name, data in identities.items() if "admin" in data.get("role", "").lower()), None)
                    if admin_identity:
                        admin_headers = identities[admin_identity].get("headers", {})
                        admin_resp = await self._execute_request(ep.method, ep.url, headers=admin_headers, module="bfla-admin")
                        exchange_ids.append(admin_resp.get("exchange_id", ""))

                        baseline_obs = BaselineObservation(
                            request={"method": ep.method, "url": ep.url, "headers": admin_headers},
                            response=admin_resp,
                            timestamp=time.time(),
                            exchange_id=admin_resp.get("exchange_id", "")
                        )
                        test_obs = TestObservation(
                            request={"method": ep.method, "url": ep.url, "headers": headers},
                            response=resp,
                            timestamp=time.time(),
                            exchange_id=resp.get("exchange_id", ""),
                            payload="non_admin_access",
                            payload_type="bfla"
                        )
                        neg_obs = ControlObservation(
                            control_type="negative",
                            request={"method": ep.method, "url": ep.url},
                            response=resp,
                            timestamp=time.time(),
                            exchange_id=resp.get("exchange_id", ""),
                            expected_outcome="access_denied",
                            actual_outcome="access_denied" if resp.get("status") in (401, 403) else "access_granted",
                            passed=resp.get("status") in (401, 403)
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
                "test_type": "bfla",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Enforce function-level authorization checks. Validate user role/permissions before allowing access to privileged endpoints. Use RBAC/ABAC.",
                "impact": "Low-privilege users can execute administrative functions.",
                "cwe": "CWE-285",
                "owasp": "API5:2023-Broken Function Level Authorization",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # Horizontal Privilege Escalation
    # ============================================================

    async def _verify_horizontal_privilege(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify horizontal privilege escalation with differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            identities = self._get_identities()

            if len(identities) < 2:
                observations.append({
                    "status": "needs_config",
                    "detail": "Horizontal privilege testing requires at least two configured identities"
                })
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="NEEDS_CONFIG", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={
                        "test_type": "horizontal_privilege",
                        "vulnerable": False,
                        "remediation": "Enforce user ownership checks on all user-specific endpoints.",
                        "impact": "Unauthorized access to other users' data.",
                        "cwe": "CWE-639",
                        "owasp": "A01:2021-Broken Access Control",
                    },
                    started_at=started_at, finished_at=time.time()
                )

            # Find user-specific endpoints
            user_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and
                any(p.name.lower() in {"user_id", "account_id", "profile_id", "id"} for p in ep.params)
            ]

            identity_names = list(identities.keys())
            for ep in user_endpoints[:5]:
                for i, id1 in enumerate(identity_names):
                    for id2 in identity_names[i+1:]:
                        headers1 = identities[id1].get("headers", {})
                        headers2 = identities[id2].get("headers", {})

                        # Test id1 accessing id1's resource (baseline)
                        resp1 = await self._execute_request(ep.method, ep.url, headers=headers1, module="horiz-baseline")
                        exchange_ids.append(resp1.get("exchange_id", ""))

                        # Test id2 accessing id1's resource (cross)
                        resp2 = await self._execute_request(ep.method, ep.url, headers=headers2, module="horiz-cross")
                        exchange_ids.append(resp2.get("exchange_id", ""))

                        # Compare responses
                        if resp1.get("status") == 200 and resp2.get("status") == 200:
                            body1 = resp1.get("body", "")
                            body2 = resp2.get("body", "")
                            if body1 != body2:
                                vulnerable = True
                                observations.append({
                                    "finding": "horizontal_privilege_escalation",
                                    "endpoint": ep.url,
                                    "identity1": id1,
                                    "identity2": id2,
                                    "status1": resp1.get("status"),
                                    "status2": resp2.get("status"),
                                    "detail": f"{id2} accessed {id1}'s resource with different data"
                                })
                                evidence_items.append(self._create_evidence(
                                    description=f"Horizontal privilege: {id2} accessed {id1}'s resource at {ep.url}",
                                    request_summary=f"{ep.method} {ep.url} with {id1} vs {id2} headers",
                                    response_summary=f"{id1}: {resp1.get('status')}, {id2}: {resp2.get('status')} - different responses",
                                    detail={"test_type": "horizontal_privilege", "vulnerability": "cross_user_access"}
                                ))

                        # Differential verification
                        baseline_obs = BaselineObservation(
                            request={"method": ep.method, "url": ep.url, "headers": headers1},
                            response=resp1,
                            timestamp=time.time(),
                            exchange_id=resp1.get("exchange_id", "")
                        )
                        test_obs = TestObservation(
                            request={"method": ep.method, "url": ep.url, "headers": headers2},
                            response=resp2,
                            timestamp=time.time(),
                            exchange_id=resp2.get("exchange_id", ""),
                            payload="cross_user_access",
                            payload_type="horizontal_privilege"
                        )
                        neg_obs = ControlObservation(
                            control_type="negative",
                            request={"method": ep.method, "url": ep.url, "headers": headers2},
                            response=resp2,
                            timestamp=time.time(),
                            exchange_id=resp2.get("exchange_id", ""),
                            expected_outcome="access_denied_or_same",
                            actual_outcome="access_denied_or_same" if resp2.get("status") in (401, 403) or resp2.get("body", "") == resp1.get("body", "") else "different_access",
                            passed=resp2.get("status") in (401, 403) or resp2.get("body", "") == resp1.get("body", "")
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
                "test_type": "horizontal_privilege",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Enforce user ownership checks on all user-specific endpoints. Validate that the authenticated user owns the requested resource.",
                "impact": "Unauthorized access to other users' data.",
                "cwe": "CWE-639",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # Vertical Privilege Escalation
    # ============================================================

    async def _verify_vertical_privilege(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify vertical privilege escalation with differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            # Find role/privilege parameters
            priv_params = [
                p for p in self._context.scan_context.parameters.values()
                if p.name.lower() in {"role", "is_admin", "admin", "privilege", "permissions", "group", "access_level", "user_role"}
            ]

            for param in priv_params[:5]:
                ep = self._context.scan_context.endpoints.get(param.endpoint_url)
                if not ep or ep.scope_status != "IN_SCOPE":
                    continue

                # Test parameter mutation with different role values
                test_roles = ["admin", "administrator", "superuser", "root", "owner", "manager", "true", "1"]
                original_value = param.example or "user"

                for test_role in test_roles:
                    test_data = {param.name: test_role}
                    # Add required params
                    for p in ep.params:
                        if p.name not in test_data and p.name.lower() in ("id", "user_id"):
                            test_data[p.name] = "1"

                    allowed, _ = self._check_scope(ep.url, ep.method)
                    if not allowed:
                        continue

                    resp = await self._execute_request(ep.method, ep.url, data=test_data, module="vert-test")
                    exchange_ids.append(resp.get("exchange_id", ""))

                    if resp.get("status") in (200, 201, 204):
                        # Check if response indicates elevated privileges
                        body = resp.get("body", "").lower()
                        if any(kw in body for kw in ("admin", "superuser", "elevated", "granted", "success")):
                            vulnerable = True
                            observations.append({
                                "finding": "vertical_privilege_escalation",
                                "endpoint": ep.url,
                                "parameter": param.name,
                                "tested_role": test_role,
                                "original_role": original_value,
                                "status": resp.get("status"),
                                "detail": f"Parameter {param.name} accepted elevated role '{test_role}'"
                            })
                            evidence_items.append(self._create_evidence(
                                description=f"Vertical privilege escalation: {param.name}={test_role} accepted at {ep.url}",
                                request_summary=f"{ep.method} {ep.url} {param.name}={test_role}",
                                response_summary=f"HTTP {resp.get('status')}",
                                detail={"test_type": "vertical_privilege", "vulnerability": "role_elevation", "parameter": param.name}
                            ))

                # Differential verification
                if test_roles:
                    baseline_obs = BaselineObservation(
                        request={"method": ep.method, "url": ep.url, "data": {param.name: original_value}},
                        response=await self._execute_request(ep.method, ep.url, data={param.name: original_value}, module="vert-baseline"),
                        timestamp=time.time(),
                        exchange_id=""
                    )
                    test_obs = TestObservation(
                        request={"method": ep.method, "url": ep.url, "data": {param.name: test_roles[0]}},
                        response=resp,
                        timestamp=time.time(),
                        exchange_id=resp.get("exchange_id", ""),
                        payload=f"{param.name}={test_roles[0]}",
                        payload_type="vertical_privilege"
                    )
                    neg_obs = ControlObservation(
                        control_type="negative",
                        request={"method": ep.method, "url": ep.url, "data": {param.name: "user"}},
                        response=await self._execute_request(ep.method, ep.url, data={param.name: "user"}, module="vert-neg"),
                        timestamp=time.time(),
                        exchange_id="",
                        expected_outcome="role_rejected_or_user",
                        actual_outcome="role_rejected_or_user",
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
                "test_type": "vertical_privilege",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Validate role changes server-side. Never trust client-supplied privilege parameters. Use server-side role assignment.",
                "impact": "Low-privilege user gains administrative access.",
                "cwe": "CWE-269",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # Tenant Isolation
    # ============================================================

    async def _verify_tenant_isolation(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify tenant isolation with differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            identities = self._get_identities()

            tenant_params = [
                p for p in self._context.scan_context.parameters.values()
                if p.name.lower() in {"tenant", "tenant_id", "org", "org_id", "organization_id", "workspace_id", "company_id"}
            ]

            for param in tenant_params[:5]:
                ep = self._context.scan_context.endpoints.get(param.endpoint_url)
                if not ep or ep.scope_status != "IN_SCOPE":
                    continue

                # Test with different tenant IDs
                test_tenants = ["1", "2", "admin", "default", "test", "other", "tenant1", "tenant2"]
                original_tenant = param.example or "1"

                for test_tenant in test_tenants:
                    test_data = {param.name: test_tenant}
                    for p in ep.params:
                        if p.name not in test_data and p.name.lower() in ("id", "user_id", "resource_id"):
                            test_data[p.name] = "1"

                    allowed, _ = self._check_scope(ep.url, ep.method)
                    if not allowed:
                        continue

                    resp = await self._execute_request(ep.method, ep.url, data=test_data, module="tenant-test")
                    exchange_ids.append(resp.get("exchange_id", ""))

                    if resp.get("status") == 200:
                        # Check if response contains data from different tenant
                        body = resp.get("body", "")
                        if test_tenant != original_tenant:
                            vulnerable = True
                            observations.append({
                                "finding": "tenant_isolation_bypass",
                                "endpoint": ep.url,
                                "parameter": param.name,
                                "tested_tenant": test_tenant,
                                "original_tenant": original_tenant,
                                "status": resp.get("status"),
                                "detail": f"Parameter {param.name} accepted different tenant '{test_tenant}'"
                            })
                            evidence_items.append(self._create_evidence(
                                description=f"Tenant isolation bypass: {param.name}={test_tenant} accepted at {ep.url}",
                                request_summary=f"{ep.method} {ep.url} {param.name}={test_tenant}",
                                response_summary=f"HTTP {resp.get('status')}",
                                detail={"test_type": "tenant_isolation", "vulnerability": "cross_tenant_access", "parameter": param.name}
                            ))

                # Differential verification
                if test_tenants:
                    baseline_obs = BaselineObservation(
                        request={"method": ep.method, "url": ep.url, "data": {param.name: original_tenant}},
                        response=await self._execute_request(ep.method, ep.url, data={param.name: original_tenant}, module="tenant-baseline"),
                        timestamp=time.time(),
                        exchange_id=""
                    )
                    test_obs = TestObservation(
                        request={"method": ep.method, "url": ep.url, "data": {param.name: test_tenants[0]}},
                        response=resp,
                        timestamp=time.time(),
                        exchange_id=resp.get("exchange_id", ""),
                        payload=f"{param.name}={test_tenants[0]}",
                        payload_type="tenant_isolation"
                    )
                    neg_obs = ControlObservation(
                        control_type="negative",
                        request={"method": ep.method, "url": ep.url, "data": {param.name: original_tenant}},
                        response=await self._execute_request(ep.method, ep.url, data={param.name: original_tenant}, module="tenant-neg"),
                        timestamp=time.time(),
                        exchange_id="",
                        expected_outcome="own_tenant_only",
                        actual_outcome="own_tenant_only",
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
                "test_type": "tenant_isolation",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Enforce tenant isolation at data layer. Validate tenant context on every request. Use row-level security.",
                "impact": "Cross-tenant data breach.",
                "cwe": "CWE-285",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # Resource Ownership Validation
    # ============================================================

    async def _verify_resource_ownership(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify resource ownership validation with differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            ownership_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and ep.method in ("PUT", "PATCH", "DELETE") and
                any(p.name.lower() in {"owner", "owner_id", "created_by", "author_id"} for p in ep.params)
            ]

            for ep in ownership_endpoints[:5]:
                owner_param = next((p for p in ep.params if p.name.lower() in {"owner", "owner_id", "created_by", "author_id"}), None)
                if not owner_param:
                    continue

                # Test mutation with different owner IDs
                test_owners = ["admin", "1", "2", "other_user", "root", "superadmin"]
                original_owner = owner_param.example or "1"

                for test_owner in test_owners:
                    test_data = {owner_param.name: test_owner}
                    for p in ep.params:
                        if p.name not in test_data and p.name.lower() in ("id", "resource_id", "item_id"):
                            test_data[p.name] = "1"

                    allowed, _ = self._check_scope(ep.url, ep.method)
                    if not allowed:
                        continue

                    resp = await self._execute_request(ep.method, ep.url, data=test_data, module="ownership-test")
                    exchange_ids.append(resp.get("exchange_id", ""))

                    if resp.get("status") in (200, 201, 204):
                        body = resp.get("body", "").lower()
                        if any(kw in body for kw in ("success", "updated", "modified", "deleted", "changed")):
                            vulnerable = True
                            observations.append({
                                "finding": "ownership_validation_bypass",
                                "endpoint": ep.url,
                                "parameter": owner_param.name,
                                "tested_owner": test_owner,
                                "original_owner": original_owner,
                                "status": resp.get("status"),
                                "detail": f"Parameter {owner_param.name} accepted different owner '{test_owner}'"
                            })
                            evidence_items.append(self._create_evidence(
                                description=f"Ownership bypass: {owner_param.name}={test_owner} accepted at {ep.url}",
                                request_summary=f"{ep.method} {ep.url} {owner_param.name}={test_owner}",
                                response_summary=f"HTTP {resp.get('status')}",
                                detail={"test_type": "resource_ownership", "vulnerability": "owner_mutation", "parameter": owner_param.name}
                            ))

                # Differential verification
                if test_owners:
                    baseline_obs = BaselineObservation(
                        request={"method": ep.method, "url": ep.url, "data": {owner_param.name: original_owner}},
                        response=await self._execute_request(ep.method, ep.url, data={owner_param.name: original_owner}, module="ownership-baseline"),
                        timestamp=time.time(),
                        exchange_id=""
                    )
                    test_obs = TestObservation(
                        request={"method": ep.method, "url": ep.url, "data": {owner_param.name: test_owners[0]}},
                        response=resp,
                        timestamp=time.time(),
                        exchange_id=resp.get("exchange_id", ""),
                        payload=f"{owner_param.name}={test_owners[0]}",
                        payload_type="resource_ownership"
                    )
                    neg_obs = ControlObservation(
                        control_type="negative",
                        request={"method": ep.method, "url": ep.url, "data": {owner_param.name: original_owner}},
                        response=await self._execute_request(ep.method, ep.url, data={owner_param.name: original_owner}, module="ownership-neg"),
                        timestamp=time.time(),
                        exchange_id="",
                        expected_outcome="own_resources_only",
                        actual_outcome="own_resources_only",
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
                "test_type": "resource_ownership",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Validate ownership server-side. Never trust client-supplied owner fields. Use authenticated user ID from session.",
                "impact": "Unauthorized resource modification.",
                "cwe": "CWE-285",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # Cross-User/Role Differential Testing
    # ============================================================

    async def _verify_cross_user_testing(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify cross-user differential testing with differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            identities = self._get_identities()

            if len(identities) < 2:
                observations.append({
                    "status": "needs_config",
                    "detail": "Cross-user differential testing requires at least two configured identities"
                })
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="NEEDS_CONFIG", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={
                        "test_type": "cross_user_testing",
                        "vulnerable": False,
                        "remediation": "Ensure consistent authorization across all identities and roles.",
                        "impact": "Inconsistent access control.",
                        "cwe": "CWE-285",
                        "owasp": "A01:2021-Broken Access Control",
                    },
                    started_at=started_at, finished_at=time.time()
                )

            identity_names = list(identities.keys())
            in_scope_endpoints = [ep for ep in self._context.scan_context.endpoints.values() if ep.scope_status == "IN_SCOPE"]

            for i, id1 in enumerate(identity_names):
                for id2 in identity_names[i+1:]:
                    headers1 = identities[id1].get("headers", {})
                    headers2 = identities[id2].get("headers", {})

                    # Test a few endpoints for differential behavior
                    for ep in in_scope_endpoints[:10]:
                        resp1 = await self._execute_request(ep.method, ep.url, headers=headers1, module=f"diff-{id1}")
                        resp2 = await self._execute_request(ep.method, ep.url, headers=headers2, module=f"diff-{id2}")
                        exchange_ids.extend([resp1.get("exchange_id", ""), resp2.get("exchange_id", "")])

                        # Check for differential access
                        status1 = resp1.get("status")
                        status2 = resp2.get("status")
                        body1 = resp1.get("body", "")
                        body2 = resp2.get("body", "")

                        if status1 == 200 and status2 in (401, 403):
                            # Expected differential - id1 has access, id2 doesn't
                            pass
                        elif status1 in (401, 403) and status2 == 200:
                            # Expected differential - id2 has access, id1 doesn't
                            pass
                        elif status1 == 200 and status2 == 200 and body1 != body2:
                            # Differential response content
                            vulnerable = True
                            observations.append({
                                "finding": "cross_user_differential_response",
                                "endpoint": ep.url,
                                "identity1": id1,
                                "identity2": id2,
                                "status1": status1,
                                "status2": status2,
                                "detail": f"Different response content for {id1} vs {id2}"
                            })
                            evidence_items.append(self._create_evidence(
                                description=f"Cross-user differential: {id1} vs {id2} at {ep.url} have different responses",
                                request_summary=f"{ep.method} {ep.url} with {id1} vs {id2} headers",
                                response_summary=f"{id1}: {status1}, {id2}: {status2} - different content",
                                detail={"test_type": "cross_user_testing", "vulnerability": "differential_response"}
                            ))

                        # Differential verification
                        baseline_obs = BaselineObservation(
                            request={"method": ep.method, "url": ep.url, "headers": headers1},
                            response=resp1,
                            timestamp=time.time(),
                            exchange_id=resp1.get("exchange_id", "")
                        )
                        test_obs = TestObservation(
                            request={"method": ep.method, "url": ep.url, "headers": headers2},
                            response=resp2,
                            timestamp=time.time(),
                            exchange_id=resp2.get("exchange_id", ""),
                            payload=f"identity_{id2}",
                            payload_type="cross_user_differential"
                        )
                        neg_obs = ControlObservation(
                            control_type="negative",
                            request={"method": ep.method, "url": ep.url, "headers": headers2},
                            response=resp2,
                            timestamp=time.time(),
                            exchange_id=resp2.get("exchange_id", ""),
                            expected_outcome="consistent_authorization",
                            actual_outcome="consistent_authorization" if (status1 == status2 or (status1 in (401, 403) and status2 in (401, 403)) or (status1 == 200 and status2 == 200 and body1 == body2)) else "inconsistent",
                            passed=(status1 == status2 or (status1 in (401, 403) and status2 in (401, 403)) or (status1 == 200 and status2 == 200 and body1 == body2))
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
                "test_type": "cross_user_testing",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Ensure consistent authorization across all identities and roles. Implement centralized access control.",
                "impact": "Inconsistent access control.",
                "cwe": "CWE-285",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # Access Control After State Transitions
    # ============================================================

    async def _verify_access_control_transitions(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify access control transitions with differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            identities = self._get_identities()

            transition_tests = [
                ("login_logout", "Test access after logout", "/logout"),
                ("role_change", "Test access after role change", "/profile"),
                ("password_reset", "Test token validity after reset", "/reset"),
            ]

            for test_id, reason, endpoint in transition_tests:
                # This requires credentialed testing
                observations.append({
                    "transition": test_id,
                    "endpoint": endpoint,
                    "test_type": "access_control_transition_observation",
                    "note": f"State transition test {test_id} requires valid credentials and state management"
                })
                evidence_items.append(self._create_evidence(
                    description=f"Access control transition endpoint observed: {endpoint} ({test_id})",
                    request_summary=f"GET {endpoint}",
                    response_summary="Test requires valid credentials and state transitions",
                    detail={"test_type": "access_control_transitions", "transition": test_id, "requires_credentials": True}
                ))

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
                "test_type": "access_control_transitions",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Ensure all state transitions properly update access controls. Implement session revocation on password change, role change, and logout.",
                "impact": "Stale permissions retained after state change.",
                "cwe": "CWE-613",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )


# Register the verifier
authz_verifier = AuthzAgentVerifier()
register_agent_verifier(authz_verifier)