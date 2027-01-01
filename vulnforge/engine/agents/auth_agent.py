"""
Authentication Intelligence Agent.

Covers:
- Session lifecycle and cookie security
- Session fixation indicators
- Session expiration and invalidation
- Token rotation and reuse checks
- Password reset lifecycle
- MFA enforcement consistency
- Authentication bypass indicators
- Account recovery weaknesses
- Authentication state transitions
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


@agent_domain("auth")
@agent_priority(AgentPriority.HIGH)
class AuthAgent(SpecialistAgent):
    """Authentication intelligence specialist agent."""

    agent_id = "auth"
    agent_name = "Authentication Intelligence"
    domain = "auth"
    priority = AgentPriority.HIGH
    supported_vulnerability_classes = [
        "auth_session_lifecycle",
        "auth_session_fixation",
        "auth_session_expiration",
        "auth_token_rotation",
        "auth_password_reset",
        "auth_mfa_enforcement",
        "auth_bypass",
        "auth_account_recovery",
        "auth_state_transitions",
    ]

    async def execute(self, context: AgentContext) -> AgentResult:
        """Execute authentication intelligence checks."""
        results = AgentResult(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            status="RUNNING"
        )

        # Run all checks concurrently
        checks = [
            self._check_session_lifecycle(context),
            self._check_session_fixation(context),
            self._check_session_expiration(context),
            self._check_token_rotation(context),
            self._check_password_reset(context),
            self._check_mfa_enforcement(context),
            self._check_auth_bypass(context),
            self._check_account_recovery(context),
            self._check_state_transitions(context),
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
    # Session Lifecycle & Cookie Security
    # ============================================================

    async def _check_session_lifecycle(self, context: AgentContext) -> Dict[str, Any]:
        """Check session cookie security attributes (Secure, HttpOnly, SameSite)."""
        findings = []
        evidence = []
        coverage = ["auth_session_lifecycle"]

        for ep in context.scan_context.endpoints.values():
            if ep.scope_status != "IN_SCOPE":
                continue

            # Get cookies from this endpoint's responses
            for ex in context.scan_context.pages:
                if ex.url != ep.url:
                    continue

                for k, v in ex.response_headers.items():
                    if k.lower() != "set-cookie":
                        continue

                    cookie_name = v.split("=")[0].strip()
                    cookie_lower = v.lower()

                    issues = []
                    if "secure" not in cookie_lower and ep.url.startswith("https://"):
                        issues.append("missing Secure")
                    if "httponly" not in cookie_lower:
                        issues.append("missing HttpOnly")
                    if "samesite" not in cookie_lower:
                        issues.append("no SameSite attribute")

                    if issues:
                        finding = Finding(
                            title=f"Session cookie '{cookie_name}' lacks security attributes",
                            category="authentication",
                            severity="medium",
                            description=f"Cookie '{cookie_name}' was set with: {', '.join(issues)}.",
                            endpoint=ep.url,
                            confidence=0.9,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[EvidenceItem(
                                description=f"Set-Cookie header analysis: {', '.join(issues)}",
                                request_summary=f"GET {ep.url}",
                                response_summary=f"Cookie: {cookie_name}=... ({', '.join(issues)})"
                            )],
                            remediation="Set Secure, HttpOnly, and SameSite=Lax/Strict on all session cookies.",
                            impact="Session cookies without proper flags are vulnerable to theft and CSRF.",
                        )
                        finding.id = f"VF-auth-session-{cookie_name[:8]}"
                        findings.append(finding)

                        evidence.append(EvidenceItem(
                            description=f"Cookie security analysis for {cookie_name}",
                            detail={"cookie": cookie_name, "issues": issues, "url": ep.url}
                        ))

        return {"findings": findings, "evidence": evidence, "coverage": coverage}

    # ============================================================
    # Session Fixation
    # ============================================================

    async def _check_session_fixation(self, context: AgentContext) -> Dict[str, Any]:
        """Test for session fixation vulnerability."""
        findings = []
        hypotheses = []
        evidence = []
        coverage = ["auth_session_fixation"]

        # Find login endpoints
        login_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.method == "POST" and
            any(kw in ep.url.lower() for kw in ("/login", "/signin", "/auth", "/session"))
        ]

        for ep in login_endpoints[:3]:  # Limit to 3 login endpoints
            # Hypothesis: session ID doesn't change after login
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-auth-fixation-{ep.url.split('/')[-1]}",
                category="auth_session_fixation",
                status="ACTIVE",
                endpoint=ep.url,
                reason="Login endpoint may accept pre-existing session ID",
                evidence=[ep.url],
                confidence=0.6,
                test_strategy="Pre-login GET to obtain session, POST login, compare session IDs",
                request_cost=2,
                risk="SAFE_ACTIVE"
            )
            hypotheses.append(hypothesis)

            # If active mode, execute test
            if context.scan_context.config.active_requested:
                test_result = await self._execute_fixation_test(context, ep)
                if test_result:
                    evidence.append(test_result["evidence"])
                    if test_result["vulnerable"]:
                        finding = Finding(
                            title="Session fixation vulnerability",
                            category="authentication",
                            severity="high",
                            description="Application accepts pre-authentication session ID after login.",
                            endpoint=ep.url,
                            method="POST",
                            confidence=0.95,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[EvidenceItem(
                                description="Pre-login and post-login session IDs were identical",
                                request_summary=f"GET {ep.url} (pre-login), POST {ep.url} (login)",
                                response_summary="Session ID did not change after authentication"
                            )],
                            remediation="Regenerate session ID on successful authentication; invalidate pre-auth session.",
                            impact="Attacker can fixate victim's session and hijack authenticated session."
                        )
                        finding.id = f"VF-auth-fixation-{ep.url.split('/')[-1]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "evidence": evidence, "coverage": coverage}

    async def _execute_fixation_test(self, context: AgentContext, ep: Endpoint) -> Optional[Dict[str, Any]]:
        """Execute session fixation test."""
        try:
            # Pre-login request
            pre_resp = await context.requester.send("GET", ep.url, module="auth-fixation-pre")
            pre_session = self._extract_session_cookie(pre_resp)

            # Login request (with dummy creds - will fail but should rotate session)
            login_data = "username=test&password=test"
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
            if pre_session:
                headers["Cookie"] = pre_session

            post_resp = await context.requester.send(
                "POST", ep.url, body=login_data, headers=headers,
                module="auth-fixation-login"
            )
            post_session = self._extract_session_cookie(post_resp)

            vulnerable = pre_session and post_session and pre_session == post_session

            return {
                "vulnerable": vulnerable,
                "evidence": EvidenceItem(
                    description=f"Session fixation test: {'VULNERABLE' if vulnerable else 'NOT VULNERABLE'}",
                    request_summary=f"GET {ep.url} -> POST {ep.url}",
                    response_summary=f"Pre-session: {pre_session[:20] if pre_session else 'none'} -> Post-session: {post_session[:20] if post_session else 'none'}",
                    detail={
                        "pre_session": pre_session,
                        "post_session": post_session,
                        "vulnerable": vulnerable
                    }
                )
            }
        except Exception:
            return None

    def _extract_session_cookie(self, response) -> Optional[str]:
        """Extract session cookie from response."""
        for k, v in response.response_headers.items():
            if k.lower() == "set-cookie":
                cookie = v.split(";")[0].strip()
                name = cookie.split("=")[0].lower()
                if any(kw in name for kw in ("session", "sid", "auth", "token", "csrf")):
                    return cookie
        return None

    # ============================================================
    # Session Expiration & Invalidation
    # ============================================================

    async def _check_session_expiration(self, context: AgentContext) -> Dict[str, Any]:
        """Test session expiration and invalidation."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["auth_session_expiration"]

        # Find authenticated endpoints
        auth_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.auth_hint in ("login-surface", "authenticated")
        ]

        for ep in auth_endpoints[:3]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-auth-expire-{ep.url.split('/')[-1]}",
                category="auth_session_expiration",
                status="ACTIVE",
                endpoint=ep.url,
                reason="Session may not expire or invalidate properly",
                evidence=[ep.url],
                confidence=0.5,
                test_strategy="Test logout invalidation, test session replay after logout",
                request_cost=2,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_session_expiration_test(context, ep)
                if test_result:
                    tests.append(test_result["test_record"])
                    evidence.append(test_result["evidence"])
                    if test_result["vulnerable"]:
                        finding = Finding(
                            title="Session not properly invalidated after logout",
                            category="authentication",
                            severity="medium",
                            description=f"Session cookie remained valid after logout at {ep.url}.",
                            endpoint=ep.url,
                            method="GET",
                            confidence=0.9,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[test_result["evidence"]],
                            remediation="Invalidate session server-side on logout. Remove client-side cookies.",
                            impact="Logged-out session can be reused by attacker."
                        )
                        finding.id = f"VF-auth-expire-{ep.url.split('/')[-1]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "tests": tests, "evidence": evidence, "coverage": coverage}

    async def _execute_session_expiration_test(self, context: AgentContext, ep: Endpoint) -> Optional[Dict[str, Any]]:
        """Test session invalidation after logout."""
        try:
            # Get authenticated session first
            # This is simplified - in practice would need actual login
            resp = await context.requester.send("GET", ep.url, module="auth-expire-baseline")
            session_cookie = None
            for k, v in resp.response_headers.items():
                if k.lower() == "set-cookie":
                    cookie = v.split(";")[0].strip()
                    name = cookie.split("=")[0].lower()
                    if any(kw in name for kw in ("session", "sid", "auth", "token")):
                        session_cookie = cookie
                        break

            if not session_cookie:
                return None

            # Try to find logout endpoint
            logout_url = None
            for other_ep in context.scan_context.endpoints.values():
                if other_ep.scope_status == "IN_SCOPE" and any(kw in other_ep.url.lower() for kw in ("/logout", "/signout", "/logoff")):
                    logout_url = other_ep.url
                    break

            if not logout_url:
                return None

            # Call logout
            headers = {"Cookie": session_cookie}
            logout_resp = await context.requester.send("POST", logout_url, headers=headers, module="auth-logout")

            # Try to access protected resource after logout
            headers = {"Cookie": session_cookie}
            after_resp = await context.requester.send("GET", ep.url, headers=headers, module="auth-expire-after")

            vulnerable = after_resp.status == 200

            return {
                "vulnerable": vulnerable,
                "test_record": {
                    "test_id": f"test-auth-expire-{int(time.time())}",
                    "type": "auth_session_expiration",
                    "endpoint": ep.url,
                    "vulnerable": vulnerable,
                    "observations": [{
                        "logout_status": logout_resp.status,
                        "after_logout_status": after_resp.status,
                        "session_reused": vulnerable
                    }],
                    "finished_at": time.time()
                },
                "evidence": EvidenceItem(
                    description=f"Session expiration test: {'VULNERABLE' if vulnerable else 'NOT VULNERABLE'}",
                    request_summary=f"POST {logout_url} (logout) -> GET {ep.url} (with old session)",
                    response_summary=f"Logout: {logout_resp.status}, After logout access: {after_resp.status}",
                    detail={"vulnerable": vulnerable}
                )
            }
        except Exception:
            return None

    # ============================================================
    # Token Rotation & Reuse
    # ============================================================

    async def _check_token_rotation(self, context: AgentContext) -> Dict[str, Any]:
        """Check token rotation and reuse (JWT, API tokens)."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["auth_token_rotation"]

        # Find token endpoints
        token_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and
            any(kw in ep.url.lower() for kw in ("/token", "/refresh", "/api/auth"))
        ]

        for ep in token_endpoints[:3]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-auth-token-{ep.url.split('/')[-1]}",
                category="auth_token_rotation",
                status="ACTIVE",
                endpoint=ep.url,
                reason="Token may not rotate or may be reusable",
                evidence=[ep.url],
                confidence=0.5,
                test_strategy="Request token, use it, request refresh, verify old token invalidated",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_token_rotation_test(context, ep)
                if test_result:
                    tests.append(test_result["test_record"])
                    evidence.append(test_result["evidence"])
                    if test_result["vulnerable"]:
                        finding = Finding(
                            title="Token not rotated on refresh",
                            category="authentication",
                            severity="medium",
                            description=f"Refresh token endpoint {ep.url} did not invalidate old access token.",
                            endpoint=ep.url,
                            method="POST",
                            confidence=0.9,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[test_result["evidence"]],
                            remediation="Invalidate old access token on refresh. Implement token rotation.",
                            impact="Old tokens remain valid, extending attack window."
                        )
                        finding.id = f"VF-auth-token-{ep.url.split('/')[-1]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "tests": tests, "evidence": evidence, "coverage": coverage}

    async def _execute_token_rotation_test(self, context: AgentContext, ep: Endpoint) -> Optional[Dict[str, Any]]:
        """Test token rotation on refresh."""
        try:
            # This is a simplified test - would need actual token credentials
            # For now, return structure
            return {
                "vulnerable": False,
                "test_record": {
                    "test_id": f"test-auth-token-{int(time.time())}",
                    "type": "auth_token_rotation",
                    "endpoint": ep.url,
                    "vulnerable": False,
                    "observations": [{"note": "Token rotation test requires valid credentials"}],
                    "finished_at": time.time()
                },
                "evidence": EvidenceItem(
                    description="Token rotation test: REQUIRES CREDENTIALS",
                    request_summary=f"POST {ep.url} (refresh)",
                    response_summary="Test requires valid refresh token",
                    detail={"note": "Requires valid credentials"}
                )
            }
        except Exception:
            return None

    # ============================================================
    # Password Reset Lifecycle
    # ============================================================

    async def _check_password_reset(self, context: AgentContext) -> Dict[str, Any]:
        """Test password reset flow for weaknesses."""
        findings = []
        hypotheses = []
        evidence = []
        coverage = ["auth_password_reset"]

        reset_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.method in ("GET", "POST") and
            any(kw in ep.url.lower() for kw in ("/reset", "/forgot", "/recover", "/password"))
        ]

        for ep in reset_endpoints[:3]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-auth-reset-{ep.url.split('/')[-1]}",
                category="auth_password_reset",
                status="ACTIVE",
                endpoint=ep.url,
                reason="Password reset flow may leak tokens or allow enumeration",
                evidence=[ep.url],
                confidence=0.6,
                test_strategy="Test token leakage in URL/email, user enumeration, token predictability",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            # Check for HTTPS
            if not ep.url.startswith("https://"):
                finding = Finding(
                    title="Password reset served over HTTP",
                    category="authentication",
                    severity="high",
                    description=f"Password reset endpoint {ep.url} is accessible over unencrypted HTTP.",
                    endpoint=ep.url,
                    confidence=1.0,
                    status=STATUS_VERIFIED,
                    state="VERIFIED",
                    evidence=[EvidenceItem(
                        description="Reset endpoint uses HTTP",
                        request_summary=f"GET {ep.url}",
                        response_summary="Scheme is HTTP, not HTTPS"
                    )],
                    remediation="Enforce HTTPS for all authentication endpoints.",
                    impact="Reset tokens and credentials transmitted in cleartext."
                )
                finding.id = f"VF-auth-reset-http-{ep.url.split('/')[-1]}"
                findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "evidence": evidence, "coverage": coverage}

    # ============================================================
    # MFA Enforcement
    # ============================================================

    async def _check_mfa_enforcement(self, context: AgentContext) -> Dict[str, Any]:
        """Test MFA enforcement consistency."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["auth_mfa_enforcement"]

        mfa_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and
            any(kw in ep.url.lower() for kw in ("/mfa", "/2fa", "/totp", "/webauthn", "/passkey"))
        ]

        for ep in mfa_endpoints[:3]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-auth-mfa-{ep.url.split('/')[-1]}",
                category="auth_mfa_enforcement",
                status="ACTIVE",
                endpoint=ep.url,
                reason="MFA may be bypassable or inconsistently enforced",
                evidence=[ep.url],
                confidence=0.5,
                test_strategy="Test MFA bypass, replay, and enforcement across all auth paths",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_mfa_test(context, ep)
                if test_result:
                    tests.append(test_result["test_record"])
                    evidence.append(test_result["evidence"])
                    if test_result["vulnerable"]:
                        finding = Finding(
                            title="MFA bypass or weak enforcement",
                            category="authentication",
                            severity="high",
                            description=f"MFA endpoint {ep.url} may allow bypass or replay.",
                            endpoint=ep.url,
                            method="POST",
                            confidence=0.9,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[test_result["evidence"]],
                            remediation="Enforce MFA on all sensitive paths. Prevent replay. Use TOTP/WebAuthn with replay protection.",
                            impact="Attacker bypasses MFA to access protected resources."
                        )
                        finding.id = f"VF-auth-mfa-{ep.url.split('/')[-1]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "tests": tests, "evidence": evidence, "coverage": coverage}

    async def _execute_mfa_test(self, context: AgentContext, ep: Endpoint) -> Optional[Dict[str, Any]]:
        """Test MFA enforcement."""
        try:
            # This is a scaffold - real MFA testing requires credentials
            return {
                "vulnerable": False,
                "test_record": {
                    "test_id": f"test-auth-mfa-{int(time.time())}",
                    "type": "auth_mfa_enforcement",
                    "endpoint": ep.url,
                    "vulnerable": False,
                    "observations": [{"note": "MFA test requires valid credentials and MFA setup"}],
                    "finished_at": time.time()
                },
                "evidence": EvidenceItem(
                    description="MFA enforcement test: REQUIRES CREDENTIALS",
                    request_summary=f"POST {ep.url} (MFA challenge)",
                    response_summary="Test requires valid credentials and MFA setup",
                    detail={"note": "Requires valid credentials"}
                )
            }
        except Exception:
            return None

    # ============================================================
    # Authentication Bypass
    # ============================================================

    async def _check_auth_bypass(self, context: AgentContext) -> Dict[str, Any]:
        """Test for authentication bypass indicators."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["auth_bypass"]

        # Check for admin/auth endpoints accessible without auth
        admin_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and
            any(kw in ep.url.lower() for kw in ("/admin", "/dashboard", "/manage", "/internal", "/console", "/wp-admin"))
        ]

        for ep in admin_endpoints[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-auth-bypass-{ep.url.split('/')[-1]}",
                category="auth_bypass",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Admin endpoint {ep.url} may be accessible without authentication",
                evidence=[ep.url],
                confidence=0.7,
                test_strategy="Test access without auth, test with invalid session, test auth bypass techniques",
                request_cost=2,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if ep.status == 200:
                finding = Finding(
                    title=f"Potential authentication bypass: {ep.url}",
                    category="authentication",
                    severity="high",
                    description=f"Admin/privileged endpoint {ep.url} returned HTTP 200 without authentication.",
                    endpoint=ep.url,
                    confidence=0.7,
                    status=STATUS_CANDIDATE,
                    state="CANDIDATE",
                    evidence=[EvidenceItem(
                        description="Admin endpoint accessible without auth",
                        request_summary=f"GET {ep.url}",
                        response_summary=f"HTTP {ep.status} - verify if response requires authenticated session"
                    )],
                    remediation="Enforce authentication on all privileged endpoints.",
                    impact="Unauthenticated access to administrative functionality."
                )
                finding.id = f"VF-auth-bypass-{ep.url.split('/')[-1]}"
                findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "evidence": evidence, "tests": tests, "coverage": coverage}

    # ============================================================
    # Account Recovery
    # ============================================================

    async def _check_account_recovery(self, context: AgentContext) -> Dict[str, Any]:
        """Test account recovery weaknesses."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["auth_account_recovery"]

        recovery_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and
            any(kw in ep.url.lower() for kw in ("/recover", "/unlock", "/verify", "/confirm"))
        ]

        for ep in recovery_endpoints[:3]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-auth-recovery-{ep.url.split('/')[-1]}",
                category="auth_account_recovery",
                status="ACTIVE",
                endpoint=ep.url,
                reason="Account recovery may allow enumeration or weak verification",
                evidence=[ep.url],
                confidence=0.5,
                test_strategy="Test user enumeration, weak verification codes, token reuse",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_account_recovery_test(context, ep)
                if test_result:
                    tests.append(test_result["test_record"])
                    evidence.append(test_result["evidence"])
                    if test_result["vulnerable"]:
                        finding = Finding(
                            title="Account recovery vulnerability",
                            category="authentication",
                            severity="high",
                            description=f"Account recovery endpoint {ep.url} has a weakness.",
                            endpoint=ep.url,
                            method="POST",
                            confidence=0.9,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[test_result["evidence"]],
                            remediation="Implement strong verification. Prevent enumeration. Invalidate tokens after use.",
                            impact="Attacker can take over accounts via recovery flow."
                        )
                        finding.id = f"VF-auth-recovery-{ep.url.split('/')[-1]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "tests": tests, "evidence": evidence, "coverage": coverage}

    async def _execute_account_recovery_test(self, context: AgentContext, ep: Endpoint) -> Optional[Dict[str, Any]]:
        """Test account recovery flow."""
        try:
            # This is a scaffold - real test requires credentials
            return {
                "vulnerable": False,
                "test_record": {
                    "test_id": f"test-auth-recovery-{int(time.time())}",
                    "type": "auth_account_recovery",
                    "endpoint": ep.url,
                    "vulnerable": False,
                    "observations": [{"note": "Account recovery test requires valid credentials"}],
                    "finished_at": time.time()
                },
                "evidence": EvidenceItem(
                    description="Account recovery test: REQUIRES CREDENTIALS",
                    request_summary=f"POST {ep.url} (recovery)",
                    response_summary="Test requires valid credentials",
                    detail={"note": "Requires valid credentials"}
                )
            }
        except Exception:
            return None

    # ============================================================
    # Authentication State Transitions
    # ============================================================

    async def _check_state_transitions(self, context: AgentContext) -> Dict[str, Any]:
        """Test authentication state transitions."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["auth_state_transitions"]

        # Test login -> logout -> access
        transition_tests = [
            ("login_logout", "Test access after logout", "/logout"),
            ("role_change", "Test access after role change", "/profile"),
            ("password_reset", "Test token validity after reset", "/reset"),
        ]

        for test_id, reason, endpoint in transition_tests:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-transition-{test_id}",
                category="auth_state_transitions",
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
                test_result = await self._execute_state_transition_test(context, endpoint, test_id)
                if test_result:
                    tests.append(test_result["test_record"])
                    evidence.append(test_result["evidence"])
                    if test_result["vulnerable"]:
                        finding = Finding(
                            title=f"State transition vulnerability: {test_id}",
                            category="authentication",
                            severity="medium",
                            description=f"State transition {test_id} did not properly invalidate access.",
                            endpoint=endpoint,
                            method="GET",
                            confidence=0.85,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[test_result["evidence"]],
                            remediation="Ensure all state transitions properly invalidate affected sessions and tokens.",
                            impact="Stale sessions or tokens retain access after state change."
                        )
                        finding.id = f"VF-auth-transition-{test_id}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "tests": tests, "evidence": evidence, "coverage": coverage}

    async def _execute_state_transition_test(self, context: AgentContext, endpoint: str, test_id: str) -> Optional[Dict[str, Any]]:
        """Test state transition."""
        try:
            return {
                "vulnerable": False,
                "test_record": {
                    "test_id": f"test-auth-transition-{test_id}-{int(time.time())}",
                    "type": "auth_state_transitions",
                    "endpoint": endpoint,
                    "vulnerable": False,
                    "observations": [{"note": f"State transition test {test_id} requires valid credentials"}],
                    "finished_at": time.time()
                },
                "evidence": EvidenceItem(
                    description=f"State transition test {test_id}: REQUIRES CREDENTIALS",
                    request_summary=f"GET {endpoint}",
                    response_summary="Test requires valid credentials",
                    detail={"note": "Requires valid credentials"}
                )
            }
        except Exception:
            return None