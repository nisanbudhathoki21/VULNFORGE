"""
Cryptography Intelligence Agent.

Covers:
- TLS configuration
- Weak cryptographic algorithms
- Insecure randomness indicators
- Secret management
- Token and key lifecycle
- Insecure storage
- Cookie security
"""
from __future__ import annotations

import asyncio
import re
import ssl
import time
from typing import Any, Dict, List, Optional

from ...core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED, STATUS_CANDIDATE
)
from ..agents.base import SpecialistAgent, AgentContext, AgentResult, AgentPriority, agent_domain, agent_priority


@agent_domain("crypto")
@agent_priority(AgentPriority.HIGH)
class CryptoAgent(SpecialistAgent):
    """Cryptography intelligence specialist agent."""

    agent_id = "crypto"
    agent_name = "Cryptography Intelligence"
    domain = "crypto"
    priority = AgentPriority.HIGH
    supported_vulnerability_classes = [
        "crypto_tls_config",
        "crypto_weak_algo",
        "crypto_insecure_random",
        "crypto_secret_mgmt",
        "crypto_token_lifecycle",
        "crypto_insecure_storage",
        "crypto_cookie_security",
    ]

    async def execute(self, context: AgentContext) -> AgentResult:
        """Execute cryptography intelligence checks."""
        results = AgentResult(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            status="RUNNING"
        )

        checks = [
            self._check_tls_config(context),
            self._check_weak_algorithms(context),
            self._check_insecure_randomness(context),
            self._check_secret_management(context),
            self._check_token_lifecycle(context),
            self._check_insecure_storage(context),
            self._check_cookie_security(context),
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
    # TLS Configuration
    # ============================================================

    async def _check_tls_config(self, context: AgentContext) -> Dict[str, Any]:
        """Test TLS configuration."""
        findings = []
        hypotheses = []
        evidence = []
        coverage = ["crypto_tls_config"]

        # Only test HTTPS endpoints
        https_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.url.startswith("https://")
        ]

        for ep in https_endpoints[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-crypto-tls-{ep.url.split('/')[-1]}",
                category="crypto_tls_config",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Test TLS configuration for {ep.url}",
                evidence=[ep.url],
                confidence=0.7,
                test_strategy="Test TLS versions, cipher suites, certificate validation, HSTS, certificate transparency",
                request_cost=2,
                risk="PASSIVE"
            )
            hypotheses.append(hypothesis)

            # Check for HSTS
            for page in context.scan_context.pages:
                if page.url == ep.url:
                    hsts = page.headers.get("strict-transport-security", "")
                    if not hsts:
                        finding = Finding(
                            title=f"Missing HSTS header: {ep.url}",
                            category="crypto",
                            severity="medium",
                            description=f"HTTPS endpoint {ep.url} does not set Strict-Transport-Security header.",
                            endpoint=ep.url,
                            confidence=0.9,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[EvidenceItem(
                                description="HSTS header missing",
                                request_summary=f"GET {ep.url}",
                                response_summary="No Strict-Transport-Security header"
                            )],
                            remediation="Implement HSTS with appropriate max-age, includeSubDomains, and preload.",
                            impact="Downgrade attacks possible; users may access site over HTTP.",
                            cwe="CWE-523",
                            owasp="A05:2021-Security Misconfiguration",
                        )
                        finding.id = f"VF-crypto-hsts-{ep.url.split('/')[-1]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "evidence": evidence, "coverage": coverage}

    # ============================================================
    # Weak Cryptographic Algorithms
    # ============================================================

    async def _check_weak_algorithms(self, context: AgentContext) -> Dict[str, Any]:
        """Check for weak cryptographic algorithms."""
        findings = []
        hypotheses = []
        coverage = ["crypto_weak_algo"]

        # Check for weak ciphers in TLS (would need active TLS scan)
        # Check for weak hashes in cookies/tokens
        # Check for weak algorithms in JWTs

        hypothesis = HypothesisRecord(
            hypothesis_id="hyp-crypto-weak-algo",
            category="crypto_weak_algo",
            status="ACTIVE",
            endpoint="",
            reason="Test for weak cryptographic algorithms (MD5, SHA1, RC4, DES, 3DES, etc.)",
            evidence=[],
            confidence=0.5,
            test_strategy="Analyze certificates, tokens, cookies for weak algorithms",
            request_cost=2,
            risk="PASSIVE"
        )
        hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Insecure Randomness
    # ============================================================

    async def _check_insecure_randomness(self, context: AgentContext) -> Dict[str, Any]:
        """Check for insecure randomness in tokens/IDs."""
        findings = []
        hypotheses = []
        coverage = ["crypto_insecure_random"]

        # Check session IDs, tokens, CSRF tokens for entropy
        random_params = [
            p for p in context.scan_context.parameters.values()
            if p.name.lower() in {"token", "csrf", "nonce", "state", "session", "id", "uuid"}
        ]

        for param in random_params[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-crypto-random-{param.endpoint_url.split('/')[-1]}-{param.name}",
                category="crypto_insecure_random",
                status="ACTIVE",
                endpoint=param.endpoint_url,
                parameter=param.name,
                reason=f"Parameter '{param.name}' may use weak randomness",
                evidence=[param.source],
                confidence=0.5,
                test_strategy="Analyze entropy, predictability, collision resistance",
                request_cost=2,
                risk="PASSIVE"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Secret Management
    # ============================================================

    async def _check_secret_management(self, context: AgentContext) -> Dict[str, Any]:
        """Check secret management practices."""
        findings = []
        hypotheses = []
        coverage = ["crypto_secret_mgmt"]

        # Check for secrets in client-side code
        js_findings = getattr(context.scan_context, "js_findings", [])
        secret_findings = [f for f in js_findings if f.get("kind") == "secret_like"]

        for secret in secret_findings:
            finding = Finding(
                title=f"Potential secret in client-side code: {secret.get('detail', '')[:50]}",
                category="crypto",
                severity="high",
                description=f"Secret-like pattern found in JavaScript: {secret.get('source')}",
                endpoint=secret.get("url", ""),
                confidence=0.7,
                status=STATUS_CANDIDATE,
                state="CANDIDATE",
                evidence=[EvidenceItem(
                    description="Secret pattern in client-side JavaScript",
                    detail=secret
                )],
                remediation="Never store secrets in client-side code. Use environment variables and secure secret management.",
                impact="Secrets exposed to anyone viewing page source.",
                cwe="CWE-798",
                owasp="A02:2021-Cryptographic Failures",
            )
            finding.id = f"VF-crypto-secret-{secret.get('source', '')[:8]}"
            findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Token & Key Lifecycle
    # ============================================================

    async def _check_token_lifecycle(self, context: AgentContext) -> Dict[str, Any]:
        """Check token and key lifecycle management."""
        findings = []
        hypotheses = []
        coverage = ["crypto_token_lifecycle"]

        token_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and
            any(kw in ep.url.lower() for kw in ("/token", "/jwt", "/oauth", "/apikey", "/key"))
        ]

        for ep in token_endpoints[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-crypto-token-{ep.url.split('/')[-1]}",
                category="crypto_token_lifecycle",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Token/key management endpoint: {ep.url}",
                evidence=[ep.url],
                confidence=0.6,
                test_strategy="Test token rotation, revocation, expiration, key rotation",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Insecure Storage
    # ============================================================

    async def _check_insecure_storage(self, context: AgentContext) -> Dict[str, Any]:
        """Check for insecure storage of secrets."""
        findings = []
        hypotheses = []
        coverage = ["crypto_insecure_storage"]

        # Check for secrets in localStorage, cookies, etc.
        js_findings = getattr(context.scan_context, "js_findings", [])
        storage_patterns = [
            ("localStorage", r"localStorage\.setItem\([\"'](secret|key|token|password|api)[\"']"),
            ("sessionStorage", r"sessionStorage\.setItem\([\"'](secret|key|token|password|api)[\"']"),
        ]

        for storage_name, pattern in storage_patterns:
            matches = [f for f in js_findings if re.search(pattern, f.get("detail", ""), re.I)]
            if matches:
                finding = Finding(
                    title=f"Secret stored in {storage_name}",
                    category="crypto",
                    severity="high",
                    description=f"Secret stored in {storage_name} via client-side code.",
                    confidence=0.8,
                    status=STATUS_VERIFIED,
                    state="VERIFIED",
                    evidence=[EvidenceItem(
                        description=f"Secret in {storage_name}",
                        detail={"matches": [m.get("detail") for m in matches]}
                    )],
                    remediation="Never store secrets in browser storage. Use secure HTTP-only cookies or server-side sessions.",
                    impact="Secrets accessible via XSS or direct storage access.",
                    cwe="CWE-922",
                    owasp="A02:2021-Cryptographic Failures",
                )
                finding.id = f"VF-crypto-storage-{storage_name}"
                findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Cookie Security
    # ============================================================

    async def _check_cookie_security(self, context: AgentContext) -> Dict[str, Any]:
        """Check cookie security attributes."""
        findings = []
        hypotheses = []
        coverage = ["crypto_cookie_security"]

        # This overlaps with AuthAgent but focuses on crypto aspects
        for page in context.scan_context.pages:
            for k, v in page.response_headers.items():
                if k.lower() == "set-cookie":
                    cookie = v
                    name = cookie.split("=")[0].strip()
                    cookie_lower = cookie.lower()

                    issues = []
                    if "secure" not in cookie_lower and page.url.startswith("https://"):
                        issues.append("missing Secure")
                    if "httponly" not in cookie_lower:
                        issues.append("missing HttpOnly")
                    if "samesite" not in cookie_lower:
                        issues.append("no SameSite")

                    if issues:
                        finding = Finding(
                            title=f"Cookie '{name}' lacks security attributes",
                            category="crypto",
                            severity="medium",
                            description=f"Cookie '{name}' was set with: {', '.join(issues)}.",
                            endpoint=page.url,
                            confidence=0.9,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[EvidenceItem(
                                description=f"Cookie security analysis: {', '.join(issues)}",
                                request_summary=f"GET {page.url}",
                                response_summary=f"Cookie: {name} ({', '.join(issues)})"
                            )],
                            remediation="Set Secure, HttpOnly, and SameSite=Lax/Strict on all cookies.",
                            impact="Cookies without proper flags vulnerable to theft and CSRF.",
                            cwe="CWE-614",
                            owasp="A05:2021-Security Misconfiguration",
                        )
                        finding.id = f"VF-crypto-cookie-{name[:8]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}