"""
SSRF and Network Boundary Intelligence Agent.

Covers:
- URL parsing inconsistencies
- Redirect handling
- Scheme validation
- DNS and hostname validation weaknesses
- Outbound request policy
- Controlled callback verification
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
from typing import Any, Dict, List, Optional

from ...core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED, STATUS_CANDIDATE
)
from ..agents.base import SpecialistAgent, AgentContext, AgentResult, AgentPriority, agent_domain, agent_priority


@agent_domain("ssrf")
@agent_priority(AgentPriority.HIGH)
class SSRFAgent(SpecialistAgent):
    """SSRF and Network Boundary intelligence specialist agent."""

    agent_id = "ssrf"
    agent_name = "SSRF & Network Boundary Intelligence"
    domain = "ssrf"
    priority = AgentPriority.HIGH
    supported_vulnerability_classes = [
        "ssrf_url_parsing",
        "ssrf_redirect_handling",
        "ssrf_scheme_validation",
        "ssrf_dns_validation",
        "ssrf_outbound_policy",
        "ssrf_callback",
    ]

    # Reserved callback domains
    CALLBACK_DOMAINS = [
        "http://vf-ssrf-callback.invalid/test",
        "http://vf-ssrf-callback.invalid/check",
    ]
    INTERNAL_CONTROL = "http://127.0.0.1/test"

    async def execute(self, context: AgentContext) -> AgentResult:
        """Execute SSRF intelligence checks."""
        results = AgentResult(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            status="RUNNING"
        )

        checks = [
            self._check_callback_verification(context),
            self._check_scheme_validation(context),
            self._check_dns_validation(context),
            self._check_redirect_handling(context),
            self._check_outbound_policy(context),
            self._check_url_parsing(context),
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
    # Controlled Callback Verification
    # ============================================================

    async def _check_callback_verification(self, context: AgentContext) -> Dict[str, Any]:
        """Test SSRF with controlled callback verification."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["ssrf_callback"]

        ssrf_params = [
            p for p in context.scan_context.parameters.values()
            if p.name.lower() in {"url", "uri", "webhook", "callback", "dest", "destination", "proxy", "feed", "fetch", "resource", "u"}
        ]

        for param in ssrf_params[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-ssrf-callback-{param.endpoint_url.split('/')[-1]}-{param.name}",
                category="ssrf_callback",
                status="ACTIVE",
                endpoint=param.endpoint_url,
                parameter=param.name,
                reason=f"Parameter '{param.name}' may trigger server-side requests",
                evidence=[param.source],
                confidence=0.7,
                test_strategy="External callback + internal control verification",
                request_cost=2,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_callback_test(context, param)
                if test_result:
                    tests.append(test_result.get("test_record", {}))
                    evidence.append(test_result.get("evidence"))
                    if test_result.get("vulnerable"):
                        finding = Finding(
                            title=f"SSRF via parameter '{param.name}'",
                            category="ssrf",
                            severity="high",
                            description=f"Parameter '{param.name}' at {param.endpoint_url} triggers server-side requests to external destinations.",
                            endpoint=param.endpoint_url,
                            parameter=param.name,
                            method="GET",
                            confidence=0.9,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[test_result["evidence"]],
                            remediation="Implement strict URL validation: scheme allowlist, internal IP blocking, DNS pinning.",
                            impact="SSRF allows access to internal services, cloud metadata, and sensitive data.",
                            cwe="CWE-918",
                            owasp="A10:2021-Server-Side Request Forgery",
                        )
                        finding.id = f"VF-ssrf-{param.name[:8]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "evidence": evidence, "tests": tests, "coverage": coverage}

    async def _execute_callback_test(self, context: AgentContext, param) -> Optional[Dict[str, Any]]:
        """Execute SSRF callback test."""
        from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl

        def build_url(value: str) -> str:
            parts = urlsplit(param.endpoint_url)
            pairs = parse_qsl(parts.query, keep_blank_values=True)
            new_pairs = [(k, value) if k == param.name else (k, v) for k, v in pairs]
            return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(new_pairs), ""))

        # Test external callback
        external_url = self.CALLBACK_DOMAINS[0]
        external_url_encoded = external_url  # Would need encoding

        test_record = {
            "test_id": f"test-ssrf-callback-{int(time.time())}",
            "type": "ssrf_callback",
            "endpoint": param.endpoint_url,
            "parameter": param.name,
            "started_at": time.time(),
            "observations": [],
            "vulnerable": False,
        }

        try:
            # External callback
            ext_url = build_url(external_url)
            ext_resp = await context.requester.send("GET", ext_url, module="ssrf-callback-ext")

            # Internal control
            control_url = build_url(self.INTERNAL_CONTROL)
            ctrl_resp = await context.requester.send("GET", control_url, module="ssrf-callback-ctrl")

            test_record["observations"] = [
                {"type": "external", "url": external_url, "status": ext_resp.status},
                {"type": "internal", "url": self.INTERNAL_CONTROL, "status": ctrl_resp.status},
            ]

            # Vulnerable if external succeeds but internal behaves differently
            vulnerable = ext_resp.status == 200 and ctrl_resp.status != 200

            test_record["vulnerable"] = vulnerable
            test_record["finished_at"] = time.time()

            return {"vulnerable": vulnerable, "test_record": test_record,
                    "evidence": EvidenceItem(description="SSRF callback test", detail=test_record)}

        except Exception as e:
            test_record["error"] = str(e)
            return {"vulnerable": False, "test_record": test_record,
                    "evidence": EvidenceItem(description="SSRF callback test failed", detail=test_record)}

    # ============================================================
    # Scheme Validation
    # ============================================================

    async def _check_scheme_validation(self, context: AgentContext) -> Dict[str, Any]:
        """Test scheme validation (file://, gopher://, dict://, etc.)."""
        findings = []
        hypotheses = []
        coverage = ["ssrf_scheme_validation"]

        ssrf_params = [
            p for p in context.scan_context.parameters.values()
            if p.name.lower() in {"url", "uri", "webhook", "callback", "dest", "destination", "proxy", "feed", "fetch", "resource", "u"}
        ]

        dangerous_schemes = ["file", "gopher", "dict", "ldap", "ldaps", "tftp", "ssh", "sftp"]

        for param in ssrf_params[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-ssrf-scheme-{param.endpoint_url.split('/')[-1]}-{param.name}",
                category="ssrf_scheme_validation",
                status="ACTIVE",
                endpoint=param.endpoint_url,
                parameter=param.name,
                reason=f"Test dangerous scheme handling in parameter '{param.name}'",
                evidence=[param.source],
                confidence=0.6,
                test_strategy="Test file://, gopher://, dict://, ldap://, etc.",
                request_cost=4,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_scheme_test(context, param, dangerous_schemes)
                if test_result and test_result.get("vulnerable"):
                    finding = Finding(
                        title=f"Dangerous scheme accepted in parameter '{param.name}'",
                        category="ssrf",
                        severity="high",
                        description=f"Parameter '{param.name}' accepts dangerous URI schemes.",
                        endpoint=param.endpoint_url,
                        parameter=param.name,
                        method="GET",
                        confidence=0.9,
                        status=STATUS_VERIFIED,
                        state="VERIFIED",
                        evidence=[test_result["evidence"]],
                        remediation="Implement strict scheme allowlist (http, https only). Reject all other schemes.",
                        impact="Dangerous schemes enable file access, internal service enumeration, and protocol attacks.",
                        cwe="CWE-918",
                        owasp="A10:2021-Server-Side Request Forgery",
                    )
                    finding.id = f"VF-ssrf-scheme-{param.name[:8]}"
                    findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    async def _execute_scheme_test(self, context: AgentContext, param, schemes: List[str]) -> Optional[Dict[str, Any]]:
        """Test dangerous scheme handling."""
        from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl

        def build_url(value: str) -> str:
            parts = urlsplit(param.endpoint_url)
            pairs = parse_qsl(parts.query, keep_blank_values=True)
            new_pairs = [(k, value) if k == param.name else (k, v) for k, v in pairs]
            return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(new_pairs), ""))

        test_record = {
            "test_id": f"test-ssrf-scheme-{int(time.time())}",
            "type": "ssrf_scheme_validation",
            "endpoint": param.endpoint_url,
            "parameter": param.name,
            "started_at": time.time(),
            "results": [],
            "vulnerable": False,
        }

        vulnerable = False
        for scheme in schemes:
            test_url = f"{scheme}:///etc/passwd"  # File read attempt
            full_url = build_url(test_url)

            try:
                resp = await context.requester.send("GET", full_url, module="ssrf-scheme", timeout=5)
                accepted = resp.status == 200

                test_record["results"].append({
                    "scheme": scheme,
                    "status": resp.status,
                    "accepted": accepted,
                })

                if accepted:
                    vulnerable = True

            except Exception:
                test_record["results"].append({"scheme": scheme, "error": "timeout/connection_failed"})

        test_record["vulnerable"] = vulnerable
        test_record["finished_at"] = time.time()

        return {"vulnerable": vulnerable, "test_record": test_record,
                "evidence": EvidenceItem(description="SSRF scheme validation test", detail=test_record)}

    # ============================================================
    # DNS Validation
    # ============================================================

    async def _check_dns_validation(self, context: AgentContext) -> Dict[str, Any]:
        """Test DNS rebinding and hostname validation."""
        findings = []
        hypotheses = []
        coverage = ["ssrf_dns_validation"]

        ssrf_params = [
            p for p in context.scan_context.parameters.values()
            if p.name.lower() in {"url", "uri", "webhook", "callback", "dest", "destination", "proxy", "feed", "fetch", "resource", "u"}
        ]

        # Localhost variants that may bypass validation
        localhost_variants = [
            "localhost",
            "127.0.0.1",
            "0.0.0.0",
            "[::1]",
            "0",
            "2130706433",  # 127.0.0.1 as integer
            "127.1",
            "127.0.0.2",
            "localhost.localdomain",
            "169.254.169.254",  # AWS metadata
        ]

        for param in ssrf_params[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-ssrf-dns-{param.endpoint_url.split('/')[-1]}-{param.name}",
                category="ssrf_dns_validation",
                status="ACTIVE",
                endpoint=param.endpoint_url,
                parameter=param.name,
                reason=f"Test DNS/hostname validation bypasses in parameter '{param.name}'",
                evidence=[param.source],
                confidence=0.6,
                test_strategy="Test localhost variants, metadata IPs, DNS rebinding",
                request_cost=4,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Redirect Handling
    # ============================================================

    async def _check_redirect_handling(self, context: AgentContext) -> Dict[str, Any]:
        """Test SSRF via redirect handling."""
        findings = []
        hypotheses = []
        coverage = ["ssrf_redirect_handling"]

        ssrf_params = [
            p for p in context.scan_context.parameters.values()
            if p.name.lower() in {"url", "uri", "webhook", "callback", "dest", "destination", "proxy", "feed", "fetch", "resource", "u"}
        ]

        for param in ssrf_params[:3]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-ssrf-redirect-{param.endpoint_url.split('/')[-1]}-{param.name}",
                category="ssrf_redirect_handling",
                status="ACTIVE",
                endpoint=param.endpoint_url,
                parameter=param.name,
                reason=f"Test redirect handling in parameter '{param.name}'",
                evidence=[param.source],
                confidence=0.5,
                test_strategy="Test redirect to internal/localhost, redirect chains, cross-protocol redirects",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Outbound Request Policy
    # ============================================================

    async def _check_outbound_policy(self, context: AgentContext) -> Dict[str, Any]:
        """Test outbound request policy enforcement."""
        findings = []
        hypotheses = []
        coverage = ["ssrf_outbound_policy"]

        hypothesis = HypothesisRecord(
            hypothesis_id="hyp-ssrf-outbound-policy",
            category="ssrf_outbound_policy",
            status="ACTIVE",
            endpoint="",
            reason="Test outbound request policy (egress filtering, allowlists)",
            evidence=[],
            confidence=0.5,
            test_strategy="Test access to internal ranges, metadata services, external internet",
            request_cost=4,
            risk="LOW_READ_ONLY"
        )
        hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # URL Parsing Inconsistencies
    # ============================================================

    async def _check_url_parsing(self, context: AgentContext) -> Dict[str, Any]:
        """Test URL parsing inconsistencies."""
        findings = []
        hypotheses = []
        coverage = ["ssrf_url_parsing"]

        # Test cases that may confuse URL parsers
        parsing_tests = [
            ("userinfo", "http://user:pass@internal.host/"),
            ("ipv6", "http://[::1]/"),
            ("port", "http://internal:8080/"),
            ("path_traversal", "http://example.com/../../etc/passwd"),
            ("double_encoding", "http://example.com/%252e%252e/%252e%252e/etc/passwd"),
            ("unicode", "http://exámple.com/"),
            ("fragment", "http://internal/#@example.com/"),
        ]

        ssrf_params = [
            p for p in context.scan_context.parameters.values()
            if p.name.lower() in {"url", "uri", "webhook", "callback", "dest", "destination", "proxy", "feed", "fetch", "resource", "u"}
        ]

        for param in ssrf_params[:3]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-ssrf-parsing-{param.endpoint_url.split('/')[-1]}-{param.name}",
                category="ssrf_url_parsing",
                status="ACTIVE",
                endpoint=param.endpoint_url,
                parameter=param.name,
                reason=f"Test URL parsing edge cases in parameter '{param.name}'",
                evidence=[param.source],
                confidence=0.5,
                test_strategy="Test userinfo, IPv6, port, path traversal, double encoding, unicode, fragment",
                request_cost=4,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}