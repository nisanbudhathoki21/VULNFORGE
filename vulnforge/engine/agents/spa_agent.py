"""
SPA and Browser Intelligence Agent.

Covers:
- JavaScript route discovery
- Dynamic route and endpoint analysis
- Source-map inspection
- Client-side trust assumptions
- Browser storage exposure
- DOM security analysis
- Client-side access-control weaknesses
- Redirect and navigation handling
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Any, Dict, List, Optional

from ...core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED, STATUS_CANDIDATE
)
from ..agents.base import SpecialistAgent, AgentContext, AgentResult, AgentPriority, agent_domain, agent_priority


@agent_domain("spa")
@agent_priority(AgentPriority.HIGH)
class SPAAgent(SpecialistAgent):
    """SPA and Browser intelligence specialist agent."""

    agent_id = "spa"
    agent_name = "SPA & Browser Intelligence"
    domain = "spa"
    priority = AgentPriority.HIGH
    supported_vulnerability_classes = [
        "spa_route_discovery",
        "spa_dynamic_endpoints",
        "spa_sourcemap",
        "spa_client_trust",
        "spa_storage_exposure",
        "spa_dom_security",
        "spa_client_acl",
        "spa_navigation",
    ]

    async def execute(self, context: AgentContext) -> AgentResult:
        """Execute SPA and Browser intelligence checks."""
        results = AgentResult(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            status="RUNNING"
        )

        checks = [
            self._check_route_discovery(context),
            self._check_dynamic_endpoints(context),
            self._check_sourcemap_inspection(context),
            self._check_client_trust_assumptions(context),
            self._check_storage_exposure(context),
            self._check_dom_security(context),
            self._check_client_acl(context),
            self._check_navigation_handling(context),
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
    # JavaScript Route Discovery
    # ============================================================

    async def _check_route_discovery(self, context: AgentContext) -> Dict[str, Any]:
        """Discover client-side routes from JavaScript."""
        findings = []
        hypotheses = []
        evidence = []
        coverage = ["spa_route_discovery"]

        js_findings = getattr(context.scan_context, "js_findings", [])
        spa_routes = [f for f in js_findings if f.get("kind") == "spa_route"]

        for route in spa_routes:
            route_path = route.get("detail", "")
            source = route.get("source", "")

            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-spa-route-{route_path.replace('/', '-')}",
                category="spa_route_discovery",
                status="ACTIVE",
                endpoint=route.get("url", ""),
                parameter=route_path,
                reason=f"Client-side route discovered: {route_path} in {source}",
                evidence=[source],
                confidence=0.7,
                test_strategy="Verify route exists, test authorization, check for sensitive data",
                request_cost=1,
                risk="PASSIVE"
            )
            hypotheses.append(hypothesis)

        if spa_routes:
            evidence.append(EvidenceItem(
                description=f"Discovered {len(spa_routes)} client-side routes",
                detail={"routes": [f.get("detail") for f in spa_routes]}
            ))

        return {"findings": findings, "hypotheses": hypotheses, "evidence": evidence, "coverage": coverage}

    # ============================================================
    # Dynamic Route & Endpoint Analysis
    # ============================================================

    async def _check_dynamic_endpoints(self, context: AgentContext) -> Dict[str, Any]:
        """Analyze dynamically constructed endpoints in JS."""
        findings = []
        hypotheses = []
        evidence = []
        coverage = ["spa_dynamic_endpoints"]

        js_findings = getattr(context.scan_context, "js_findings", [])
        endpoint_hints = [f for f in js_findings if f.get("kind") in ("js_endpoint", "js_path", "fetch", "xhr", "axios")]

        for hint in endpoint_hints:
            endpoint = hint.get("detail", "") or hint.get("url", "")
            source = hint.get("source", "")

            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-spa-dynamic-{endpoint.split('/')[-1] if endpoint else 'unknown'}",
                category="spa_dynamic_endpoints",
                status="ACTIVE",
                endpoint=endpoint,
                reason=f"Dynamically constructed endpoint found in {source}: {endpoint}",
                evidence=[source],
                confidence=0.6,
                test_strategy="Verify endpoint exists, test parameters, check authorization",
                request_cost=2,
                risk="PASSIVE"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "evidence": evidence, "coverage": coverage}

    # ============================================================
    # Source Map Inspection
    # ============================================================

    async def _check_sourcemap_inspection(self, context: AgentContext) -> Dict[str, Any]:
        """Inspect source maps for sensitive information."""
        findings = []
        hypotheses = []
        evidence = []
        coverage = ["spa_sourcemap"]

        js_findings = getattr(context.scan_context, "js_findings", [])
        sourcemaps = [f for f in js_findings if f.get("kind") == "source_map"]

        for sm in sourcemaps:
            sm_url = sm.get("detail", "")

            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-sourcemap-{sm_url.split('/')[-1]}",
                category="spa_sourcemap",
                status="ACTIVE",
                endpoint=sm_url,
                reason=f"Source map reference found: {sm_url}",
                evidence=[sm_url],
                confidence=0.7,
                test_strategy="Download source map, analyze for secrets, original source, comments",
                request_cost=2,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_sourcemap_analysis(context, sm_url)
                if test_result:
                    evidence.append(test_result["evidence"])
                    if test_result["has_secrets"]:
                        finding = Finding(
                            title=f"Secrets in source map: {sm_url}",
                            category="spa",
                            severity="high",
                            description=f"Source map at {sm_url} contains sensitive information.",
                            endpoint=sm_url,
                            confidence=0.9,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[test_result["evidence"]],
                            remediation="Disable source maps in production. Strip comments and secrets from build output.",
                            impact="Source maps expose original source code, comments, and potentially secrets.",
                            cwe="CWE-200",
                            owasp="A01:2021-Broken Access Control",
                        )
                        finding.id = f"VF-sourcemap-{sm_url.split('/')[-1]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "evidence": evidence, "coverage": coverage}

    async def _execute_sourcemap_analysis(self, context: AgentContext, sm_url: str) -> Optional[Dict[str, Any]]:
        """Download and analyze source map."""
        try:
            resp = await context.requester.send("GET", sm_url, module="sourcemap-analysis")
            if resp.status != 200:
                return {"has_secrets": False, "evidence": EvidenceItem(description="Source map not accessible")}

            # Parse source map (simplified)
            try:
                sm_data = json.loads(resp.body)
                sources = sm_data.get("sources", [])
                sources_content = sm_data.get("sourcesContent", [])

                # Check for secrets
                secret_patterns = [
                    (r"(api[_-]?key|secret|token|password)\s*[:=]\s*[\"'][^\"']+[\"']", "API key/secret"),
                    (r"(aws[_-]?access[_-]?key|aws[_-]?secret)\s*[:=]\s*[\"'][^\"']+[\"']", "AWS credentials"),
                    (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private key"),
                ]

                has_secrets = False
                found_secrets = []

                for content in sources_content:
                    if not content:
                        continue
                    for pattern, desc in secret_patterns:
                        if re.search(pattern, content, re.I):
                            has_secrets = True
                            found_secrets.append(desc)

                return {
                    "has_secrets": has_secrets,
                    "found_secrets": found_secrets,
                    "sources_count": len(sources),
                    "evidence": EvidenceItem(
                        description=f"Source map analysis: {'SECRETS FOUND' if has_secrets else 'CLEAN'}",
                        detail={"sources": len(sources), "secrets": found_secrets}
                    )
                }
            except json.JSONDecodeError:
                return {"has_secrets": False, "evidence": EvidenceItem(description="Source map not valid JSON")}

        except Exception as e:
            return {"has_secrets": False, "error": str(e), "evidence": EvidenceItem(description=f"Source map analysis failed: {e}")}

    # ============================================================
    # Client-Side Trust Assumptions
    # ============================================================

    async def _check_client_trust_assumptions(self, context: AgentContext) -> Dict[str, Any]:
        """Identify dangerous client-side trust assumptions."""
        findings = []
        hypotheses = []
        coverage = ["spa_client_trust"]

        js_findings = getattr(context.scan_context, "js_findings", [])

        # Patterns indicating trust assumptions
        trust_patterns = [
            ("localStorage/IndexedDB for auth", r"localStorage\.getItem\([\"'](auth|token|jwt|user)[\"']"),
            ("Trusting postMessage origin", r"addEventListener\([\"']message[\"'].*\.origin"),
            ("Client-side role checks", r"(isAdmin|isOwner|role)\s*==="),
            ("Client-side price calculation", r"(price|total|amount)\s*[+\-*/]"),
            ("Trusting URL parameters", r"(searchParams|queryParams|urlParams)\.get"),
        ]

        for pattern_name, pattern in trust_patterns:
            matches = [f for f in js_findings if re.search(pattern, f.get("detail", ""), re.I)]
            if matches:
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-spa-trust-{pattern_name.replace(' ', '-')}",
                    category="spa_client_trust",
                    status="ACTIVE",
                    endpoint="",
                    reason=f"Client-side trust assumption: {pattern_name}",
                    evidence=[m.get("source", "") for m in matches],
                    confidence=0.6,
                    test_strategy="Verify server-side enforcement; test bypass of client-side checks",
                    request_cost=2,
                    risk="PASSIVE"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Browser Storage Exposure
    # ============================================================

    async def _check_storage_exposure(self, context: AgentContext) -> Dict[str, Any]:
        """Test for sensitive data in browser storage."""
        findings = []
        hypotheses = []
        coverage = ["spa_storage_exposure"]

        storage_patterns = [
            ("localStorage", r"localStorage\.(setItem|getItem)"),
            ("sessionStorage", r"sessionStorage\.(setItem|getItem)"),
            ("IndexedDB", r"indexedDB\.(open|deleteDatabase)"),
            ("Cookies via JS", r"document\.cookie"),
        ]

        js_findings = getattr(context.scan_context, "js_findings", [])

        for storage_name, pattern in storage_patterns:
            matches = [f for f in js_findings if re.search(pattern, f.get("detail", ""), re.I)]
            if matches:
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-spa-storage-{storage_name.lower()}",
                    category="spa_storage_exposure",
                    status="ACTIVE",
                    endpoint="",
                    reason=f"{storage_name} usage detected - verify no sensitive data stored",
                    evidence=[m.get("source", "") for m in matches],
                    confidence=0.5,
                    test_strategy="Inspect storage contents; test for sensitive data persistence",
                    request_cost=2,
                    risk="PASSIVE"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # DOM Security Analysis
    # ============================================================

    async def _check_dom_security(self, context: AgentContext) -> Dict[str, Any]:
        """Analyze DOM security (CSP, iframe sandbox, etc.)."""
        findings = []
        hypotheses = []
        evidence = []
        coverage = ["spa_dom_security"]

        # Check CSP from responses
        csp_issues = []
        for page in context.scan_context.pages:
            csp = page.headers.get("content-security-policy", "")
            if not csp:
                csp_issues.append({"url": page.url, "issue": "No CSP header"})
            elif "unsafe-inline" in csp or "unsafe-eval" in csp:
                csp_issues.append({"url": page.url, "issue": "CSP allows unsafe-inline/eval", "csp": csp})

        if csp_issues:
            finding = Finding(
                title="Content Security Policy issues",
                category="spa",
                severity="medium",
                description=f"Found {len(csp_issues)} CSP issues across pages",
                confidence=0.8,
                status=STATUS_VERIFIED,
                state="VERIFIED",
                evidence=[EvidenceItem(description="CSP analysis", detail={"issues": csp_issues})],
                remediation="Implement strict CSP without unsafe-inline/eval. Use nonces/hashes for inline scripts.",
                impact="Weak CSP reduces protection against XSS.",
                cwe="CWE-693",
                owasp="A05:2021-Security Misconfiguration",
            )
            finding.id = "VF-spa-csp-issues"
            findings.append(finding)

        # Check iframe sandboxing
        iframe_sandbox_issues = []
        for page in context.scan_context.pages:
            if page.response_body:
                iframes = re.findall(r'<iframe[^>]*>', page.response_body, re.I)
                for iframe in iframes:
                    if "sandbox" not in iframe:
                        iframe_sandbox_issues.append({"url": page.url, "iframe": iframe[:200]})

        if iframe_sandbox_issues:
            finding = Finding(
                title="Iframes missing sandbox attribute",
                category="spa",
                severity="low",
                description=f"Found {len(iframe_sandbox_issues)} iframes without sandbox attribute",
                confidence=0.7,
                status=STATUS_CANDIDATE,
                state="CANDIDATE",
                evidence=[EvidenceItem(description="Iframe sandbox analysis", detail={"issues": iframe_sandbox_issues})],
                remediation="Add sandbox attribute to all iframes with minimal permissions.",
                impact="Unsandboxed iframes can execute scripts, navigate top frame, submit forms.",
                cwe="CWE-693",
                owasp="A05:2021-Security Misconfiguration",
            )
            finding.id = "VF-spa-iframe-sandbox"
            findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "evidence": evidence, "coverage": coverage}

    # ============================================================
    # Client-Side Access Control
    # ============================================================

    async def _check_client_acl(self, context: AgentContext) -> Dict[str, Any]:
        """Test client-side access control enforcement."""
        findings = []
        hypotheses = []
        coverage = ["spa_client_acl"]

        js_findings = getattr(context.scan_context, "js_findings", [])

        # Look for client-side auth checks
        acl_patterns = [
            ("Route guards", r"(canActivate|beforeRouteEnter|requireAuth)"),
            ("Permission checks", r"(hasPermission|canAccess|checkAccess)"),
            ("Role-based UI", r"(v-if|ng-if|show).*\b(role|permission|admin)\b"),
        ]

        for pattern_name, pattern in acl_patterns:
            matches = [f for f in js_findings if re.search(pattern, f.get("detail", ""), re.I)]
            if matches:
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-spa-acl-{pattern_name.lower().replace(' ', '-')}",
                    category="spa_client_acl",
                    status="ACTIVE",
                    endpoint="",
                    reason=f"Client-side ACL pattern: {pattern_name}",
                    evidence=[m.get("source", "") for m in matches],
                    confidence=0.5,
                    test_strategy="Verify server-side enforcement; test bypass of client-side guards",
                    request_cost=2,
                    risk="PASSIVE"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Navigation & Redirect Handling
    # ============================================================

    async def _check_navigation_handling(self, context: AgentContext) -> Dict[str, Any]:
        """Test navigation and redirect handling."""
        findings = []
        hypotheses = []
        coverage = ["spa_navigation"]

        # Check for open redirect in client-side routing
        js_findings = getattr(context.scan_context, "js_findings", [])
        redirect_patterns = [
            (r"location\.href\s*=\s*.*searchParams|queryParams|urlParams", "Client-side redirect from URL params"),
            (r"router\.push|router\.replace|navigate\(.*searchParams", "Router navigation from URL params"),
            (r"window\.location\s*=.*\$\{", "Template literal in location assignment"),
        ]

        for pattern, desc in redirect_patterns:
            matches = [f for f in js_findings if re.search(pattern, f.get("detail", ""), re.I)]
            if matches:
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-spa-nav-{desc.split()[0].lower()}",
                    category="spa_navigation",
                    status="ACTIVE",
                    endpoint="",
                    reason=f"Client-side navigation from user input: {desc}",
                    evidence=[m.get("source", "") for m in matches],
                    confidence=0.6,
                    test_strategy="Test open redirect via client-side routing",
                    request_cost=2,
                    risk="LOW_READ_ONLY"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}