"""
Navigation & Client-Side Security Agent.

Covers:
- Open redirects
- Forced browsing
- Navigation hijacking
- Client-side path traversal
- History manipulation
- Frame/iframe security
- PostMessage security
- WebSocket security
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse, parse_qs

from ...core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED, STATUS_CANDIDATE
)
from ..agents.base import SpecialistAgent, AgentContext, AgentResult, AgentPriority, agent_domain, agent_priority


@agent_domain("navigation")
@agent_priority(AgentPriority.HIGH)
class NavigationAgent(SpecialistAgent):
    """Navigation and client-side security specialist agent."""

    agent_id = "navigation"
    agent_name = "Navigation & Client-Side Security"
    domain = "navigation"
    priority = AgentPriority.HIGH
    supported_vulnerability_classes = [
        "nav_open_redirect",
        "nav_forced_browse",
        "nav_hijack",
        "nav_client_path_traversal",
        "nav_history_manipulation",
        "nav_frame_security",
        "nav_postmessage",
        "nav_websocket",
    ]

    async def execute(self, context: AgentContext) -> AgentResult:
        """Execute navigation security checks."""
        results = AgentResult(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            status="RUNNING"
        )

        checks = [
            self._check_open_redirects(context),
            self._check_forced_browsing(context),
            self._check_navigation_hijacking(context),
            self._check_client_path_traversal(context),
            self._check_history_manipulation(context),
            self._check_frame_security(context),
            self._check_postmessage_security(context),
            self._check_websocket_security(context),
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
    # Open Redirects
    # ============================================================

    async def _check_open_redirects(self, context: AgentContext) -> Dict[str, Any]:
        """Test for open redirect vulnerabilities."""
        findings = []
        hypotheses = []
        coverage = ["nav_open_redirect"]

        redirect_params = [
            p for p in context.scan_context.parameters.values()
            if p.name.lower() in {"url", "redirect", "next", "return", "returnto", "goto", "target", "dest", "destination", "continue", "url_next", "r", "u"}
        ]

        for param in redirect_params[:10]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-nav-redirect-{param.endpoint_url.split('/')[-1]}-{param.name}",
                category="nav_open_redirect",
                status="ACTIVE",
                endpoint=param.endpoint_url,
                parameter=param.name,
                reason=f"Parameter '{param.name}' may accept external redirect URLs",
                evidence=[param.source],
                confidence=0.7,
                test_strategy="Test absolute URLs, protocol-relative URLs, encoded URLs, javascript: URLs",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Forced Browsing
    # ============================================================

    async def _check_forced_browsing(self, context: AgentContext) -> Dict[str, Any]:
        """Test for forced browsing vulnerabilities."""
        findings = []
        hypotheses = []
        coverage = ["nav_forced_browse"]

        # Find endpoints that should require auth but don't
        auth_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and
            any(kw in ep.url.lower() for kw in ("/admin", "/dashboard", "/profile", "/settings", "/account", "/api/user", "/api/admin"))
        ]

        for ep in auth_endpoints[:10]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-nav-forced-{ep.url.split('/')[-1]}",
                category="nav_forced_browse",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Sensitive endpoint {ep.url} may be accessible without authentication",
                evidence=[ep.url],
                confidence=0.6,
                test_strategy="Request without auth, with different user context, test authorization bypass",
                request_cost=2,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Navigation Hijacking
    # ============================================================

    async def _check_navigation_hijacking(self, context: AgentContext) -> Dict[str, Any]:
        """Test for navigation hijacking via DOM manipulation."""
        findings = []
        hypotheses = []
        coverage = ["nav_hijack"]

        js_findings = getattr(context.scan_context, "js_findings", [])
        hijack_patterns = [
            (r"window\.location\s*=", "window.location assignment"),
            (r"location\.href\s*=", "location.href assignment"),
            (r"location\.assign\(", "location.assign()"),
            (r"location\.replace\(", "location.replace()"),
            (r"window\.open\(", "window.open()"),
            (r"document\.location\s*=", "document.location assignment"),
        ]

        for pattern, desc in hijack_patterns:
            matches = [f for f in js_findings if re.search(pattern, f.get("detail", ""))]
            if matches:
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-nav-hijack-{pattern[:10]}",
                    category="nav_hijack",
                    status="ACTIVE",
                    endpoint=matches[0].get("url", ""),
                    reason=f"Client-side navigation via {desc} may be controllable",
                    evidence=[f.get("detail") for f in matches[:3]],
                    confidence=0.5,
                    test_strategy="Analyze if URL is user-controllable, test XSS via navigation",
                    request_cost=2,
                    risk="PASSIVE"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Client-Side Path Traversal
    # ============================================================

    async def _check_client_path_traversal(self, context: AgentContext) -> Dict[str, Any]:
        """Test for client-side path traversal."""
        findings = []
        hypotheses = []
        coverage = ["nav_client_path_traversal"]

        js_findings = getattr(context.scan_context, "js_findings", [])
        traversal_patterns = [
            r"\.\./",
            r"\.\.\\",
            r"path.*traversal",
            r"directory.*traversal",
            r"file.*://",
        ]

        for pattern in traversal_patterns:
            matches = [f for f in js_findings if re.search(pattern, f.get("detail", ""), re.I)]
            if matches:
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-nav-path-traversal-{pattern[:10]}",
                    category="nav_client_path_traversal",
                    status="ACTIVE",
                    endpoint=matches[0].get("url", ""),
                    reason=f"Client-side code contains path traversal patterns: {pattern}",
                    evidence=[f.get("detail") for f in matches[:3]],
                    confidence=0.5,
                    test_strategy="Verify if user input reaches file/path operations",
                    request_cost=2,
                    risk="PASSIVE"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # History Manipulation
    # ============================================================

    async def _check_history_manipulation(self, context: AgentContext) -> Dict[str, Any]:
        """Test for history manipulation vulnerabilities."""
        findings = []
        hypotheses = []
        coverage = ["nav_history_manipulation"]

        js_findings = getattr(context.scan_context, "js_findings", [])
        history_patterns = [
            r"history\.pushState\(",
            r"history\.replaceState\(",
            r"history\.go\(",
            r"history\.back\(",
            r"history\.forward\(",
        ]

        for pattern in history_patterns:
            matches = [f for f in js_findings if re.search(pattern, f.get("detail", ""))]
            if matches:
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-nav-history-{pattern[:10]}",
                    category="nav_history_manipulation",
                    status="ACTIVE",
                    endpoint=matches[0].get("url", ""),
                    reason=f"Client-side history manipulation via {pattern} may affect security",
                    evidence=[f.get("detail") for f in matches[:3]],
                    confidence=0.4,
                    test_strategy="Test if history manipulation bypasses auth or causes state confusion",
                    request_cost=2,
                    risk="PASSIVE"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Frame/Iframe Security
    # ============================================================

    async def _check_frame_security(self, context: AgentContext) -> Dict[str, Any]:
        """Test frame and iframe security (clickjacking, frame injection)."""
        findings = []
        hypotheses = []
        coverage = ["nav_frame_security"]

        for page in context.scan_context.pages:
            # Check X-Frame-Options
            xfo = page.headers.get("x-frame-options", "").lower()
            csp = page.headers.get("content-security-policy", "").lower()
            csp_frame_ancestors = "frame-ancestors" in csp

            if not xfo and not csp_frame_ancestors:
                finding = Finding(
                    title=f"Missing clickjacking protection: {page.url}",
                    category="navigation",
                    severity="medium",
                    description=f"Page {page.url} lacks X-Frame-Options and CSP frame-ancestors, vulnerable to clickjacking.",
                    endpoint=page.url,
                    confidence=0.8,
                    status=STATUS_VERIFIED,
                    state="VERIFIED",
                    evidence=[EvidenceItem(
                        description="No clickjacking protection headers",
                        request_summary=f"GET {page.url}",
                        response_summary=f"X-Frame-Options: {xfo or 'missing'}, CSP frame-ancestors: {csp_frame_ancestors}"
                    )],
                    remediation="Set X-Frame-Options: DENY or SAMEORIGIN, and/or CSP frame-ancestors 'none' or 'self'.",
                    impact="Attackers can embed page in iframe for clickjacking attacks.",
                    cwe="CWE-1021",
                    owasp="A05:2021-Security Misconfiguration",
                )
                finding.id = f"VF-nav-clickjack-{page.url.split('/')[-1]}"
                findings.append(finding)

            # Check for iframe in page
            if page.dom:
                iframes = re.findall(r'<iframe[^>]*src=[\'"]([^\'"]*)[\'"]', page.dom, re.I)
                for iframe_src in iframes:
                    hypothesis = HypothesisRecord(
                        hypothesis_id=f"hyp-nav-iframe-{iframe_src[:20]}",
                        category="nav_frame_security",
                        status="ACTIVE",
                        endpoint=page.url,
                        reason=f"Iframe with src={iframe_src} may allow frame injection or data exfiltration",
                        evidence=[iframe_src],
                        confidence=0.5,
                        test_strategy="Test if iframe src is controllable, check for sandbox attribute",
                        request_cost=2,
                        risk="PASSIVE"
                    )
                    hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # PostMessage Security
    # ============================================================

    async def _check_postmessage_security(self, context: AgentContext) -> Dict[str, Any]:
        """Test postMessage security."""
        findings = []
        hypotheses = []
        coverage = ["nav_postmessage"]

        js_findings = getattr(context.scan_context, "js_findings", [])
        postmessage_patterns = [
            r"postMessage\(",
            r"addEventListener\([\"']message[\"']",
            r"window\.addEventListener\([\"']message[\"']",
            r"onmessage\s*=",
        ]

        for pattern in postmessage_patterns:
            matches = [f for f in js_findings if re.search(pattern, f.get("detail", ""))]
            if matches:
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-nav-postmsg-{pattern[:10]}",
                    category="nav_postmessage",
                    status="ACTIVE",
                    endpoint=matches[0].get("url", ""),
                    reason=f"postMessage usage found: {pattern} - may lack origin validation",
                    evidence=[f.get("detail") for f in matches[:3]],
                    confidence=0.6,
                    test_strategy="Analyze if origin validation is performed, test cross-origin message injection",
                    request_cost=2,
                    risk="PASSIVE"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # WebSocket Security
    # ============================================================

    async def _check_websocket_security(self, context: AgentContext) -> Dict[str, Any]:
        """Test WebSocket security."""
        findings = []
        hypotheses = []
        coverage = ["nav_websocket"]

        ws_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.url.startswith(("ws://", "wss://"))
        ]

        for ep in ws_endpoints[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-nav-ws-{ep.url.split('/')[-1]}",
                category="nav_websocket",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"WebSocket endpoint {ep.url} may lack authentication/authorization",
                evidence=[ep.url],
                confidence=0.6,
                test_strategy="Test WS handshake without auth, test message validation, test origin validation",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        # Check for WebSocket in JS
        js_findings = getattr(context.scan_context, "js_findings", [])
        ws_patterns = [
            r"new WebSocket\(",
            r"WebSocket\(",
        ]

        for pattern in ws_patterns:
            matches = [f for f in js_findings if re.search(pattern, f.get("detail", ""))]
            if matches:
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-nav-ws-js-{pattern[:10]}",
                    category="nav_websocket",
                    status="ACTIVE",
                    endpoint=matches[0].get("url", ""),
                    reason=f"Client-side WebSocket usage: {pattern} - may lack security",
                    evidence=[f.get("detail") for f in matches[:3]],
                    confidence=0.5,
                    test_strategy="Analyze WebSocket URL construction, message handling, origin validation",
                    request_cost=2,
                    risk="PASSIVE"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}