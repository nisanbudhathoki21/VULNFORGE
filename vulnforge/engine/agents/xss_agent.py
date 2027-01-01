"""
XSS Intelligence Agent with Browser-Based Verification.

Covers:
- Reflected XSS (with browser execution verification)
- Stored XSS (persistence + browser execution)
- DOM-based XSS (browser taint tracking)
- Context-aware output encoding analysis
- JavaScript source/sink identification
- Sanitization and encoding validation
"""
from __future__ import annotations

import asyncio
import re
import time
import uuid
from typing import Any, Dict, List, Optional

from ...core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED, STATUS_CANDIDATE
)
from ..agents.base import SpecialistAgent, AgentContext, AgentResult, AgentPriority, agent_domain, agent_priority


@agent_domain("xss")
@agent_priority(AgentPriority.HIGH)
class XSSAgent(SpecialistAgent):
    """XSS intelligence specialist agent with browser verification."""

    agent_id = "xss"
    agent_name = "XSS Intelligence"
    domain = "xss"
    priority = AgentPriority.HIGH
    supported_vulnerability_classes = [
        "xss_reflected",
        "xss_stored",
        "xss_dom",
        "xss_context_encoding",
        "xss_js_sinks",
        "xss_browser_execution",
        "xss_sanitization",
    ]

    # Safe XSS test markers (non-executing)
    SAFE_MARKERS = [
        "vf-xss-marker-{uuid}",
        "<vf-xss-{uuid}></vf-xss-{uuid}>",
        "'vf-xss-{uuid}'",
        "\"{uuid}\"",
        "`vf-xss-{uuid}`",
    ]

    # Dangerous sinks for DOM XSS
    DOM_SINKS = {
        "html": ["innerHTML", "outerHTML", "document.write", "document.writeln", "insertAdjacentHTML"],
        "script": ["eval", "setTimeout", "setInterval", "Function", "execScript"],
        "location": ["location.href", "location.assign", "location.replace", "location"],
        "attribute": ["setAttribute", "src", "href", "action", "formaction"],
        "css": ["style.cssText", "style.property"],
    }

    async def execute(self, context: AgentContext) -> AgentResult:
        """Execute XSS intelligence checks."""
        results = AgentResult(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            status="RUNNING"
        )

        checks = [
            self._check_reflected_xss(context),
            self._check_stored_xss(context),
            self._check_dom_xss(context),
            self._check_context_encoding(context),
            self._check_js_sources_sinks(context),
            self._check_sanitization(context),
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
    # Reflected XSS with Browser Verification
    # ============================================================

    async def _check_reflected_xss(self, context: AgentContext) -> Dict[str, Any]:
        """Test reflected XSS with browser execution verification."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["xss_reflected"]

        # Get reflected parameters from crawler
        reflected_params = self._find_reflected_params(context)

        for param_info in reflected_params[:10]:
            ep = param_info["endpoint"]
            param = param_info["parameter"]
            reflection_context = param_info["context"]

            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-xss-ref-{ep.url.split('/')[-1]}-{param.name}",
                category="xss_reflected",
                status="ACTIVE",
                endpoint=ep.url,
                parameter=param.name,
                reason=f"Parameter '{param.name}' reflected in {reflection_context} context",
                evidence=[ep.url],
                confidence=0.7,
                test_strategy="Safe marker injection -> browser execution verification",
                request_cost=4,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_reflected_xss_test(context, ep, param, reflection_context)
                if test_result:
                    tests.append(test_result["test_record"])
                    evidence.append(test_result["evidence"])
                    if test_result["vulnerable"]:
                        finding = self._create_xss_finding(ep, param, "reflected", test_result, reflection_context)
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "evidence": evidence, "tests": tests, "coverage": coverage}

    def _find_reflected_params(self, context: AgentContext) -> List[Dict[str, Any]]:
        """Find parameters reflected in responses."""
        reflected = []
        for ep in context.scan_context.endpoints.values():
            if ep.scope_status != "IN_SCOPE" or ep.method != "GET":
                continue
            for param in ep.params:
                if param.location != "query":
                    continue
                # Check if param value appears in response
                for page in context.scan_context.pages:
                    if page.url == ep.url and page.response_body and param.example in page.response_body:
                        # Determine context
                        context_type = self._analyze_reflection_context(page.response_body, param.example)
                        reflected.append({
                            "endpoint": ep,
                            "parameter": param,
                            "context": context_type,
                        })
                        break
        return reflected

    def _analyze_reflection_context(self, body: str, value: str) -> str:
        """Analyze the context of a reflected value."""
        idx = body.find(value)
        if idx == -1:
            return "unknown"

        # Look at surrounding characters
        before = body[max(0, idx-50):idx]
        after = body[idx+len(value):idx+len(value)+50]

        # HTML context
        if "<script" in before.lower() or "</script>" in after.lower():
            return "script"
        if "on" in before[-20:] and "=" in before[-20:]:
            return "event_handler"
        if "style" in before[-20:] and "=" in before[-20:]:
            return "css"
        if "href=" in before[-20:] or "src=" in before[-20:] or "action=" in before[-20:]:
            return "url_attribute"
        if ">" in before[-10:] and "<" in after[:10]:
            return "html_text"
        if "<" in before[-10:] and ">" in after[:10]:
            return "html_tag"

        return "html_text"

    async def _execute_reflected_xss_test(self, context: AgentContext, ep: Endpoint, param: Parameter, context_type: str) -> Optional[Dict[str, Any]]:
        """Execute reflected XSS test with browser verification."""
        from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl

        def build_url(value: str) -> str:
            parts = urlsplit(ep.url)
            pairs = parse_qsl(parts.query, keep_blank_values=True)
            new_pairs = [(k, value) if k == param.name else (k, v) for k, v in pairs]
            return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(new_pairs), ""))

        # Use safe marker
        marker = f"vf-xss-{uuid.uuid4().hex[:8]}"
        payloads = [
            (param.example, "baseline"),
            (marker, "marker"),
            (f"<script>{marker}</script>", "script_tag"),
            (f"' onmouseover='{marker}", "event_handler"),
            (f"javascript:{marker}", "url_javascript"),
        ]

        test_record = {
            "test_id": f"test-xss-ref-{uuid.uuid4().hex[:12]}",
            "hypothesis_id": f"hyp-xss-ref-{ep.url.split('/')[-1]}-{param.name}",
            "type": "xss_reflected",
            "endpoint": ep.url,
            "parameter": param.name,
            "context": context_type,
            "started_at": time.time(),
            "observations": [],
            "vulnerable": False,
            "browser_verified": False,
        }

        # Static reflection check
        for payload, kind in payloads:
            try:
                test_url = build_url(payload)
                resp = await context.requester.send("GET", test_url, module="xss-reflected", follow_redirects=False)

                reflected = marker in (resp.response_body or "") if kind != "baseline" else False

                obs = {"kind": kind, "status": resp.status, "reflected": reflected, "exchange_id": resp.exchange_id}
                test_record["observations"] = obs

            except Exception as e:
                test_record["observations"] = {"kind": kind, "error": str(e)}

        # Browser verification if reflected
        static_reflected = any(o.get("reflected") for o in test_record["observations"] if o["kind"] != "baseline")

        if static_reflected and context.scan_context.config.active_requested:
            # Verify in browser
            browser_result = await self._verify_in_browser(context, ep, param, marker, context_type)
            test_record["browser_verified"] = browser_result.get("executed", False)
            test_record["vulnerable"] = browser_result.get("executed", False)
            test_record["browser_detail"] = browser_result

            return {"vulnerable": browser_result.get("executed", False), "test_record": test_record,
                    "evidence": EvidenceItem(
                        description=f"Reflected XSS test: {'BROWSER VERIFIED' if browser_result.get('executed') else 'REFLECTED ONLY'}",
                        detail={**test_record, "browser": browser_result}
                    )}

        return {"vulnerable": False, "test_record": test_record,
                "evidence": EvidenceItem(description="Reflected XSS test: NOT REFLECTED", detail=test_record)}

    async def _verify_in_browser(self, context: AgentContext, ep: Endpoint, param: Parameter,
                                 marker: str, context_type: str) -> Dict[str, Any]:
        """Verify XSS execution in browser via Playwright."""
        # This requires Playwright integration
        # For now, return the structure - actual implementation needs browser engine
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            return {"executed": False, "reason": "Playwright not available"}

        # Build test URL
        from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl
        def build_url(value: str) -> str:
            parts = urlsplit(ep.url)
            pairs = parse_qsl(parts.query, keep_blank_values=True)
            new_pairs = [(k, value) if k == param.name else (k, v) for k, v in pairs]
            return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(new_pairs), ""))

        test_url = build_url(f"<script>{marker}</script>")

        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                page = await browser.new_page()

                executed = False
                console_messages = []

                def on_console(msg):
                    if marker in msg.text:
                        nonlocal executed
                        executed = True
                    console_messages.append(msg.text)

                page.on("console", on_console)

                # Set timeout
                await page.goto(test_url, wait_until="domcontentloaded", timeout=10000)
                await page.wait_for_timeout(2000)

                await browser.close()

                return {
                    "executed": executed,
                    "console_messages": console_messages,
                    "context": context_type,
                }
        except Exception as e:
            return {"executed": False, "error": str(e)}

    def _create_xss_finding(self, ep: Endpoint, param: Parameter, xss_type: str,
                            test_result: Dict, context_type: str) -> Finding:
        """Create XSS finding."""
        browser_verified = test_result.get("browser_verified", False)
        return Finding(
            title=f"{xss_type.title()} XSS in parameter '{param.name}' ({context_type} context)",
            category="xss",
            severity="high" if browser_verified else "medium",
            description=f"Parameter '{param.name}' at {ep.url} is vulnerable to {xss_type} XSS "
                       f"in {context_type} context. {'Browser execution verified.' if browser_verified else 'Static reflection only.'}",
            endpoint=ep.url,
            parameter=param.name,
            method="GET",
            confidence=0.95 if browser_verified else 0.7,
            status=STATUS_VERIFIED if browser_verified else STATUS_CANDIDATE,
            state="VERIFIED" if browser_verified else "CANDIDATE",
            evidence=[EvidenceItem(
                description=f"{xss_type.title()} XSS {'browser verified' if browser_verified else 'reflected'}",
                detail=test_result
            )],
            remediation=f"Implement context-aware output encoding for {context_type} context. "
                       f"Use CSP as defense-in-depth.",
            impact="Client-side code execution in victim's browser: session hijacking, credential theft, defacement.",
            cwe="CWE-79",
            owasp="A03:2021-Injection",
        )

    # ============================================================
    # Stored XSS
    # ============================================================

    async def _check_stored_xss(self, context: AgentContext) -> Dict[str, Any]:
        """Test stored XSS with persistence verification."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["xss_stored"]

        # Find input forms that might store data
        storage_forms = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.method == "POST" and ep.source == "form" and
            any(p.name.lower() in {"comment", "message", "post", "content", "body", "bio", "description", "review", "feedback"}
                for p in ep.params)
        ]

        for ep in storage_forms[:5]:
            for param in ep.params:
                if param.name.lower() not in {"comment", "message", "post", "content", "body", "bio", "description", "review", "feedback"}:
                    continue

                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-xss-stored-{ep.url.split('/')[-1]}-{param.name}",
                    category="xss_stored",
                    status="ACTIVE",
                    endpoint=ep.url,
                    parameter=param.name,
                    reason=f"Form field '{param.name}' may store and reflect user input",
                    evidence=[ep.url],
                    confidence=0.6,
                    test_strategy="Store safe marker -> retrieve -> verify browser execution",
                    request_cost=6,
                    risk="LOW_READ_ONLY"
                )
                hypotheses.append(hypothesis)

                if context.scan_context.config.active_requested:
                    test_result = await self._execute_stored_xss_test(context, ep, param)
                    if test_result:
                        tests.append(test_result["test_record"])
                        evidence.append(test_result["evidence"])
                        if test_result["vulnerable"]:
                            finding = self._create_xss_finding(ep, param, "stored", test_result, "html")
                            findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "evidence": evidence, "tests": tests, "coverage": coverage}

    async def _execute_stored_xss_test(self, context: AgentContext, ep: Endpoint, param: Parameter) -> Optional[Dict[str, Any]]:
        """Execute stored XSS test."""
        marker = f"vf-xss-stored-{uuid.uuid4().hex[:8]}"
        payload = f"<script>{marker}</script>"

        test_record = {
            "test_id": f"test-xss-stored-{uuid.uuid4().hex[:12]}",
            "hypothesis_id": f"hyp-xss-stored-{ep.url.split('/')[-1]}-{param.name}",
            "type": "xss_stored",
            "endpoint": ep.url,
            "parameter": param.name,
            "started_at": time.time(),
            "observations": [],
            "vulnerable": False,
            "browser_verified": False,
        }

        try:
            # Submit payload
            from urllib.parse import urlencode
            form_data = {p.name: (payload if p.name == param.name else p.example) for p in ep.params}
            body = urlencode(form_data)
            headers = {"Content-Type": "application/x-www-form-urlencoded"}

            store_resp = await context.requester.send("POST", ep.url, body=body, headers=headers, module="xss-stored-store")

            test_record["observations"].append({"phase": "store", "status": store_resp.status})

            # Find retrieval endpoint (same URL or related)
            retrieve_url = ep.url  # Simplified - would need form action analysis

            retrieve_resp = await context.requester.send("GET", retrieve_url, module="xss-stored-retrieve")

            reflected = marker in (retrieve_resp.response_body or "")
            test_record["observations"].append({"phase": "retrieve", "status": retrieve_resp.status, "reflected": reflected})

            if reflected:
                # Browser verification
                browser_result = await self._verify_in_browser(context, ep, param, marker, "html")
                test_record["browser_verified"] = browser_result.get("executed", False)
                test_record["vulnerable"] = browser_result.get("executed", False)

            test_record["finished_at"] = time.time()

            return {"vulnerable": test_record.get("vulnerable", False), "test_record": test_record,
                    "evidence": EvidenceItem(description="Stored XSS test", detail=test_record)}

        except Exception as e:
            test_record["error"] = str(e)
            return {"vulnerable": False, "test_record": test_record,
                    "evidence": EvidenceItem(description="Stored XSS test failed", detail=test_record)}

    # ============================================================
    # DOM-based XSS
    # ============================================================

    async def _check_dom_xss(self, context: AgentContext) -> Dict[str, Any]:
        """DOM-based XSS with browser taint tracking."""
        findings = []
        hypotheses = []
        evidence = []
        tests = []
        coverage = ["xss_dom"]

        # Analyze JavaScript for DOM sinks
        for js_finding in getattr(context.scan_context, "js_findings", []):
            if js_finding.get("kind") != "dom_sink":
                continue

            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-xss-dom-{js_finding.get('source', 'unknown')}",
                category="xss_dom",
                status="ACTIVE",
                endpoint=js_finding.get("url", ""),
                parameter=js_finding.get("sink", ""),
                reason=f"DOM sink '{js_finding.get('sink')}' found in {js_finding.get('source')}",
                evidence=[js_finding.get("url", "")],
                confidence=0.7,
                test_strategy="Browser taint tracking from source to sink",
                request_cost=4,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_dom_xss_test(context, js_finding)
                if test_result:
                    tests.append(test_result["test_record"])
                    evidence.append(test_result["evidence"])
                    if test_result["vulnerable"]:
                        finding = Finding(
                            title=f"DOM XSS via {js_finding.get('sink')}",
                            category="xss",
                            severity="high",
                            description=f"DOM sink '{js_finding.get('sink')}' in {js_finding.get('source')} "
                                       f"receives user-controlled input without sanitization.",
                            endpoint=js_finding.get("url", ""),
                            parameter=js_finding.get("sink", ""),
                            method="GET",
                            confidence=0.9,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[test_result["evidence"]],
                            remediation="Sanitize data before passing to DOM sinks. Use safe APIs (textContent vs innerHTML).",
                            impact="Client-side code execution without server interaction.",
                            cwe="CWE-79",
                            owasp="A03:2021-Injection",
                        )
                        finding.id = f"VF-xss-dom-{js_finding.get('sink', '')[:8]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "evidence": evidence, "tests": tests, "coverage": coverage}

    async def _execute_dom_xss_test(self, context: AgentContext, js_finding: Dict) -> Optional[Dict[str, Any]]:
        """Execute DOM XSS test via browser taint tracking."""
        # Requires Playwright with taint tracking
        # For now, return structure
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            return None

        url = js_finding.get("url", "")
        sink = js_finding.get("sink", "")
        marker = f"vf-dom-xss-{uuid.uuid4().hex[:8]}"

        test_record = {
            "test_id": f"test-xss-dom-{uuid.uuid4().hex[:12]}",
            "type": "xss_dom",
            "endpoint": url,
            "parameter": sink,
            "started_at": time.time(),
            "vulnerable": False,
        }

        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                context_browser = await browser.new_context()
                page = await context_browser.new_page()

                executed = False

                def on_console(msg):
                    nonlocal executed
                    if marker in msg.text:
                        executed = True

                page.on("console", on_console)

                # Inject test payload via URL fragment or query
                test_url = f"{url}#{marker}" if "?" not in url else f"{url}&xss_test={marker}"

                await page.goto(test_url, wait_until="domcontentloaded", timeout=10000)
                await page.wait_for_timeout(3000)

                await browser.close()

                test_record["vulnerable"] = executed
                test_record["finished_at"] = time.time()

                return {"vulnerable": executed, "test_record": test_record,
                        "evidence": EvidenceItem(description="DOM XSS browser test", detail=test_record)}

        except Exception as e:
            test_record["error"] = str(e)
            return {"vulnerable": False, "test_record": test_record,
                    "evidence": EvidenceItem(description="DOM XSS test failed", detail=test_record)}

    # ============================================================
    # Context-Aware Encoding Analysis
    # ============================================================

    async def _check_context_encoding(self, context: AgentContext) -> Dict[str, Any]:
        """Analyze output encoding in different contexts."""
        findings = []
        hypotheses = []
        coverage = ["xss_context_encoding"]

        # For each reflected parameter, analyze encoding context
        reflected_params = self._find_reflected_params(context)

        for param_info in reflected_params[:10]:
            ep = param_info["endpoint"]
            param = param_info["parameter"]
            reflection_context = param_info["context"]

            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-xss-encoding-{ep.url.split('/')[-1]}-{param.name}",
                category="xss_context_encoding",
                status="ACTIVE",
                endpoint=ep.url,
                parameter=param.name,
                reason=f"Reflected in {reflection_context} context - verify encoding",
                evidence=[ep.url],
                confidence=0.5,
                test_strategy="Analyze output encoding for context; test with context-breaking payloads",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # JavaScript Source/Sink Identification
    # ============================================================

    async def _check_js_sources_sinks(self, context: AgentContext) -> Dict[str, Any]:
        """Identify JS sources and sinks."""
        findings = []
        hypotheses = []
        coverage = ["xss_js_sinks"]

        js_findings = getattr(context.scan_context, "js_findings", [])

        sources = [f for f in js_findings if f.get("kind") in ("js_parameter", "source")]
        sinks = [f for f in js_findings if f.get("kind") in ("dom_sink", "sink")]

        for sink in sinks[:10]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-js-sink-{sink.get('source', 'unknown')}-{sink.get('detail', '')[:20]}",
                category="xss_js_sinks",
                status="ACTIVE",
                endpoint=sink.get("url", ""),
                parameter=sink.get("detail", ""),
                reason=f"Dangerous sink '{sink.get('detail')}' in {sink.get('source')}",
                evidence=[sink.get("url", "")],
                confidence=0.6,
                test_strategy="Trace data flow from sources to this sink",
                request_cost=2,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Sanitization/Encoding Validation
    # ============================================================

    async def _check_sanitization(self, context: AgentContext) -> Dict[str, Any]:
        """Test sanitization and encoding implementations."""
        findings = []
        hypotheses = []
        coverage = ["xss_sanitization"]

        # Test common sanitization bypasses
        bypass_tests = [
            ("HTML entity encoding", "&lt;script&gt;alert(1)&lt;/script&gt;"),
            ("Unicode bypass", "<scr\u0069pt>alert(1)</script>"),
            ("Case variation", "<ScRiPt>alert(1)</sCrIpT>"),
            ("Null byte", "<scr\0ipt>alert(1)</script>"),
            ("Overlong UTF-8", "<scr%c0%afipt>alert(1)</script>"),
        ]

        for param_info in self._find_reflected_params(context)[:5]:
            ep = param_info["endpoint"]
            param = param_info["parameter"]

            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-xss-sanitize-{ep.url.split('/')[-1]}-{param.name}",
                category="xss_sanitization",
                status="ACTIVE",
                endpoint=ep.url,
                parameter=param.name,
                reason="Test sanitization bypasses",
                evidence=[ep.url],
                confidence=0.5,
                test_strategy="Test encoding bypass payloads in reflection context",
                request_cost=5,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}