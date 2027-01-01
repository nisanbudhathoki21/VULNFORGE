"""
Information Disclosure Agent.

Covers:
- Debug endpoints exposure
- Error message leakage
- Stack trace exposure
- Source map disclosure
- Directory listing
- Backup file exposure
- Version disclosure
- Internal IP/hostname disclosure
- API documentation exposure
- PII leakage
- Token in URL/logs
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List, Optional

from ...core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED, STATUS_CANDIDATE
)
from ..agents.base import SpecialistAgent, AgentContext, AgentResult, AgentPriority, agent_domain, agent_priority


@agent_domain("info")
@agent_priority(AgentPriority.HIGH)
class InfoDisclosureAgent(SpecialistAgent):
    """Information disclosure specialist agent."""

    agent_id = "info"
    agent_name = "Information Disclosure"
    domain = "info"
    priority = AgentPriority.HIGH
    supported_vulnerability_classes = [
        "info_debug_endpoints",
        "info_error_messages",
        "info_stack_traces",
        "info_sourcemaps",
        "info_directory_listing",
        "info_backup_files",
        "info_version_disclosure",
        "info_internal_disclosure",
        "info_api_docs",
        "info_pii_leakage",
        "info_token_exposure",
    ]

    async def execute(self, context: AgentContext) -> AgentResult:
        """Execute information disclosure checks."""
        results = AgentResult(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            status="RUNNING"
        )

        checks = [
            self._check_debug_endpoints(context),
            self._check_error_messages(context),
            self._check_stack_traces(context),
            self._check_sourcemaps(context),
            self._check_directory_listing(context),
            self._check_backup_files(context),
            self._check_version_disclosure(context),
            self._check_internal_disclosure(context),
            self._check_api_docs(context),
            self._check_pii_leakage(context),
            self._check_token_exposure(context),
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
    # Debug Endpoints
    # ============================================================

    async def _check_debug_endpoints(self, context: AgentContext) -> Dict[str, Any]:
        """Test for exposed debug endpoints."""
        findings = []
        hypotheses = []
        coverage = ["info_debug_endpoints"]

        debug_paths = [
            "/debug", "/debug/", "/debug.php", "/debug.aspx", "/debug.jsp",
            "/actuator", "/actuator/", "/actuator/health", "/actuator/env", "/actuator/beans",
            "/health", "/healthz", "/ready", "/live",
            "/metrics", "/prometheus", "/metrics/prometheus",
            "/trace", "/traces",
            "/h2-console", "/console", "/admin/console",
            "/swagger", "/swagger/", "/swagger-ui", "/swagger-ui/",
            "/api-docs", "/api-docs/", "/openapi", "/openapi.json",
            "/graphql", "/graphql/", "/graphiql", "/playground",
            "/.well-known", "/.git", "/.svn", "/.hg",
            "/server-status", "/server-info",
            "/phpinfo.php", "/info.php", "/test.php",
            "/elmah", "/elmah.axd",
            "/jenkins", "/ci", "/build",
        ]

        base_urls = set()
        for ep in context.scan_context.endpoints.values():
            if ep.scope_status == "IN_SCOPE":
                parsed = ep.url.split('/')
                if len(parsed) >= 3:
                    base_urls.add('/'.join(parsed[:3]))

        for base in list(base_urls)[:10]:
            for path in debug_paths[:20]:
                url = base + path
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-info-debug-{base.split('/')[-1]}-{path.replace('/', '-')}",
                    category="info_debug_endpoints",
                    status="ACTIVE",
                    endpoint=url,
                    reason=f"Debug endpoint {path} may be exposed at {url}",
                    evidence=[url],
                    confidence=0.5,
                    test_strategy="Request endpoint, check for sensitive info in response",
                    request_cost=1,
                    risk="LOW_READ_ONLY"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Error Messages
    # ============================================================

    async def _check_error_messages(self, context: AgentContext) -> Dict[str, Any]:
        """Test for verbose error messages."""
        findings = []
        hypotheses = []
        coverage = ["info_error_messages"]

        # Check existing responses for error patterns
        error_patterns = [
            (r"SQL syntax.*?error", "SQL error"),
            (r"ORA-\d{5}", "Oracle error"),
            (r"Microsoft.*?ODBC", "ODBC error"),
            (r"PostgreSQL.*?ERROR", "PostgreSQL error"),
            (r"MySQL.*?error", "MySQL error"),
            (r"Syntax error.*?near", "Syntax error"),
            (r"Uncaught exception", "Uncaught exception"),
            (r"Stack trace", "Stack trace"),
            (r"at .*?\(.*?\.java:\d+\)", "Java stack trace"),
            (r"File \"[^\"]+\", line \d+", "Python traceback"),
            (r"Traceback \(most recent call last\)", "Python traceback"),
            (r"Fatal error:", "PHP fatal error"),
            (r"Warning:.*?on line \d+", "PHP warning"),
            (r"Exception in thread", "Java exception"),
            (r"System\.NullReferenceException", ".NET exception"),
            (r"ArgumentNullException", ".NET exception"),
        ]

        for page in context.scan_context.pages:
            content = page.content or ""
            for pattern, desc in error_patterns:
                if re.search(pattern, content, re.I):
                    finding = Finding(
                        title=f"Verbose error message: {desc}",
                        category="info",
                        severity="medium",
                        description=f"Page {page.url} contains verbose error message: {desc}",
                        endpoint=page.url,
                        confidence=0.8,
                        status=STATUS_VERIFIED,
                        state="VERIFIED",
                        evidence=[EvidenceItem(
                            description=f"Error pattern found: {desc}",
                            request_summary=f"GET {page.url}",
                            response_summary=f"Matched pattern: {pattern}"
                        )],
                        remediation="Implement generic error pages. Disable debug mode in production. Log errors server-side only.",
                        impact="Error messages leak implementation details useful for further attacks.",
                        cwe="CWE-209",
                        owasp="A01:2021-Broken Access Control",
                    )
                    finding.id = f"VF-info-error-{page.url.split('/')[-1]}-{desc[:10]}"
                    findings.append(finding)
                    break  # One finding per page for errors

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Stack Traces
    # ============================================================

    async def _check_stack_traces(self, context: AgentContext) -> Dict[str, Any]:
        """Test for stack trace exposure."""
        findings = []
        hypotheses = []
        coverage = ["info_stack_traces"]

        stack_patterns = [
            (r"at\s+\w+\.\w+\s*\(.*?:\d+\)", "Java/.NET stack trace"),
            (r"File\s+\"[^\"]+\",\s+line\s+\d+", "Python traceback"),
            (r"Traceback\s*\(most recent call last\)", "Python traceback"),
            (r"at\s+[\w.$]+\s*\([\w\s]+\.java:\d+\)", "Java stack"),
            (r"#\d+\s+0x[0-9a-f]+\s+in\s+\w+", "C/C++ stack"),
            (r"\[\d+\]\s+[\w.]+\(\)", "Ruby/Go stack"),
        ]

        for page in context.scan_context.pages:
            content = page.content or ""
            for pattern, desc in stack_patterns:
                if re.search(pattern, content):
                    finding = Finding(
                        title=f"Stack trace exposed: {page.url}",
                        category="info",
                        severity="high",
                        description=f"Full stack trace exposed in response: {desc}",
                        endpoint=page.url,
                        confidence=0.9,
                        status=STATUS_VERIFIED,
                        state="VERIFIED",
                        evidence=[EvidenceItem(
                            description=f"Stack trace found: {desc}",
                            request_summary=f"GET {page.url}",
                            response_summary="Stack trace in response body"
                        )],
                        remediation="Disable detailed error messages in production. Use custom error pages.",
                        impact="Stack traces reveal code structure, libraries, versions, and potential attack surface.",
                        cwe="CWE-497",
                        owasp="A05:2021-Security Misconfiguration",
                    )
                    finding.id = f"VF-info-stack-{page.url.split('/')[-1]}"
                    findings.append(finding)
                    break

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Source Maps
    # ============================================================

    async def _check_sourcemaps(self, context: AgentContext) -> Dict[str, Any]:
        """Test for source map disclosure."""
        findings = []
        hypotheses = []
        coverage = ["info_sourcemaps"]

        for page in context.scan_context.pages:
            # Check for sourceMappingURL in JS
            js_urls = re.findall(r'<script[^>]+src=[\'"]([^\'"]+\.js)[\'"]', page.dom or "", re.I)
            js_urls.extend(re.findall(r'sourceMappingURL=([^\s]+)', page.content or ""))

            for js_url in js_urls[:5]:
                if js_url.endswith('.js'):
                    map_url = js_url + '.map'
                    hypothesis = HypothesisRecord(
                        hypothesis_id=f"hyp-info-sourcemap-{js_url.split('/')[-1]}",
                        category="info_sourcemaps",
                        status="ACTIVE",
                        endpoint=map_url,
                        reason=f"Source map may exist at {map_url}",
                        evidence=[js_url],
                        confidence=0.6,
                        test_strategy="Request .map file, analyze for original source, secrets, comments",
                        request_cost=1,
                        risk="LOW_READ_ONLY"
                    )
                    hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Directory Listing
    # ============================================================

    async def _check_directory_listing(self, context: AgentContext) -> Dict[str, Any]:
        """Test for directory listing exposure."""
        findings = []
        hypotheses = []
        coverage = ["info_directory_listing"]

        dir_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.url.endswith('/')
        ]

        for ep in dir_endpoints[:10]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-info-dirlist-{ep.url.split('/')[-2]}",
                category="info_directory_listing",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Directory endpoint {ep.url} may have listing enabled",
                evidence=[ep.url],
                confidence=0.5,
                test_strategy="Request directory, check for Index of / listing, check for file listing in response",
                request_cost=1,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Backup Files
    # ============================================================

    async def _check_backup_files(self, context: AgentContext) -> Dict[str, Any]:
        """Test for backup file exposure."""
        findings = []
        hypotheses = []
        coverage = ["info_backup_files"]

        backup_extensions = [
            ".bak", ".backup", ".old", ".orig", ".save", ".swp", ".swo",
            "~", ".tmp", ".temp", ".BAK", ".BACKUP",
            ".zip", ".tar", ".gz", ".tgz", ".rar", ".7z",
            ".sql", ".db", ".sqlite", ".sqlite3",
            ".env", ".env.bak", ".env.backup", ".env.old",
        ]

        base_urls = set()
        for ep in context.scan_context.endpoints.values():
            if ep.scope_status == "IN_SCOPE":
                parsed = ep.url.split('/')
                if len(parsed) >= 3:
                    base_urls.add('/'.join(parsed[:3]))

        for base in list(base_urls)[:5]:
            for ext in backup_extensions[:15]:
                url = base + ext
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-info-backup-{base.split('/')[-1]}-{ext}",
                    category="info_backup_files",
                    status="ACTIVE",
                    endpoint=url,
                    reason=f"Backup file {ext} may be exposed at {url}",
                    evidence=[url],
                    confidence=0.4,
                    test_strategy="Request backup file, check for sensitive content",
                    request_cost=1,
                    risk="LOW_READ_ONLY"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Version Disclosure
    # ============================================================

    async def _check_version_disclosure(self, context: AgentContext) -> Dict[str, Any]:
        """Test for version disclosure in headers and content."""
        findings = []
        hypotheses = []
        coverage = ["info_version_disclosure"]

        version_headers = [
            "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
            "x-generator", "x-drupal-cache", "x-varnish", "via",
            "x-backend-server", "x-server", "x-runtime",
        ]

        for page in context.scan_context.pages:
            for header in version_headers:
                value = page.headers.get(header, "").strip()
                if value:
                    finding = Finding(
                        title=f"Version disclosure via {header}: {value}",
                        category="info",
                        severity="low",
                        description=f"Header {header} discloses version: {value}",
                        endpoint=page.url,
                        confidence=0.9,
                        status=STATUS_VERIFIED,
                        state="VERIFIED",
                        evidence=[EvidenceItem(
                            description=f"Version in {header} header",
                            request_summary=f"GET {page.url}",
                            response_summary=f"{header}: {value}"
                        )],
                        remediation="Remove or obfuscate version headers. Configure servers to not disclose versions.",
                        impact="Version information helps attackers target specific vulnerabilities.",
                        cwe="CWE-200",
                        owasp="A05:2021-Security Misconfiguration",
                    )
                    finding.id = f"VF-info-version-{header}-{page.url.split('/')[-1]}"
                    findings.append(finding)

        # Check for version in content (WP, Drupal, etc.)
        version_patterns = [
            (r"WordPress\s+[\d.]+", "WordPress version"),
            (r"Drupal\s+[\d.]+", "Drupal version"),
            (r"Joomla!\s+[\d.]+", "Joomla version"),
            (r"v[\d.]+", "Generic version"),
            (r"version[\s:]+[\d.]+", "Version string"),
        ]

        for page in context.scan_context.pages:
            content = page.content or ""
            for pattern, desc in version_patterns:
                match = re.search(pattern, content, re.I)
                if match:
                    finding = Finding(
                        title=f"Version disclosure in content: {page.url}",
                        category="info",
                        severity="low",
                        description=f"Content reveals {desc}: {match.group()}",
                        endpoint=page.url,
                        confidence=0.7,
                        status=STATUS_VERIFIED,
                        state="VERIFIED",
                        evidence=[EvidenceItem(
                            description=f"Version in content: {desc}",
                            request_summary=f"GET {page.url}",
                            response_summary=f"Matched: {match.group()}"
                        )],
                        remediation="Remove version strings from client-facing content.",
                        impact="Version information aids targeted attacks.",
                        cwe="CWE-200",
                        owasp="A05:2021-Security Misconfiguration",
                    )
                    finding.id = f"VF-info-version-content-{page.url.split('/')[-1]}"
                    findings.append(finding)
                    break

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Internal IP/Hostname Disclosure
    # ============================================================

    async def _check_internal_disclosure(self, context: AgentContext) -> Dict[str, Any]:
        """Test for internal IP/hostname disclosure."""
        findings = []
        hypotheses = []
        coverage = ["info_internal_disclosure"]

        internal_patterns = [
            (r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "RFC1918 10.x"),
            (r"\b172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b", "RFC1918 172.x"),
            (r"\b192\.168\.\d{1,3}\.\d{1,3}\b", "RFC1918 192.168.x"),
            (r"\b127\.0\.0\.1\b", "Loopback"),
            (r"\blocalhost\b", "Localhost"),
            (r"\b[A-Za-z0-9-]+\.internal\b", "Internal domain"),
            (r"\b[A-Za-z0-9-]+\.local\b", "Local domain"),
            (r"\b[A-Za-z0-9-]+\.corp\b", "Corp domain"),
        ]

        for page in context.scan_context.pages:
            content = page.content or ""
            for pattern, desc in internal_patterns:
                if re.search(pattern, content):
                    finding = Finding(
                        title=f"Internal information disclosure: {page.url}",
                        category="info",
                        severity="medium",
                        description=f"Response contains internal {desc}",
                        endpoint=page.url,
                        confidence=0.7,
                        status=STATUS_VERIFIED,
                        state="VERIFIED",
                        evidence=[EvidenceItem(
                            description=f"Internal info: {desc}",
                            request_summary=f"GET {page.url}",
                            response_summary=f"Matched pattern: {pattern}"
                        )],
                        remediation="Filter internal IPs/hostnames from responses. Use reverse proxies to hide backend topology.",
                        impact="Internal topology disclosure aids lateral movement and SSRF.",
                        cwe="CWE-200",
                        owasp="A05:2021-Security Misconfiguration",
                    )
                    finding.id = f"VF-info-internal-{page.url.split('/')[-1]}"
                    findings.append(finding)
                    break

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # API Documentation Exposure
    # ============================================================

    async def _check_api_docs(self, context: AgentContext) -> Dict[str, Any]:
        """Test for exposed API documentation."""
        findings = []
        hypotheses = []
        coverage = ["info_api_docs"]

        api_doc_paths = [
            "/swagger.json", "/swagger.yaml", "/openapi.json", "/openapi.yaml",
            "/api-docs", "/api-docs/", "/api/swagger.json", "/v1/api-docs",
            "/graphql", "/graphql/schema", "/graphql/introspection",
            "/.well-known/openapi.json", "/.well-known/swagger.json",
        ]

        base_urls = set()
        for ep in context.scan_context.endpoints.values():
            if ep.scope_status == "IN_SCOPE":
                parsed = ep.url.split('/')
                if len(parsed) >= 3:
                    base_urls.add('/'.join(parsed[:3]))

        for base in list(base_urls)[:10]:
            for path in api_doc_paths:
                url = base + path
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-info-apidoc-{base.split('/')[-1]}-{path.replace('/', '-')}",
                    category="info_api_docs",
                    status="ACTIVE",
                    endpoint=url,
                    reason=f"API documentation may be exposed at {url}",
                    evidence=[url],
                    confidence=0.6,
                    test_strategy="Request endpoint, check for OpenAPI/Swagger/GraphQL schema",
                    request_cost=1,
                    risk="LOW_READ_ONLY"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # PII Leakage
    # ============================================================

    async def _check_pii_leakage(self, context: AgentContext) -> Dict[str, Any]:
        """Test for PII leakage in responses."""
        findings = []
        hypotheses = []
        coverage = ["info_pii_leakage"]

        pii_patterns = [
            (r"\b\d{3}-\d{2}-\d{4}\b", "SSN"),
            (r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b", "Credit card"),
            (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", "Email"),
            (r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "IP address"),
            (r"\"?password\"?\s*[:=]\s*\"?[^\s\"']+\"?", "Password in JSON"),
            (r"\"?api[_-]?key\"?\s*[:=]\s*\"?[^\s\"']+\"?", "API key in JSON"),
            (r"\"?secret\"?\s*[:=]\s*\"?[^\s\"']+\"?", "Secret in JSON"),
            (r"\"?token\"?\s*[:=]\s*\"?[^\s\"']+\"?", "Token in JSON"),
        ]

        for page in context.scan_context.pages:
            content = page.content or ""
            for pattern, desc in pii_patterns:
                matches = re.findall(pattern, content)
                if matches:
                    finding = Finding(
                        title=f"PII leakage: {desc} in {page.url}",
                        category="info",
                        severity="high",
                        description=f"Response contains {desc}: {matches[:3]}",
                        endpoint=page.url,
                        confidence=0.8,
                        status=STATUS_VERIFIED,
                        state="VERIFIED",
                        evidence=[EvidenceItem(
                            description=f"PII found: {desc}",
                            request_summary=f"GET {page.url}",
                            response_summary=f"Matches: {matches[:3]}"
                        )],
                        remediation="Never return PII in API responses unless explicitly requested with proper auth. Mask sensitive fields.",
                        impact="PII exposure violates privacy regulations and enables identity theft.",
                        cwe="CWE-200",
                        owasp="A01:2021-Broken Access Control",
                    )
                    finding.id = f"VF-info-pii-{desc}-{page.url.split('/')[-1]}"
                    findings.append(finding)
                    break

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Token Exposure in URLs/Logs
    # ============================================================

    async def _check_token_exposure(self, context: AgentContext) -> Dict[str, Any]:
        """Test for token exposure in URLs, referrers, logs."""
        findings = []
        hypotheses = []
        coverage = ["info_token_exposure"]

        # Check for tokens in URL parameters
        token_params = [
            p for p in context.scan_context.parameters.values()
            if p.name.lower() in {"token", "access_token", "refresh_token", "api_key", "apikey", "secret", "jwt", "auth", "session"}
        ]

        for param in token_params[:10]:
            finding = Finding(
                title=f"Sensitive parameter in URL: {param.name}",
                category="info",
                severity="medium",
                description=f"Parameter '{param.name}' with sensitive value appears in URL at {param.endpoint_url}",
                endpoint=param.endpoint_url,
                parameter=param.name,
                confidence=0.7,
                status=STATUS_VERIFIED,
                state="VERIFIED",
                evidence=[EvidenceItem(
                    description="Token in URL parameter",
                    request_summary=f"{param.source} {param.endpoint_url}",
                    response_summary=f"Parameter: {param.name}"
                )],
                remediation="Use POST bodies or headers for tokens. Never put secrets in URLs.",
                impact="Tokens in URLs leaked via browser history, referrer headers, server logs, proxies.",
                cwe="CWE-598",
                owasp="A01:2021-Broken Access Control",
            )
            finding.id = f"VF-info-token-url-{param.name}-{param.endpoint_url.split('/')[-1]}"
            findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}