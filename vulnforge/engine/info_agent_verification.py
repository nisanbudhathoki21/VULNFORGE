"""
Information Disclosure Agent Verification Module.

Provides actual verification logic for information disclosure vulnerability classes:
- Debug endpoints exposure
- Error message leakage
- Stack trace exposure
- Source map disclosure
- Directory listing
- Backup file exposure
- Version disclosure in headers/content
- Internal IP/hostname disclosure
- API documentation exposure
- PII leakage in responses
- Token exposure in URLs/logs
"""
from __future__ import annotations

import asyncio
import re
import time
import uuid
from typing import Any, Dict, List, Optional

from ..core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED
)
from .agents.base import AgentContext
from .agent_verification import AgentVerifier, VerificationSpec, VerificationResult, register_agent_verifier


class InfoAgentVerifier(AgentVerifier):
    """Information Disclosure verifier."""

    agent_id = "info"
    agent_name = "Information Disclosure"
    supported_classes = [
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

    async def verify(self, spec: VerificationSpec) -> VerificationResult:
        """Execute information disclosure verification based on class type."""
        test_id = f"test-info-{spec.class_id}-{uuid.uuid4().hex[:8]}"
        started_at = time.time()

        if spec.class_id == "info_debug_endpoints":
            return await self._verify_debug_endpoints(spec, test_id, started_at)
        elif spec.class_id == "info_error_messages":
            return await self._verify_error_messages(spec, test_id, started_at)
        elif spec.class_id == "info_stack_traces":
            return await self._verify_stack_traces(spec, test_id, started_at)
        elif spec.class_id == "info_sourcemaps":
            return await self._verify_sourcemaps(spec, test_id, started_at)
        elif spec.class_id == "info_directory_listing":
            return await self._verify_directory_listing(spec, test_id, started_at)
        elif spec.class_id == "info_backup_files":
            return await self._verify_backup_files(spec, test_id, started_at)
        elif spec.class_id == "info_version_disclosure":
            return await self._verify_version_disclosure(spec, test_id, started_at)
        elif spec.class_id == "info_internal_disclosure":
            return await self._verify_internal_disclosure(spec, test_id, started_at)
        elif spec.class_id == "info_api_docs":
            return await self._verify_api_docs(spec, test_id, started_at)
        elif spec.class_id == "info_pii_leakage":
            return await self._verify_pii_leakage(spec, test_id, started_at)
        elif spec.class_id == "info_token_exposure":
            return await self._verify_token_exposure(spec, test_id, started_at)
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

    async def _verify_debug_endpoints(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test for exposed debug endpoints."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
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
            for ep in self._context.scan_context.endpoints.values():
                if ep.scope_status == "IN_SCOPE":
                    parsed = ep.url.split('/')
                    if len(parsed) >= 3:
                        base_urls.add('/'.join(parsed[:3]))

            for base in list(base_urls)[:5]:
                for path in debug_paths[:15]:
                    url = base + path
                    resp = await self._execute_request("GET", url, module="info-debug-endpoints")
                    exchange_ids.append(resp.exchange_id)

                    # Check for successful debug endpoint
                    if resp.status == 200:
                        body = resp.response_body or ""
                        # Check if response contains sensitive debug info
                        sensitive_indicators = [
                            "debug", "trace", "stack", "environment", "config",
                            "password", "secret", "token", "key", "api",
                            "health", "metrics", "actuator", "endpoint"
                        ]
                        found = [ind for ind in sensitive_indicators if ind.lower() in body.lower()]

                        vulnerable = True
                        observations.append({
                            "url": url,
                            "status": resp.status,
                            "sensitive_indicators": found,
                            "vulnerable": True
                        })
                        evidence_items.append(self._create_evidence(
                            description=f"Debug endpoint exposed: {url}",
                            request_summary=f"GET {url}",
                            response_summary=f"HTTP {resp.status} - contains debug information: {', '.join(found)}",
                            detail={"url": url, "indicators": found}
                        ))
                    else:
                        observations.append({
                            "url": url,
                            "status": resp.status,
                            "vulnerable": False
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
                "test_type": "info_debug_endpoints",
                "vulnerable": vulnerable,
                "remediation": "Disable debug endpoints in production. Remove or secure all debugging interfaces.",
                "impact": "Debug endpoints expose internal application state, configuration, and potentially sensitive data.",
                "cwe": "CWE-200",
                "owasp": "A05:2021-Security Misconfiguration",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_error_messages(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test for verbose error messages."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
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

            for page in self._context.scan_context.pages:
                content = page.content or ""
                for pattern, desc in error_patterns:
                    if re.search(pattern, content, re.I):
                        vulnerable = True
                        observations.append({
                            "url": page.url,
                            "error_type": desc,
                            "pattern": pattern,
                            "vulnerable": True
                        })
                        evidence_items.append(self._create_evidence(
                            description=f"Verbose error message: {desc}",
                            request_summary=f"GET {page.url}",
                            response_summary=f"Matched pattern: {pattern}",
                            detail={"pattern": pattern, "error_type": desc}
                        ))
                        break  # One finding per page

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
                "test_type": "info_error_messages",
                "vulnerable": vulnerable,
                "remediation": "Implement generic error pages. Disable debug mode in production. Log errors server-side only.",
                "impact": "Error messages leak implementation details useful for further attacks.",
                "cwe": "CWE-209",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_stack_traces(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test for stack trace exposure."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            stack_patterns = [
                (r"at\s+\w+\.\w+\s*\(.*?:\d+\)", "Java/.NET stack trace"),
                (r"File\s+\"[^\"]+\",\s+line\s+\d+", "Python traceback"),
                (r"Traceback\s*\(most recent call last\)", "Python traceback"),
                (r"at\s+[\w.$]+\s*\([\w\s]+\.java:\d+\)", "Java stack"),
                (r"#\d+\s+0x[0-9a-f]+\s+in\s+\w+", "C/C++ stack"),
                (r"\[\d+\]\s+[\w.]+\(\)", "Ruby/Go stack"),
            ]

            for page in self._context.scan_context.pages:
                content = page.content or ""
                for pattern, desc in stack_patterns:
                    if re.search(pattern, content):
                        vulnerable = True
                        observations.append({
                            "url": page.url,
                            "stack_type": desc,
                            "pattern": pattern,
                            "vulnerable": True
                        })
                        evidence_items.append(self._create_evidence(
                            description=f"Stack trace exposed: {page.url}",
                            request_summary=f"GET {page.url}",
                            response_summary="Stack trace in response body",
                            detail={"pattern": pattern, "stack_type": desc}
                        ))
                        break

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
                "test_type": "info_stack_traces",
                "vulnerable": vulnerable,
                "remediation": "Disable detailed error messages in production. Use custom error pages.",
                "impact": "Stack traces reveal code structure, libraries, versions, and potential attack surface.",
                "cwe": "CWE-497",
                "owasp": "A05:2021-Security Misconfiguration",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_sourcemaps(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test for source map disclosure."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            for page in self._context.scan_context.pages:
                # Check for sourceMappingURL in JS
                js_urls = re.findall(r'<script[^>]+src=[\'"]([^\'"]+\.js)[\'"]', page.dom or "", re.I)
                js_urls.extend(re.findall(r'sourceMappingURL=([^\s]+)', page.content or ""))

                for js_url in js_urls[:5]:
                    if js_url.endswith('.js'):
                        map_url = js_url + '.map'
                        resp = await self._execute_request("GET", map_url, module="info-sourcemap")
                        exchange_ids.append(resp.exchange_id)

                        if resp.status == 200:
                            try:
                                import json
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

                                if has_secrets:
                                    vulnerable = True
                                    observations.append({
                                        "url": map_url,
                                        "secrets_found": found_secrets,
                                        "vulnerable": True
                                    })
                                    evidence_items.append(self._create_evidence(
                                        description=f"Secrets found in source map: {map_url}",
                                        request_summary=f"GET {map_url}",
                                        response_summary=f"Source map contains secrets: {', '.join(found_secrets)}",
                                        detail={"url": map_url, "secrets": found_secrets, "sources_count": len(sources)}
                                    ))
                                else:
                                    observations.append({
                                        "url": map_url,
                                        "secrets_found": [],
                                        "vulnerable": False
                                    })

                            except json.JSONDecodeError:
                                observations.append({
                                    "url": map_url,
                                    "parse_error": True,
                                    "vulnerable": False
                                })

                        else:
                            observations.append({
                                "url": map_url,
                                "status": resp.status,
                                "accessible": False,
                                "vulnerable": False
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
                "test_type": "info_sourcemaps",
                "vulnerable": vulnerable,
                "remediation": "Disable source maps in production. Strip comments and secrets from build output.",
                "impact": "Source maps expose original source code, comments, and potentially secrets.",
                "cwe": "CWE-200",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_directory_listing(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test for directory listing exposure."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            dir_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and ep.url.endswith('/')
            ]

            for ep in dir_endpoints[:10]:
                resp = await self._execute_request("GET", ep.url, module="info-dirlist")
                exchange_ids.append(resp.exchange_id)

                body = resp.response_body or ""
                listing_indicators = ["Index of /", "Directory listing", "<title>Index of", "Parent Directory"]
                is_listing = any(ind.lower() in body.lower() for ind in listing_indicators)

                if is_listing:
                    vulnerable = True
                    observations.append({
                        "url": ep.url,
                        "status": resp.status,
                        "directory_listing": True,
                        "vulnerable": True
                    })
                    evidence_items.append(self._create_evidence(
                        description=f"Directory listing enabled: {ep.url}",
                        request_summary=f"GET {ep.url}",
                        response_summary=f"HTTP {resp.status} - directory listing enabled",
                        detail={"url": ep.url, "directory_listing": True}
                    ))
                else:
                    observations.append({
                        "url": ep.url,
                        "status": resp.status,
                        "directory_listing": False,
                        "vulnerable": False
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
                "test_type": "info_directory_listing",
                "vulnerable": vulnerable,
                "remediation": "Disable directory listing in web server configuration.",
                "impact": "Directory listing exposes file structure and potentially sensitive files.",
                "cwe": "CWE-548",
                "owasp": "A05:2021-Security Misconfiguration",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_backup_files(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test for backup file exposure."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            backup_extensions = [
                ".bak", ".backup", ".old", ".orig", ".save", ".swp", ".swo",
                "~", ".tmp", ".temp", ".BAK", ".BACKUP",
                ".zip", ".tar", ".gz", ".tgz", ".rar", ".7z",
                ".sql", ".db", ".sqlite", ".sqlite3",
                ".env", ".env.bak", ".env.backup", ".env.old",
            ]

            base_urls = set()
            for ep in self._context.scan_context.endpoints.values():
                if ep.scope_status == "IN_SCOPE":
                    parsed = ep.url.split('/')
                    if len(parsed) >= 3:
                        base_urls.add('/'.join(parsed[:3]))

            for base in list(base_urls)[:3]:
                for ext in backup_extensions[:10]:
                    url = base + ext
                    resp = await self._execute_request("GET", url, module="info-backup")
                    exchange_ids.append(resp.exchange_id)

                    if resp.status == 200:
                        body = resp.response_body or ""
                        # Check for sensitive content
                        sensitive_indicators = ["password", "secret", "token", "key", "api", "config", "database"]
                        found = [ind for ind in sensitive_indicators if ind.lower() in body.lower()]

                        vulnerable = True
                        observations.append({
                            "url": url,
                            "status": resp.status,
                            "sensitive_content": found,
                            "vulnerable": True
                        })
                        evidence_items.append(self._create_evidence(
                            description=f"Backup file exposed: {url}",
                            request_summary=f"GET {url}",
                            response_summary=f"HTTP {resp.status} - backup file contains: {', '.join(found)}",
                            detail={"url": url, "extension": ext, "content_indicators": found}
                        ))
                    else:
                        observations.append({
                            "url": url,
                            "status": resp.status,
                            "vulnerable": False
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
                "test_type": "info_backup_files",
                "vulnerable": vulnerable,
                "remediation": "Remove backup files from web-accessible directories. Configure web server to deny access to backup file extensions.",
                "impact": "Backup files can contain source code, credentials, and database dumps.",
                "cwe": "CWE-200",
                "owasp": "A05:2021-Security Misconfiguration",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_version_disclosure(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test for version disclosure in headers and content."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            version_headers = [
                "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                "x-generator", "x-drupal-cache", "x-varnish", "via",
                "x-backend-server", "x-server", "x-runtime",
            ]

            for page in self._context.scan_context.pages:
                for header in version_headers:
                    value = page.headers.get(header, "").strip()
                    if value:
                        vulnerable = True
                        observations.append({
                            "url": page.url,
                            "header": header,
                            "value": value,
                            "vulnerable": True
                        })
                        evidence_items.append(self._create_evidence(
                            description=f"Version disclosure via {header}: {value}",
                            request_summary=f"GET {page.url}",
                            response_summary=f"{header}: {value}",
                            detail={"header": header, "value": value}
                        ))

                # Check for version in content (WP, Drupal, etc.)
                version_patterns = [
                    (r"WordPress\s+[\d.]+", "WordPress version"),
                    (r"Drupal\s+[\d.]+", "Drupal version"),
                    (r"Joomla!\s+[\d.]+", "Joomla version"),
                    (r"v[\d.]+", "Generic version"),
                    (r"version[\s:]+[\d.]+", "Version string"),
                ]

                content = page.content or ""
                for pattern, desc in version_patterns:
                    match = re.search(pattern, content, re.I)
                    if match:
                        vulnerable = True
                        observations.append({
                            "url": page.url,
                            "version_type": desc,
                            "matched": match.group(),
                            "vulnerable": True
                        })
                        evidence_items.append(self._create_evidence(
                            description=f"Version disclosure in content: {page.url}",
                            request_summary=f"GET {page.url}",
                            response_summary=f"Matched: {match.group()}",
                            detail={"version_type": desc, "matched": match.group()}
                        })
                        break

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
                "test_type": "info_version_disclosure",
                "vulnerable": vulnerable,
                "remediation": "Remove or obfuscate version headers. Configure servers to not disclose versions. Remove version strings from client-facing content.",
                "impact": "Version information helps attackers target specific vulnerabilities.",
                "cwe": "CWE-200",
                "owasp": "A05:2021-Security Misconfiguration",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_internal_disclosure(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test for internal IP/hostname disclosure."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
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

            for page in self._context.scan_context.pages:
                content = page.content or ""
                for pattern, desc in internal_patterns:
                    if re.search(pattern, content):
                        vulnerable = True
                        observations.append({
                            "url": page.url,
                            "internal_info": desc,
                            "vulnerable": True
                        })
                        evidence_items.append(self._create_evidence(
                            description=f"Internal information disclosure: {page.url}",
                            request_summary=f"GET {page.url}",
                            response_summary=f"Matched pattern: {pattern}",
                            detail={"pattern": pattern, "desc": desc}
                        ))
                        break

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
                "test_type": "info_internal_disclosure",
                "vulnerable": vulnerable,
                "remediation": "Filter internal IPs/hostnames from responses. Use reverse proxies to hide backend topology.",
                "impact": "Internal topology disclosure aids lateral movement and SSRF.",
                "cwe": "CWE-200",
                "owasp": "A05:2021-Security Misconfiguration",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_api_docs(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test for exposed API documentation."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            api_doc_paths = [
                "/swagger.json", "/swagger.yaml", "/openapi.json", "/openapi.yaml",
                "/api-docs", "/api-docs/", "/api/swagger.json", "/v1/api-docs",
                "/graphql", "/graphql/schema", "/graphql/introspection",
                "/.well-known/openapi.json", "/.well-known/swagger.json",
            ]

            base_urls = set()
            for ep in self._context.scan_context.endpoints.values():
                if ep.scope_status == "IN_SCOPE":
                    parsed = ep.url.split('/')
                    if len(parsed) >= 3:
                        base_urls.add('/'.join(parsed[:3]))

            for base in list(base_urls)[:5]:
                for path in api_doc_paths:
                    url = base + path
                    resp = await self._execute_request("GET", url, module="info-apidoc")
                    exchange_ids.append(resp.exchange_id)

                    if resp.status == 200:
                        # Check if it's actually API documentation
                        body = resp.response_body or ""
                        try:
                            import json
                            json.loads(body)
                            is_json = True
                        except:
                            is_json = False

                        if is_json or "swagger" in body.lower() or "openapi" in body.lower() or "graphql" in body.lower():
                            vulnerable = True
                            observations.append({
                                "url": url,
                                "status": resp.status,
                                "type": "API documentation",
                                "vulnerable": True
                            })
                            evidence_items.append(self._create_evidence(
                                description=f"API documentation exposed: {url}",
                                request_summary=f"GET {url}",
                                response_summary=f"HTTP {resp.status} - API documentation found",
                                detail={"url": url, "type": "API documentation"}
                            ))
                        else:
                            observations.append({
                                "url": url,
                                "status": resp.status,
                                "accessible": True,
                                "vulnerable": False
                            })
                    else:
                        observations.append({
                            "url": url,
                            "status": resp.status,
                            "vulnerable": False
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
                "test_type": "info_api_docs",
                "vulnerable": vulnerable,
                "remediation": "Restrict API documentation access to authorized users only. Disable public introspection in production.",
                "impact": "API documentation exposes endpoint details, parameters, and authentication requirements to attackers.",
                "cwe": "CWE-200",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_pii_leakage(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test for PII leakage in responses."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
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

            for page in self._context.scan_context.pages:
                content = page.content or ""
                for pattern, desc in pii_patterns:
                    matches = re.findall(pattern, content)
                    if matches:
                        vulnerable = True
                        observations.append({
                            "url": page.url,
                            "pii_type": desc,
                            "matches": matches[:3],
                            "vulnerable": True
                        })
                        evidence_items.append(self._create_evidence(
                            description=f"PII leakage: {desc} in {page.url}",
                            request_summary=f"GET {page.url}",
                            response_summary=f"Matches: {matches[:3]}",
                            detail={"pii_type": desc, "matches": matches[:3]}
                        ))
                        break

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
                "test_type": "info_pii_leakage",
                "vulnerable": vulnerable,
                "remediation": "Never return PII in API responses unless explicitly requested with proper auth. Mask sensitive fields.",
                "impact": "PII exposure violates privacy regulations and enables identity theft.",
                "cwe": "CWE-200",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_token_exposure(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test for token exposure in URLs, referrers, logs."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            # Check for tokens in URL parameters
            token_params = [
                p for p in self._context.scan_context.parameters.values()
                if p.name.lower() in {"token", "access_token", "refresh_token", "api_key", "apikey", "secret", "jwt", "auth", "session"}
            ]

            for param in token_params[:10]:
                vulnerable = True
                observations.append({
                    "endpoint": param.endpoint_url,
                    "parameter": param.name,
                    "vulnerable": True
                })
                evidence_items.append(self._create_evidence(
                    description=f"Sensitive parameter in URL: {param.name}",
                    request_summary=f"{param.source} {param.endpoint_url}",
                    response_summary=f"Parameter: {param.name}",
                    detail={"parameter": param.name, "endpoint": param.endpoint_url}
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
                "test_type": "info_token_exposure",
                "vulnerable": vulnerable,
                "remediation": "Use POST bodies or headers for tokens. Never put secrets in URLs.",
                "impact": "Tokens in URLs leaked via browser history, referrer headers, server logs, proxies.",
                "cwe": "CWE-598",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
        )


# Register the verifier
info_verifier = InfoAgentVerifier()
register_agent_verifier(info_verifier)