"""
API and GraphQL Intelligence Agent.

Covers:
- REST endpoint discovery
- OpenAPI/Swagger analysis
- GraphQL schema introspection
- Undocumented endpoint identification
- Excessive data exposure
- Broken object/function authorization (API-specific)
- Pagination and filtering weaknesses
- Mass assignment indicators
- API version inconsistencies
- HTTP method/content-type discrepancies
- Runtime behavior vs documented contract differences
"""
from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Dict, List, Optional

from ...core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED, STATUS_CANDIDATE
)
from ..agents.base import SpecialistAgent, AgentContext, AgentResult, AgentPriority, agent_domain, agent_priority


@agent_domain("api")
@agent_priority(AgentPriority.HIGH)
class APIAgent(SpecialistAgent):
    """API and GraphQL intelligence specialist agent."""

    agent_id = "api"
    agent_name = "API & GraphQL Intelligence"
    domain = "api"
    priority = AgentPriority.HIGH
    supported_vulnerability_classes = [
        "api_endpoint_discovery",
        "api_openapi_analysis",
        "api_graphql_schema",
        "api_undocumented",
        "api_excessive_data",
        "api_bola",
        "api_bfla",
        "api_pagination",
        "api_mass_assignment",
        "api_version_inconsistency",
        "api_method_discrepancy",
        "api_runtime_contract",
    ]

    async def execute(self, context: AgentContext) -> AgentResult:
        """Execute API and GraphQL intelligence checks."""
        results = AgentResult(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            status="RUNNING"
        )

        checks = [
            self._check_endpoint_discovery(context),
            self._check_openapi_analysis(context),
            self._check_graphql_schema(context),
            self._check_undocumented_endpoints(context),
            self._check_excessive_data(context),
            self._check_api_bola(context),
            self._check_api_bfla(context),
            self._check_pagination_filtering(context),
            self._check_mass_assignment(context),
            self._check_version_inconsistency(context),
            self._check_method_discrepancy(context),
            self._check_runtime_contract(context),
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
    # REST Endpoint Discovery
    # ============================================================

    async def _check_endpoint_discovery(self, context: AgentContext) -> Dict[str, Any]:
        """Discover and catalog REST API endpoints."""
        findings = []
        hypotheses = []
        evidence = []
        coverage = ["api_endpoint_discovery"]

        api_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and
            (ep.url.startswith("/api/") or "/api/" in ep.url or ep.url.endswith("/api"))
        ]

        # Catalog endpoints
        for ep in api_endpoints:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-api-discover-{ep.url.split('/')[-1]}",
                category="api_endpoint_discovery",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Discovered API endpoint: {ep.method} {ep.url}",
                evidence=[ep.url],
                confidence=0.8,
                test_strategy="Catalog endpoint, analyze parameters, test authorization",
                request_cost=1,
                risk="PASSIVE"
            )
            hypotheses.append(hypothesis)

        # Evidence
        if api_endpoints:
            evidence.append(EvidenceItem(
                description=f"Discovered {len(api_endpoints)} API endpoints",
                detail={"endpoints": [{"method": ep.method, "url": ep.url, "params": [p.name for p in ep.params]} for ep in api_endpoints]}
            ))

        return {"findings": findings, "hypotheses": hypotheses, "evidence": evidence, "coverage": coverage}

    # ============================================================
    # OpenAPI/Swagger Analysis
    # ============================================================

    async def _check_openapi_analysis(self, context: AgentContext) -> Dict[str, Any]:
        """Analyze OpenAPI/Swagger specifications."""
        findings = []
        hypotheses = []
        evidence = []
        coverage = ["api_openapi_analysis"]

        api_docs = getattr(context.scan_context, "api_documents", [])

        for doc in api_docs:
            if doc.get("status") != "PARSED":
                continue

            operations = doc.get("operations", [])
            for op in operations[:20]:  # Limit
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-api-openapi-{op.get('operation_id', op.get('path', ''))}",
                    category="api_openapi_analysis",
                    status="ACTIVE",
                    endpoint=f"{op.get('method', '')} {op.get('path', '')}",
                    reason=f"Declared API operation: {op.get('method', '')} {op.get('path', '')}",
                    evidence=[doc.get("document_url", "")],
                    confidence=0.7,
                    test_strategy="Validate declared operation against runtime behavior",
                    request_cost=2,
                    risk="PASSIVE"
                )
                hypotheses.append(hypothesis)

                # Check for missing security requirements
                security = op.get("security", [])
                if not security:
                    finding = Finding(
                        title=f"API operation missing security requirements: {op.get('method', '')} {op.get('path', '')}",
                        category="api",
                        severity="medium",
                        description=f"Operation {op.get('method', '')} {op.get('path', '')} declares no security requirements.",
                        endpoint=doc.get("document_url", ""),
                        confidence=0.7,
                        status=STATUS_CANDIDATE,
                        state="CANDIDATE",
                        evidence=[EvidenceItem(
                            description="OpenAPI operation lacks security requirements",
                            detail={"operation": op, "document": doc.get("document_url")}
                        )],
                        remediation="Add security requirements (OAuth2, API key, etc.) to all API operations.",
                        impact="Operations may be accessible without authentication.",
                        cwe="CWE-306",
                        owasp="API1:2023-Broken Object Level Authorization",
                    )
                    finding.id = f"VF-api-openapi-noauth-{op.get('operation_id', '')[:12]}"
                    findings.append(finding)

            # Evidence
            evidence.append(EvidenceItem(
                description=f"OpenAPI document analyzed: {len(operations)} operations",
                detail={"document": doc.get("document_url"), "operations_count": len(operations)}
            ))

        return {"findings": findings, "hypotheses": hypotheses, "evidence": evidence, "coverage": coverage}

    # ============================================================
    # GraphQL Schema Introspection
    # ============================================================

    async def _check_graphql_schema(self, context: AgentContext) -> Dict[str, Any]:
        """GraphQL schema analysis via introspection."""
        findings = []
        hypotheses = []
        evidence = []
        coverage = ["api_graphql_schema"]

        # Find GraphQL endpoints
        gql_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and
            ("graphql" in ep.url.lower() or any(p.name.lower() == "query" for p in ep.params))
        ]

        for ep in gql_endpoints[:3]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-gql-introspect-{ep.url.split('/')[-1]}",
                category="api_graphql_schema",
                status="ACTIVE",
                endpoint=ep.url,
                reason="GraphQL endpoint may allow introspection",
                evidence=[ep.url],
                confidence=0.7,
                test_strategy="Introspection query, query depth analysis, field permissions",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_graphql_introspection(context, ep)
                if test_result:
                    evidence.append(test_result["evidence"])
                    if test_result["introspection_enabled"]:
                        finding = Finding(
                            title="GraphQL introspection enabled",
                            category="api",
                            severity="medium",
                            description=f"GraphQL endpoint {ep.url} allows full schema introspection.",
                            endpoint=ep.url,
                            confidence=0.9,
                            status=STATUS_VERIFIED,
                            state="VERIFIED",
                            evidence=[test_result["evidence"]],
                            remediation="Disable introspection in production. Implement query complexity/depth limits.",
                            impact="Attackers can enumerate entire schema, discover hidden fields, and craft targeted queries.",
                            cwe="CWE-200",
                            owasp="API3:2023-Broken Object Property Level Authorization",
                        )
                        finding.id = f"VF-gql-introspection-{ep.url.split('/')[-1]}"
                        findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "evidence": evidence, "coverage": coverage}

    async def _execute_graphql_introspection(self, context: AgentContext, ep: Endpoint) -> Optional[Dict[str, Any]]:
        """Execute GraphQL introspection query."""
        introspection_query = """
        query IntrospectionQuery {
            __schema {
                queryType { name }
                mutationType { name }
                subscriptionType { name }
                types { name kind description fields { name description type { name kind ofType { name kind } } } }
                directives { name description locations args { name description type { name kind ofType { name kind } } } }
            }
        }
        """

        try:
            resp = await context.requester.send(
                "POST", ep.url,
                body=json.dumps({"query": introspection_query}),
                headers={"Content-Type": "application/json"},
                module="graphql-introspection"
            )

            introspection_enabled = False
            schema_data = None

            if resp.status == 200:
                try:
                    data = json.loads(resp.body)
                    if data.get("data", {}).get("__schema"):
                        introspection_enabled = True
                        schema_data = data["data"]["__schema"]
                except:
                    pass

            return {
                "introspection_enabled": introspection_enabled,
                "schema": schema_data,
                "evidence": EvidenceItem(
                    description=f"GraphQL introspection: {'ENABLED' if introspection_enabled else 'DISABLED'}",
                    detail={"endpoint": ep.url, "introspection": introspection_enabled, "types_count": len(schema_data.get("types", [])) if schema_data else 0}
                )
            }
        except Exception as e:
            return {"introspection_enabled": False, "error": str(e),
                    "evidence": EvidenceItem(description="GraphQL introspection failed", detail={"error": str(e)})}

    # ============================================================
    # Undocumented Endpoint Identification
    # ============================================================

    async def _check_undocumented_endpoints(self, context: AgentContext) -> Dict[str, Any]:
        """Identify undocumented API endpoints."""
        findings = []
        hypotheses = []
        coverage = ["api_undocumented"]

        # Compare discovered endpoints with documented ones
        documented_paths = set()
        for doc in getattr(context.scan_context, "api_documents", []):
            for op in doc.get("operations", []):
                documented_paths.add((op.get("method", ""), op.get("path", "")))

        discovered_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and
            (ep.url.startswith("/api/") or "/api/" in ep.url)
        ]

        for ep in discovered_endpoints:
            path = ep.url.split("?")[0]  # Remove query
            # Normalize path (replace IDs with placeholders)
            import re
            normalized = re.sub(r'/\d+', '/{id}', path)
            normalized = re.sub(r'/[a-f0-9-]{36}', '/{uuid}', normalized)

            if (ep.method, normalized) not in documented_paths:
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-api-undoc-{ep.url.split('/')[-1]}",
                    category="api_undocumented",
                    status="ACTIVE",
                    endpoint=ep.url,
                    reason=f"Discovered endpoint {ep.method} {ep.url} not in API documentation",
                    evidence=[ep.url],
                    confidence=0.6,
                    test_strategy="Verify if endpoint is intentionally undocumented or forgotten",
                    request_cost=1,
                    risk="PASSIVE"
                )
                hypotheses.append(hypothesis)

                finding = Finding(
                    title=f"Undocumented API endpoint: {ep.method} {ep.url}",
                    category="api",
                    severity="low",
                    description=f"Endpoint {ep.method} {ep.url} was discovered but not present in API documentation.",
                    endpoint=ep.url,
                    method=ep.method,
                    confidence=0.6,
                    status=STATUS_CANDIDATE,
                    state="CANDIDATE",
                    evidence=[EvidenceItem(
                        description="Endpoint not found in OpenAPI/Swagger documentation",
                        detail={"endpoint": ep.url, "method": ep.method}
                    )],
                    remediation="Document all API endpoints. Remove or secure intentionally hidden endpoints.",
                    impact="Undocumented endpoints may lack security review and testing.",
                    cwe="CWE-200",
                    owasp="API9:2023-Improper Inventory Management",
                )
                finding.id = f"VF-api-undoc-{ep.url.split('/')[-1]}"
                findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Excessive Data Exposure
    # ============================================================

    async def _check_excessive_data(self, context: AgentContext) -> Dict[str, Any]:
        """Test for excessive data exposure in API responses."""
        findings = []
        hypotheses = []
        coverage = ["api_excessive_data"]

        api_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.method == "GET" and
            (ep.url.startswith("/api/") or "/api/" in ep.url)
        ]

        sensitive_fields = {"password", "ssn", "credit_card", "secret", "token", "key", "private", "internal", "hash", "salt"}

        for ep in api_endpoints[:10]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-api-excessive-{ep.url.split('/')[-1]}",
                category="api_excessive_data",
                status="ACTIVE",
                endpoint=ep.url,
                reason="API response may expose sensitive fields not needed by client",
                evidence=[ep.url],
                confidence=0.5,
                test_strategy="Analyze response fields for sensitive data; compare with minimal required fields",
                request_cost=2,
                risk="PASSIVE"
            )
            hypotheses.append(hypothesis)

            # Check cached responses
            for page in context.scan_context.pages:
                if page.url == ep.url and page.response_body:
                    try:
                        data = json.loads(page.body)
                        exposed = self._find_sensitive_fields(data, sensitive_fields)
                        if exposed:
                            finding = Finding(
                                title=f"Excessive data exposure in API: {ep.url}",
                                category="api",
                                severity="medium",
                                description=f"API response exposes sensitive fields: {', '.join(exposed)}",
                                endpoint=ep.url,
                                confidence=0.7,
                                status=STATUS_CANDIDATE,
                                state="CANDIDATE",
                                evidence=[EvidenceItem(
                                    description="Sensitive fields found in API response",
                                    detail={"exposed_fields": exposed}
                                )],
                                remediation="Implement field-level serialization. Return only fields required by client.",
                                impact="Unnecessary sensitive data exposure to clients.",
                                cwe="CWE-200",
                                owasp="API3:2023-Broken Object Property Level Authorization",
                            )
                            finding.id = f"VF-api-excessive-{ep.url.split('/')[-1]}"
                            findings.append(finding)
                    except:
                        pass

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    def _find_sensitive_fields(self, obj: Any, sensitive_fields: set, path: str = "") -> List[str]:
        """Recursively find sensitive fields in JSON object."""
        found = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                new_path = f"{path}.{k}" if path else k
                if any(sf in k.lower() for sf in sensitive_fields):
                    found.append(new_path)
                found.extend(self._find_sensitive_fields(v, sensitive_fields, new_path))
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                found.extend(self._find_sensitive_fields(v, sensitive_fields, f"{path}[{i}]"))
        return found

    # ============================================================
    # API BOLA
    # ============================================================

    async def _check_api_bola(self, context: AgentContext) -> Dict[str, Any]:
        """API-specific BOLA testing."""
        findings = []
        hypotheses = []
        coverage = ["api_bola"]

        # API BOLA is covered by the main AuthzAgent, but we can add API-specific checks
        # like testing with different API key scopes, JWT claims, etc.

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # API BFLA
    # ============================================================

    async def _check_api_bfla(self, context: AgentContext) -> Dict[str, Any]:
        """API-specific BFLA testing."""
        findings = []
        hypotheses = []
        coverage = ["api_bfla"]

        # Find mutating API endpoints
        mutating_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.method in ("POST", "PUT", "PATCH", "DELETE") and
            (ep.url.startswith("/api/") or "/api/" in ep.url)
        ]

        for ep in mutating_endpoints[:10]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-api-bfla-{ep.url.split('/')[-1]}",
                category="api_bfla",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Mutating API endpoint {ep.method} {ep.url} - test function authorization",
                evidence=[ep.url],
                confidence=0.6,
                test_strategy="Test with different roles/scopes; verify authorization enforcement",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Pagination and Filtering Weaknesses
    # ============================================================

    async def _check_pagination_filtering(self, context: AgentContext) -> Dict[str, Any]:
        """Test pagination and filtering for weaknesses."""
        findings = []
        hypotheses = []
        coverage = ["api_pagination"]

        list_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.method == "GET" and
            any(p.name.lower() in {"page", "limit", "offset", "cursor", "after", "before", "filter", "sort", "order"}
                for p in ep.params)
        ]

        for ep in list_endpoints[:10]:
            for param in ep.params:
                if param.name.lower() in {"limit", "offset", "page", "cursor"}:
                    hypothesis = HypothesisRecord(
                        hypothesis_id=f"hyp-api-pagination-{ep.url.split('/')[-1]}-{param.name}",
                        category="api_pagination",
                        status="ACTIVE",
                        endpoint=ep.url,
                        parameter=param.name,
                        reason=f"Pagination parameter '{param.name}' may allow excessive data retrieval",
                        evidence=[ep.url],
                        confidence=0.5,
                        test_strategy="Test limit overflow, negative offsets, cursor manipulation",
                        request_cost=3,
                        risk="LOW_READ_ONLY"
                    )
                    hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Mass Assignment
    # ============================================================

    async def _check_mass_assignment(self, context: AgentContext) -> Dict[str, Any]:
        """Test for mass assignment vulnerabilities."""
        findings = []
        hypotheses = []
        coverage = ["api_mass_assignment"]

        mutating_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and ep.method in ("POST", "PUT", "PATCH")
        ]

        sensitive_params = {"role", "is_admin", "admin", "privilege", "permissions", "group", "owner", "owner_id", "user_id", "account_id", "verified", "balance", "credit"}

        for ep in mutating_endpoints[:10]:
            for param in ep.params:
                if param.name.lower() in sensitive_params:
                    hypothesis = HypothesisRecord(
                        hypothesis_id=f"hyp-api-mass-{ep.url.split('/')[-1]}-{param.name}",
                        category="api_mass_assignment",
                        status="ACTIVE",
                        endpoint=ep.url,
                        parameter=param.name,
                        reason=f"Sensitive parameter '{param.name}' accepted in mutating request",
                        evidence=[ep.url],
                        confidence=0.6,
                        test_strategy="Test if parameter is actually processed; verify authorization",
                        request_cost=3,
                        risk="LOW_READ_ONLY"
                    )
                    hypotheses.append(hypothesis)

                    finding = Finding(
                        title=f"Potential mass assignment: {param.name} in {ep.method} {ep.url}",
                        category="api",
                        severity="high",
                        description=f"Mutating endpoint accepts sensitive parameter '{param.name}' which may allow privilege escalation.",
                        endpoint=ep.url,
                        parameter=param.name,
                        method=ep.method,
                        confidence=0.6,
                        status=STATUS_CANDIDATE,
                        state="CANDIDATE",
                        evidence=[EvidenceItem(
                            description="Sensitive parameter in mutating request",
                            detail={"parameter": param.name, "endpoint": ep.url, "method": ep.method}
                        )],
                        remediation="Implement allowlist of permitted fields. Never trust client-sent sensitive fields.",
                        impact="Attacker may modify privileged fields (role, owner, balance, etc.).",
                        cwe="CWE-915",
                        owasp="API6:2023-Unrestricted Access to Sensitive Business Flows",
                    )
                    finding.id = f"VF-api-mass-{ep.url.split('/')[-1]}-{param.name}"
                    findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Version Inconsistency
    # ============================================================

    async def _check_version_inconsistency(self, context: AgentContext) -> Dict[str, Any]:
        """Test API version inconsistencies."""
        findings = []
        hypotheses = []
        coverage = ["api_version_inconsistency"]

        # Find versioned endpoints
        versioned_endpoints = {}
        for ep in context.scan_context.endpoints.values():
            if ep.scope_status != "IN_SCOPE":
                continue
            import re
            match = re.search(r'/v(\d+)/', ep.url)
            if match:
                version = match.group(1)
                path = re.sub(r'/v\d+/', '/{version}/', ep.url)
                key = (ep.method, path)
                if key not in versioned_endpoints:
                    versioned_endpoints[key] = {}
                versioned_endpoints[key][version] = ep

        for (method, path), versions in versioned_endpoints.items():
            if len(versions) > 1:
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-api-version-{path}",
                    category="api_version_inconsistency",
                    status="ACTIVE",
                    endpoint=f"{method} {path}",
                    reason=f"Multiple API versions exist for {method} {path}: {', '.join(versions.keys())}",
                    evidence=[list(versions.values())[0].url],
                    confidence=0.6,
                    test_strategy="Compare behavior across versions; test for version skew vulnerabilities",
                    request_cost=4,
                    risk="LOW_READ_ONLY"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # HTTP Method/Content-Type Discrepancy
    # ============================================================

    async def _check_method_discrepancy(self, context: AgentContext) -> Dict[str, Any]:
        """Test HTTP method and content-type discrepancies."""
        findings = []
        hypotheses = []
        coverage = ["api_method_discrepancy"]

        api_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and (ep.url.startswith("/api/") or "/api/" in ep.url)
        ]

        for ep in api_endpoints[:20]:
            # Test unsupported methods
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-api-method-{ep.url.split('/')[-1]}",
                category="api_method_discrepancy",
                status="ACTIVE",
                endpoint=ep.url,
                reason=f"Test unsupported HTTP methods on {ep.method} {ep.url}",
                evidence=[ep.url],
                confidence=0.5,
                test_strategy="Test all HTTP methods; verify proper 405/404 responses",
                request_cost=5,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    # ============================================================
    # Runtime Behavior vs Documented Contract
    # ============================================================

    async def _check_runtime_contract(self, context: AgentContext) -> Dict[str, Any]:
        """Compare runtime behavior with documented contract."""
        findings = []
        hypotheses = []
        coverage = ["api_runtime_contract"]

        # For each documented operation, verify runtime matches
        for doc in getattr(context.scan_context, "api_documents", []):
            if doc.get("status") != "PARSED":
                continue

            for op in doc.get("operations", [])[:10]:
                method = op.get("method", "").upper()
                path = op.get("path", "")

                # Find matching runtime endpoint
                runtime_eps = [
                    ep for ep in context.scan_context.endpoints.values()
                    if ep.scope_status == "IN_SCOPE" and ep.method == method and
                    self._path_matches(path, ep.url)
                ]

                if not runtime_eps:
                    hypothesis = HypothesisRecord(
                        hypothesis_id=f"hyp-api-missing-{method}-{path}",
                        category="api_runtime_contract",
                        status="ACTIVE",
                        endpoint=f"{method} {path}",
                        reason=f"Documented operation {method} {path} not found in runtime",
                        evidence=[doc.get("document_url", "")],
                        confidence=0.7,
                        test_strategy="Verify if endpoint was removed, renamed, or never implemented",
                        request_cost=1,
                        risk="PASSIVE"
                    )
                    hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    def _path_matches(self, openapi_path: str, runtime_url: str) -> bool:
        """Check if OpenAPI path matches runtime URL."""
        import re
        # Convert OpenAPI path to regex
        pattern = re.sub(r'\{[^}]+\}', r'[^/]+', openapi_path)
        pattern = '^' + pattern + '($|\?)'
        return bool(re.match(pattern, runtime_url.split('?')[0]))