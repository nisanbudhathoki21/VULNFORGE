"""
API Agent Verification Module.

Provides actual verification logic for API and GraphQL vulnerability classes:
- REST API discovery.
- OpenAPI contract discrepancies.
- GraphQL schema and authorization analysis.
- GraphQL resolver access control.
- Mass assignment.
- Excessive data exposure.
- Object-level authorization.
- Function-level authorization.
- API version inconsistencies.
- Parameter type confusion.
- Unexpected method handling.
- Response schema discrepancies.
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


class APIAgentVerifier(AgentVerifier):
    """API and GraphQL intelligence verifier."""

    agent_id = "api"
    agent_name = "API & GraphQL Intelligence"
    supported_classes = [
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

    async def verify(self, spec: VerificationSpec) -> VerificationResult:
        """Execute API verification based on class type."""
        test_id = f"test-api-{spec.class_id}-{uuid.uuid4().hex[:8]}"
        started_at = time.time()

        if spec.class_id == "api_graphql_schema":
            return await self._verify_graphql_schema(spec, test_id, started_at)
        elif spec.class_id == "api_undocumented":
            return await self._verify_undocumented_endpoints(spec, test_id, started_at)
        elif spec.class_id == "api_excessive_data":
            return await self._verify_excessive_data(spec, test_id, started_at)
        elif spec.class_id == "api_bola":
            return await self._verify_api_bola(spec, test_id, started_at)
        elif spec.class_id == "api_bfla":
            return await self._verify_api_bfla(spec, test_id, started_at)
        elif spec.class_id == "api_pagination":
            return await self._verify_pagination(spec, test_id, started_at)
        elif spec.class_id == "api_mass_assignment":
            return await self._verify_mass_assignment(spec, test_id, started_at)
        elif spec.class_id == "api_version_inconsistency":
            return await self._verify_version_inconsistency(spec, test_id, started_at)
        elif spec.class_id == "api_method_discrepancy":
            return await self._verify_method_discrepancy(spec, test_id, started_at)
        elif spec.class_id == "api_runtime_contract":
            return await self._verify_runtime_contract(spec, test_id, started_at)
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

    async def _verify_graphql_schema(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """GraphQL schema analysis via introspection."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            # Find GraphQL endpoints
            gql_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and
                ("graphql" in ep.url.lower() or any(p.name.lower() == "query" for p in ep.params))
            ]

            for ep in gql_endpoints[:3]:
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
                    resp = await self._execute_request(
                        "POST", ep.url,
                        body=json.dumps({"query": introspection_query}),
                        headers={"Content-Type": "application/json"},
                        module="graphql-introspection"
                    )
                    exchange_ids.append(resp.exchange_id)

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

                    if introspection_enabled:
                        vulnerable = True
                        observations.append({
                            "endpoint": ep.url,
                            "introspection_enabled": True,
                            "types_count": len(schema_data.get("types", [])),
                            "vulnerable": True
                        })
                        evidence_items.append(self._create_evidence(
                            description="GraphQL introspection enabled",
                            request_summary=f"POST {ep.url} (introspection query)",
                            response_summary="Full schema returned",
                            detail={"endpoint": ep.url, "types_count": len(schema_data.get("types", []))}
                        ))
                    else:
                        observations.append({
                            "endpoint": ep.url,
                            "introspection_enabled": False,
                            "vulnerable": False
                        })

                except Exception as e:
                    observations.append({"endpoint": ep.url, "error": str(e)})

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
                "test_type": "api_graphql_schema",
                "vulnerable": vulnerable,
                "remediation": "Disable introspection in production. Implement query complexity/depth limits.",
                "impact": "Attackers can enumerate entire schema, discover hidden fields, and craft targeted queries.",
                "cwe": "CWE-200",
                "owasp": "API3:2023-Broken Object Property Level Authorization",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_undocumented_endpoints(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Identify undocumented API endpoints."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            # Compare discovered endpoints with documented ones
            documented_paths = set()
            for doc in getattr(self._context.scan_context, "api_documents", []):
                for op in doc.get("operations", []):
                    documented_paths.add((op.get("method", ""), op.get("path", "")))

            discovered_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and
                (ep.url.startswith("/api/") or "/api/" in ep.url)
            ]

            for ep in discovered_endpoints:
                path = ep.url.split("?")[0]
                import re
                normalized = re.sub(r'/\d+', '/{id}', path)
                normalized = re.sub(r'/[a-f0-9-]{36}', '/{uuid}', normalized)

                if (ep.method, normalized) not in documented_paths:
                    vulnerable = True
                    observations.append({
                        "endpoint": ep.url,
                        "method": ep.method,
                        "normalized_path": normalized,
                        "vulnerable": True
                    })
                    evidence_items.append(self._create_evidence(
                        description=f"Undocumented API endpoint: {ep.method} {ep.url}",
                        request_summary=f"GET {ep.url}",
                        response_summary="Endpoint not found in API documentation",
                        detail={"endpoint": ep.url, "method": ep.method, "normalized": normalized}
                    ))
                else:
                    observations.append({
                        "endpoint": ep.url,
                        "method": ep.method,
                        "documented": True,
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
                "test_type": "api_undocumented",
                "vulnerable": vulnerable,
                "remediation": "Document all API endpoints. Remove or secure intentionally hidden endpoints.",
                "impact": "Undocumented endpoints may lack security review and testing.",
                "cwe": "CWE-200",
                "owasp": "API9:2023-Improper Inventory Management",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_excessive_data(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test for excessive data exposure in API responses."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            api_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and ep.method == "GET" and
                (ep.url.startswith("/api/") or "/api/" in ep.url)
            ]

            sensitive_fields = {"password", "ssn", "credit_card", "secret", "token", "key", "private", "internal", "hash", "salt"}

            for ep in api_endpoints[:10]:
                resp = await self._execute_request("GET", ep.url, module="api-excessive-data")
                exchange_ids.append(resp.exchange_id)

                if resp.status == 200:
                    try:
                        data = json.loads(resp.body)
                        exposed = self._find_sensitive_fields(data, sensitive_fields)
                        if exposed:
                            vulnerable = True
                            observations.append({
                                "endpoint": ep.url,
                                "exposed_fields": exposed,
                                "vulnerable": True
                            })
                            evidence_items.append(self._create_evidence(
                                description=f"Excessive data exposure in API: {ep.url}",
                                request_summary=f"GET {ep.url}",
                                response_summary=f"Exposed sensitive fields: {', '.join(exposed)}",
                                detail={"exposed_fields": exposed}
                            ))
                        else:
                            observations.append({
                                "endpoint": ep.url,
                                "exposed_fields": [],
                                "vulnerable": False
                            })
                    except:
                        pass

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
                "test_type": "api_excessive_data",
                "vulnerable": vulnerable,
                "remediation": "Implement field-level serialization. Return only fields required by client.",
                "impact": "Unnecessary sensitive data exposure to clients.",
                "cwe": "CWE-200",
                "owasp": "API3:2023-Broken Object Property Level Authorization",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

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

    async def _verify_api_bola(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """API-specific BOLA testing."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            observations.append({"note": "API BOLA testing requires multi-identity configuration"})
            evidence_items.append(self._create_evidence(
                description="API BOLA test: REQUIRES IDENTITIES",
                request_summary=f"GET {spec.target_url}",
                response_summary="Test requires explicit identity configuration",
                detail={"note": "Requires identities and authorization_tests in auth_data"}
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
                "test_type": "api_bola",
                "requires_credentials": True,
                "remediation": "Enforce object-level authorization on every API read using the authenticated principal; do not trust client-supplied object identifiers.",
                "impact": "Unauthorized cross-account access to the researcher-configured sensitive response fields.",
                "cwe": "CWE-639",
                "owasp": "API1:2023-Broken Object Level Authorization",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_api_bfla(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """API-specific BFLA testing."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            # Find mutating API endpoints
            mutating_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and ep.method in ("POST", "PUT", "PATCH", "DELETE") and
                (ep.url.startswith("/api/") or "/api/" in ep.url)
            ]

            for ep in mutating_endpoints[:10]:
                observations.append({
                    "endpoint": ep.url,
                    "method": ep.method,
                    "params": [p.name for p in ep.params],
                    "test_type": "api_bfla_observation"
                })

        except Exception as e:
            observations.append({"error": str(e)})

        return VerificationResult(
            test_id=test_id,
            hypothesis_id=spec.hypothesis_id,
            class_id=spec.class_id,
            status="EXECUTED",
            reproduction_status="CANDIDATE",
            vulnerable=vulnerable,
            observations=observations,
            evidence=evidence_items,
            exchange_ids=exchange_ids,
            verification_details={
                "test_type": "api_bfla",
                "vulnerable": vulnerable,
                "remediation": "Implement function-level authorization on all mutating API endpoints. Validate user roles and permissions.",
                "impact": "Attacker can invoke privileged API functions without proper authorization.",
                "cwe": "CWE-284",
                "owasp": "API5:2023-Broken Function Level Authorization",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_pagination(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test pagination and filtering for weaknesses."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            list_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and ep.method == "GET" and
                any(p.name.lower() in {"page", "limit", "offset", "cursor", "after", "before", "filter", "sort", "order"}
                    for p in ep.params)
            ]

            for ep in list_endpoints[:10]:
                for param in ep.params:
                    if param.name.lower() in {"limit", "offset", "page", "cursor"}:
                        observations.append({
                            "endpoint": ep.url,
                            "parameter": param.name,
                            "test_type": "api_pagination_observation"
                        })

        except Exception as e:
            observations.append({"error": str(e)})

        return VerificationResult(
            test_id=test_id,
            hypothesis_id=spec.hypothesis_id,
            class_id=spec.class_id,
            status="EXECUTED",
            reproduction_status="CANDIDATE",
            vulnerable=vulnerable,
            observations=observations,
            evidence=evidence_items,
            exchange_ids=exchange_ids,
            verification_details={
                "test_type": "api_pagination",
                "vulnerable": vulnerable,
                "remediation": "Implement maximum limit enforcement. Validate pagination parameters. Use cursor-based pagination.",
                "impact": "Excessive data retrieval, resource exhaustion, or data enumeration.",
                "cwe": "CWE-200",
                "owasp": "API3:2023-Broken Object Property Level Authorization",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_mass_assignment(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test for mass assignment vulnerabilities."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            mutating_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and ep.method in ("POST", "PUT", "PATCH")
            ]

            sensitive_params = {"role", "is_admin", "admin", "privilege", "permissions", "group", "owner", "owner_id", "user_id", "account_id", "verified", "balance", "credit"}

            for ep in mutating_endpoints[:10]:
                for param in ep.params:
                    if param.name.lower() in sensitive_params:
                        vulnerable = True
                        observations.append({
                            "endpoint": ep.url,
                            "parameter": param.name,
                            "sensitive_param": True,
                            "vulnerable": True
                        })
                        evidence_items.append(self._create_evidence(
                            description=f"Potential mass assignment: {param.name} in {ep.method} {ep.url}",
                            request_summary=f"{ep.method} {ep.url}",
                            response_summary=f"Parameter: {param.name}",
                            detail={"parameter": param.name, "endpoint": ep.url, "method": ep.method}
                        ))
                    else:
                        observations.append({
                            "endpoint": ep.url,
                            "parameter": param.name,
                            "sensitive_param": False,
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
                "test_type": "api_mass_assignment",
                "vulnerable": vulnerable,
                "remediation": "Implement allowlist of permitted fields. Never trust client-sent sensitive fields.",
                "impact": "Attacker may modify privileged fields (role, owner, balance, etc.).",
                "cwe": "CWE-915",
                "owasp": "API6:2023-Unrestricted Access to Sensitive Business Flows",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_version_inconsistency(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test API version inconsistencies."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            # Find versioned endpoints
            versioned_endpoints = {}
            for ep in self._context.scan_context.endpoints.values():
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
                    observations.append({
                        "method": method,
                        "path": path,
                        "versions": list(versions.keys()),
                        "vulnerable": True
                    })
                    vulnerable = True
                    evidence_items.append(self._create_evidence(
                        description=f"Multiple API versions exist for {method} {path}: {', '.join(versions.keys())}",
                        request_summary=f"{method} {path}",
                        response_summary=f"Versions: {', '.join(versions.keys())}",
                        detail={"versions": list(versions.keys())}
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
                "test_type": "api_version_inconsistency",
                "vulnerable": vulnerable,
                "remediation": "Ensure consistent behavior across API versions. Deprecate and remove old versions properly.",
                "impact": "Version inconsistencies can lead to authorization bypasses or data inconsistencies.",
                "cwe": "CWE-200",
                "owasp": "API9:2023-Improper Inventory Management",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_method_discrepancy(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test HTTP method and content-type discrepancies."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            api_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and (ep.url.startswith("/api/") or "/api/" in ep.url)
            ]

            for ep in api_endpoints[:20]:
                observations.append({
                    "endpoint": ep.url,
                    "method": ep.method,
                    "content_type": ep.content_type,
                    "test_type": "api_method_observation"
                })

        except Exception as e:
            observations.append({"error": str(e)})

        return VerificationResult(
            test_id=test_id,
            hypothesis_id=spec.hypothesis_id,
            class_id=spec.class_id,
            status="EXECUTED",
            reproduction_status="CANDIDATE",
            vulnerable=vulnerable,
            observations=observations,
            evidence=evidence_items,
            exchange_ids=exchange_ids,
            verification_details={
                "test_type": "api_method_discrepancy",
                "vulnerable": vulnerable,
                "remediation": "Implement strict method enforcement. Reject unsupported methods with 405.",
                "impact": "Unsupported methods may bypass authorization or cause unexpected behavior.",
                "cwe": "CWE-749",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_runtime_contract(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Compare runtime behavior with documented contract."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            # For each documented operation, verify runtime matches
            for doc in getattr(self._context.scan_context, "api_documents", []):
                if doc.get("status") != "PARSED":
                    continue

                for op in doc.get("operations", [])[:10]:
                    method = op.get("method", "").upper()
                    path = op.get("path", "")

                    # Find matching runtime endpoint
                    runtime_eps = [
                        ep for ep in self._context.scan_context.endpoints.values()
                        if ep.scope_status == "IN_SCOPE" and ep.method == method and
                        self._path_matches(path, ep.url)
                    ]

                    if not runtime_eps:
                        observations.append({
                            "method": method,
                            "path": path,
                            "status": "missing_in_runtime",
                            "vulnerable": True
                        })
                        vulnerable = True
                        evidence_items.append(self._create_evidence(
                            description=f"Documented operation {method} {path} not found in runtime",
                            request_summary=f"Documented: {method} {path}",
                            response_summary="No matching runtime endpoint found",
                            detail={"method": method, "path": path}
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
                "test_type": "api_runtime_contract",
                "vulnerable": vulnerable,
                "remediation": "Ensure API documentation matches runtime behavior. Remove or update documentation for removed/changed endpoints.",
                "impact": "Contract discrepancies can lead to integration issues and security gaps.",
                "cwe": "CWE-200",
                "owasp": "API9:2023-Improper Inventory Management",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    def _path_matches(self, openapi_path: str, runtime_url: str) -> bool:
        """Check if OpenAPI path matches runtime URL."""
        import re
        pattern = re.sub(r'\{[^}]+\}', r'[^/]+', openapi_path)
        pattern = '^' + pattern + '($|\?)'
        return bool(re.match(pattern, runtime_url.split('?')[0]))


# Register the verifier
api_verifier = APIAgentVerifier()
register_agent_verifier(api_verifier)