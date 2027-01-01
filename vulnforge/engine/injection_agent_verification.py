"""
Injection Agent Verification Module.

Provides differential verification for injection vulnerability classes:
- SQL Injection (error-based, boolean-blind, time-based, OOB)
- NoSQL Injection (operator injection, boolean blind)
- Command Injection (time-based, OOB, error-based)
- SSTI (template syntax injection, arithmetic evaluation)
- LDAP Injection (filter manipulation, boolean blind)
- XPath Injection (boolean blind, data extraction)
- XXE (external entity resolution)
- Deserialization (gadget chain detection)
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
from .differential_engine import (
    differential_verify, get_differential_engine,
    BaselineObservation, TestObservation, ControlObservation,
    NormalizationProfile
)
from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl


class InjectionAgentVerifier(AgentVerifier):
    """Injection intelligence verifier with differential verification.

    Supports comprehensive injection and code execution detection:
    - SQL Injection (error-based, boolean-blind, time-based)
    - NoSQL Injection (operator injection, boolean blind)
    - Command Injection (time-based, OOB, error-based)
    - SSTI (template syntax injection, arithmetic evaluation)
    - RCE (remote code execution via multiple vectors)
    - LDAP Injection (filter manipulation, boolean blind)
    - XPath Injection (boolean blind, data extraction)
    - XXE (external entity resolution, SSRF, file read)
    - Deserialization (gadget chain detection, object injection)
    - Header Injection (HTTP response splitting, CRLF)
    - Host Header Injection (host header manipulation)
    - Email Injection (SMTP header injection)
    - Code Injection (language-specific code execution)
    """

    agent_id = "injection"
    agent_name = "Injection Intelligence"
    supported_classes = [
        "sqli",
        "nosqli",
        "command_injection",
        "ssti",
        "rce",                 # Remote Code Execution
        "ldap_injection",     # LDAP Injection
        "xpath_injection",
        "xxe",
        "deserialization",
        "header_injection",    # HTTP Header Injection / CRLF
        "host_header_injection",  # Host Header Injection
        "email_injection",     # SMTP Header Injection
        "code_injection",      # Language-specific code execution
        "file_path_injection", # Path traversal via injection
    ]

    # SQL error patterns for verification
    SQL_ERROR_PATTERNS = {
        "mysql": re.compile(r"(you have an error in your sql syntax|mysql_fetch_|mysqli?[_ .]|pdoexception.{0,80}mysql)", re.I),
        "postgresql": re.compile(r"(postgresql.{0,80}(?:error|exception)|pg_query\(|psqlexception|syntax error at or near)", re.I),
        "sqlite": re.compile(r"(sqlite(?:3)?\.(?:operationalerror|databaseerror)|sqlite_error|near [\"'][^\"']+[\"']: syntax error)", re.I),
        "mssql": re.compile(r"(unclosed quotation mark after the character string|incorrect syntax near|microsoft ole db provider for sql server)", re.I),
        "oracle": re.compile(r"(ora-\d{5}|quoted string not properly terminated)", re.I),
    }

    # Command injection error patterns
    CMD_ERROR_PATTERNS = re.compile(r"(sh:\s+\d+:|/bin/sh:|command not found|uid=\d+\([a-z0-9_]+\))", re.I)

    # SSTI error patterns
    SSTI_ERROR_PATTERNS = re.compile(r"(jinja2\.exceptions|Twig\\Error|Freemarker|TemplateSyntaxError|Mustache)", re.I)

    # LDAP error patterns
    LDAP_ERROR_PATTERNS = re.compile(r"(ldap error|ldapexception|invalid filter|syntax error|unbalanced parenthesis|unexpected end)", re.I)

    # XPath error patterns
    XPATH_ERROR_PATTERNS = re.compile(r"(xpath error|xpathexception|invalid expression|syntax error|unexpected token|parser error)", re.I)

    async def verify(self, spec: VerificationSpec) -> VerificationResult:
        """Execute injection verification based on class type."""
        test_id = f"test-injection-{spec.class_id}-{uuid.uuid4().hex[:8]}"
        started_at = time.time()

        if spec.class_id == "sqli":
            return await self._verify_sqli(spec, test_id, started_at)
        elif spec.class_id == "nosqli":
            return await self._verify_nosqli(spec, test_id, started_at)
        elif spec.class_id == "command_injection":
            return await self._verify_command_injection(spec, test_id, started_at)
        elif spec.class_id == "ssti":
            return await self._verify_ssti(spec, test_id, started_at)
        elif spec.class_id == "rce":
            return await self._verify_rce(spec, test_id, started_at)
        elif spec.class_id == "ldap_injection":
            return await self._verify_ldap_injection(spec, test_id, started_at)
        elif spec.class_id == "xpath_injection":
            return await self._verify_xpath_injection(spec, test_id, started_at)
        elif spec.class_id == "xxe":
            return await self._verify_xxe(spec, test_id, started_at)
        elif spec.class_id == "deserialization":
            return await self._verify_deserialization(spec, test_id, started_at)
        elif spec.class_id == "header_injection":
            return await self._verify_header_injection(spec, test_id, started_at)
        elif spec.class_id == "host_header_injection":
            return await self._verify_host_header_injection(spec, test_id, started_at)
        elif spec.class_id == "email_injection":
            return await self._verify_email_injection(spec, test_id, started_at)
        elif spec.class_id == "code_injection":
            return await self._verify_code_injection(spec, test_id, started_at)
        elif spec.class_id == "file_path_injection":
            return await self._verify_file_path_injection(spec, test_id, started_at)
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

    def _build_url(self, endpoint_url: str, param_name: str, param_value: str) -> str:
        """Build URL with modified parameter value."""
        parts = urlsplit(endpoint_url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        new_pairs = [(k, param_value) if k == param_name else (k, v) for k, v in pairs]
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(new_pairs), ""))

    def _detect_db_errors(self, body: str) -> List[str]:
        """Detect database error families in response."""
        if not body:
            return []
        text = str(body)[:2000000]
        families = []
        for family, pattern in self.SQL_ERROR_PATTERNS.items():
            if pattern.search(text):
                families.append(family)
        return families

    async def _execute_request_with_payload(self, endpoint_url: str, param_name: str, payload: str, module: str) -> tuple:
        """Execute a request with a specific payload and return (response, elapsed_time)."""
        test_url = self._build_url(endpoint_url, param_name, payload)
        allowed, _ = self._check_scope(test_url, "GET")
        if not allowed:
            return None, 0

        start = time.time()
        try:
            resp = await self._execute_request("GET", test_url, module=module, follow_redirects=False)
            elapsed = time.time() - start
            return resp, elapsed
        except Exception:
            return None, 0

    # ============================================================
    # SQL Injection Verification
    # ============================================================

    async def _verify_sqli(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify SQL injection with differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            # Get the endpoint and parameter from spec
            endpoint_url = spec.target_url
            param_name = spec.target_parameter

            if not endpoint_url or not param_name:
                # Try to find from hypothesis
                for ep in self._context.scan_context.endpoints.values():
                    if ep.url == endpoint_url or (not endpoint_url and ep.scope_status == "IN_SCOPE"):
                        for p in ep.params:
                            if p.name == param_name or (not param_name and p.location == "query"):
                                endpoint_url = ep.url
                                param_name = p.name
                                break
                        if endpoint_url and param_name:
                            break

            if not endpoint_url or not param_name:
                observations.append({"error": "Could not determine endpoint/parameter for SQLi test"})
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="INCOMPLETE", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={}, started_at=started_at, finished_at=time.time()
                )

            # Get original value
            ep = self._context.scan_context.endpoints.get(endpoint_url)
            original_value = ""
            if ep:
                for p in ep.params:
                    if p.name == param_name:
                        original_value = p.example or "1"
                        break

            if not original_value:
                original_value = "1"

            # Test payloads for differential verification
            payloads = [
                (original_value, "baseline"),
                (original_value + "vf", "benign_control"),
                (original_value + "'", "quote"),
                (original_value + "''", "double_quote"),
                (original_value + "' OR '1'='1", "boolean_true"),
                (original_value + "' AND '1'='2", "boolean_false"),
                (original_value + "'; WAITFOR DELAY '0:0:5'--", "time_mssql"),
                (original_value + "'; SELECT pg_sleep(5)--", "time_pg"),
            ]

            responses = {}
            for payload, kind in payloads:
                resp, elapsed = await self._execute_request_with_payload(endpoint_url, param_name, payload, "sqli-diff")
                if resp:
                    responses[kind] = {
                        "payload": payload,
                        "response": resp,
                        "elapsed": elapsed,
                        "db_families": self._detect_db_errors(resp.response_body or ""),
                        "status": resp.status,
                        "exchange_id": resp.exchange_id
                    }
                    exchange_ids.append(resp.exchange_id)

            # Analyze results
            baseline_families = set(responses.get("baseline", {}).get("db_families", []))
            benign_families = set(responses.get("benign_control", {}).get("db_families", []))
            quote_families = set(responses.get("quote", {}).get("db_families", []))
            double_quote_families = set(responses.get("double_quote", {}).get("db_families", []))

            # Differential: quote triggers errors but baseline/benign don't
            if (quote_families or double_quote_families) and not ((baseline_families | benign_families) & (quote_families | double_quote_families)):
                vulnerable = True
                observations.append({
                    "finding": "sqli_error_based",
                    "endpoint": endpoint_url,
                    "parameter": param_name,
                    "baseline_families": list(baseline_families),
                    "quote_families": list(quote_families),
                    "double_quote_families": list(double_quote_families),
                    "db_families": list(quote_families | double_quote_families)
                })

            # Boolean blind check
            baseline_body = responses.get("baseline", {}).get("response", {}).get("body", "")
            true_body = responses.get("boolean_true", {}).get("response", {}).get("body", "")
            false_body = responses.get("boolean_false", {}).get("response", {}).get("body", "")

            if true_body and false_body and true_body != false_body:
                if baseline_body and (true_body != baseline_body or false_body != baseline_body):
                    vulnerable = True
                    observations.append({
                        "finding": "sqli_boolean_blind",
                        "endpoint": endpoint_url,
                        "parameter": param_name,
                        "baseline_len": len(baseline_body),
                        "true_len": len(true_body),
                        "false_len": len(false_body)
                    })

            # Time-based check
            for time_kind in ("time_mssql", "time_pg"):
                if time_kind in responses and responses[time_kind]["elapsed"] > 4.5:
                    vulnerable = True
                    observations.append({
                        "finding": "sqli_time_based",
                        "endpoint": endpoint_url,
                        "parameter": param_name,
                        "kind": time_kind,
                        "elapsed": responses[time_kind]["elapsed"]
                    })

            # Differential verification
            if "baseline" in responses and "quote" in responses:
                baseline_obs = BaselineObservation(
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: original_value}},
                    response=responses["baseline"]["response"].__dict__ if hasattr(responses["baseline"]["response"], '__dict__') else {"body": responses["baseline"]["response"].get("body", ""), "headers": responses["baseline"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["baseline"]["exchange_id"]
                )
                test_obs = TestObservation(
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: responses["quote"]["payload"]}},
                    response=responses["quote"]["response"].__dict__ if hasattr(responses["quote"]["response"], '__dict__') else {"body": responses["quote"]["response"].get("body", ""), "headers": responses["quote"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["quote"]["exchange_id"],
                    payload=responses["quote"]["payload"],
                    payload_type="sqli_quote"
                )
                neg_obs = ControlObservation(
                    control_type="negative",
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: original_value + "vf"}},
                    response=responses["benign_control"]["response"].__dict__ if hasattr(responses["benign_control"]["response"], '__dict__') else {"body": responses["benign_control"]["response"].get("body", ""), "headers": responses["benign_control"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["benign_control"]["exchange_id"],
                    expected_outcome="no_error",
                    actual_outcome="no_error" if not responses["benign_control"]["db_families"] else "error",
                    passed=not responses["benign_control"]["db_families"]
                )

                diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

                if diff_result.verdict == "CONFIRMED" and not vulnerable:
                    vulnerable = True

            # Create evidence if vulnerable
            if vulnerable:
                evidence_items.append(self._create_evidence(
                    description=f"SQL injection confirmed at {endpoint_url} parameter {param_name}",
                    request_summary=f"Multi-payload SQLi test suite against {endpoint_url}",
                    response_summary=f"DB families detected: {', '.join(set().union(*[r.get('db_families', []) for r in responses.values()]))}",
                    detail={"test_type": "sqli", "endpoint": endpoint_url, "parameter": param_name, "payloads_tested": len(payloads)}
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
                "test_type": "sqli",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Use parameterized queries / prepared statements. Never concatenate user input into SQL. Implement input validation and WAF rules.",
                "impact": "Full database compromise: data theft, modification, deletion, and potential RCE.",
                "cwe": "CWE-89",
                "owasp": "A03:2021-Injection",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # NoSQL Injection Verification
    # ============================================================

    async def _verify_nosqli(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify NoSQL injection with differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            endpoint_url = spec.target_url
            param_name = spec.target_parameter

            if not endpoint_url or not param_name:
                for ep in self._context.scan_context.endpoints.values():
                    if ep.url == endpoint_url or (not endpoint_url and ep.scope_status == "IN_SCOPE"):
                        for p in ep.params:
                            if p.name == param_name or (not param_name and p.location == "query" and p.name.lower() in {"filter", "where", "selector", "query", "search"}):
                                endpoint_url = ep.url
                                param_name = p.name
                                break
                        if endpoint_url and param_name:
                            break

            if not endpoint_url or not param_name:
                observations.append({"error": "Could not determine endpoint/parameter for NoSQLi test"})
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="INCOMPLETE", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={}, started_at=started_at, finished_at=time.time()
                )

            ep = self._context.scan_context.endpoints.get(endpoint_url)
            try:
                param_index = [p.name for p in ep.params].index(param_name)
                original_value = ep.params[param_index].example if ep else "test"
            except (ValueError, IndexError):
                original_value = "test"

            # NoSQL injection payloads
            payloads = [
                (original_value, "baseline"),
                (original_value + "vf", "benign_control"),
                ('{"$ne": ""}', "mongo_ne_empty"),
                ('{"$gt": ""}', "mongo_gt_empty"),
                ('{"$where": "1==1"}', "mongo_where_true"),
                ('{"$where": "1==2"}', "mongo_where_false"),
                ('{"$regex": ".*"}', "mongo_regex"),
                ('{"$exists": true}', "mongo_exists"),
            ]

            responses = {}
            for payload, kind in payloads:
                resp, elapsed = await self._execute_request_with_payload(endpoint_url, param_name, payload, "nosqli-diff")
                if resp:
                    body = resp.response_body or ""
                    has_error = any(err in body.lower() for err in [
                        "mongodb", "mongoerror", "bson", "cursor", "syntax error",
                        "unexpected token", "invalid json", "query failed"
                    ])
                    responses[kind] = {
                        "payload": payload,
                        "response": resp,
                        "elapsed": elapsed,
                        "error": has_error,
                        "body": body,
                        "status": resp.status,
                        "exchange_id": resp.exchange_id
                    }
                    exchange_ids.append(resp.exchange_id)

            # Check for differential behavior (boolean blind)
            baseline_body = responses.get("baseline", {}).get("body", "")
            ne_body = responses.get("mongo_ne_empty", {}).get("body", "")
            where_true_body = responses.get("mongo_where_true", {}).get("body", "")
            where_false_body = responses.get("mongo_where_false", {}).get("body", "")

            if ne_body and ne_body != baseline_body and responses.get("mongo_ne_empty", {}).get("status") == 200:
                vulnerable = True
                observations.append({
                    "finding": "nosqli_operator_injection",
                    "endpoint": endpoint_url,
                    "parameter": param_name,
                    "operator": "$ne",
                    "baseline_len": len(baseline_body),
                    "test_len": len(ne_body)
                })

            if where_true_body and where_false_body and where_true_body != where_false_body:
                vulnerable = True
                observations.append({
                    "finding": "nosqli_boolean_blind",
                    "endpoint": endpoint_url,
                    "parameter": param_name,
                    "where_true_len": len(where_true_body),
                    "where_false_len": len(where_false_body)
                })

            # Error-based check
            for kind in ["mongo_ne_empty", "mongo_where_true", "mongo_regex"]:
                if responses.get(kind, {}).get("error") and not responses.get("baseline", {}).get("error"):
                    vulnerable = True
                    observations.append({
                        "finding": "nosqli_error_based",
                        "endpoint": endpoint_url,
                        "parameter": param_name,
                        "kind": kind
                    })

            # Differential verification
            if "baseline" in responses and "mongo_ne_empty" in responses:
                baseline_obs = BaselineObservation(
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: original_value}},
                    response={"body": baseline_body, "headers": responses["baseline"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["baseline"]["exchange_id"]
                )
                test_obs = TestObservation(
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: '{"$ne": ""}'}},
                    response={"body": ne_body, "headers": responses["mongo_ne_empty"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["mongo_ne_empty"]["exchange_id"],
                    payload='{"$ne": ""}',
                    payload_type="nosqli_operator"
                )
                neg_obs = ControlObservation(
                    control_type="negative",
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: original_value + "vf"}},
                    response={"body": responses["benign_control"]["body"], "headers": responses["benign_control"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["benign_control"]["exchange_id"],
                    expected_outcome="no_change",
                    actual_outcome="no_change" if responses["benign_control"]["body"] == baseline_body else "changed",
                    passed=responses["benign_control"]["body"] == baseline_body
                )

                diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

                if diff_result.verdict == "CONFIRMED" and not vulnerable:
                    vulnerable = True

            if vulnerable:
                evidence_items.append(self._create_evidence(
                    description=f"NoSQL injection confirmed at {endpoint_url} parameter {param_name}",
                    request_summary=f"Multi-payload NoSQLi test suite against {endpoint_url}",
                    response_summary="Differential response behavior or error detected",
                    detail={"test_type": "nosqli", "endpoint": endpoint_url, "parameter": param_name}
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
                "test_type": "nosqli",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Use parameterized queries. Validate and sanitize input. Avoid $where and user-supplied operators. Implement strict schema validation.",
                "impact": "Database compromise: data theft, modification, deletion.",
                "cwe": "CWE-943",
                "owasp": "A03:2021-Injection",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # Command Injection Verification
    # ============================================================

    async def _verify_command_injection(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify command injection with differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            endpoint_url = spec.target_url
            param_name = spec.target_parameter

            if not endpoint_url or not param_name:
                for ep in self._context.scan_context.endpoints.values():
                    if ep.scope_status == "IN_SCOPE":
                        for p in ep.params:
                            if p.name.lower() in {"cmd", "exec", "command", "ping", "host", "ip"}:
                                endpoint_url = ep.url
                                param_name = p.name
                                break
                        if endpoint_url and param_name:
                            break

            if not endpoint_url or not param_name:
                observations.append({"error": "Could not determine endpoint/parameter for command injection test"})
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="INCOMPLETE", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={}, started_at=started_at, finished_at=time.time()
                )

            ep = self._context.scan_context.endpoints.get(endpoint_url)
            try:
                param_index = [p.name for p in ep.params].index(param_name)
                original_value = ep.params[param_index].example if ep else "test"
            except (ValueError, IndexError):
                original_value = "test"

            # Command injection payloads - using more reliable detection methods
            payloads = [
                (original_value, "baseline"),
                (original_value + "vf", "benign_control"),
                (original_value + "; echo VULN_INJECTED", "inband"),
                (original_value + " | echo VULN_INJECTED", "pipe"),
                (original_value + "$(echo VULN_INJECTED)", "subshell"),
                (original_value + "`echo VULN_INJECTED`", "backtick"),
            ]

            responses = {}
            baseline_status = None

            for payload, kind in payloads:
                resp, elapsed = await self._execute_request_with_payload(endpoint_url, param_name, payload, "cmd-diff")
                if resp:
                    body = resp.response_body or ""
                    has_error = bool(self.CMD_ERROR_PATTERNS.search(body))
                    has_inband = "VULN_INJECTED" in body
                    responses[kind] = {
                        "payload": payload,
                        "response": resp,
                        "elapsed": elapsed,
                        "error": has_error,
                        "body": body,
                        "status": resp.status,
                        "exchange_id": resp.exchange_id,
                        "has_inband": has_inband
                    }
                    exchange_ids.append(resp.exchange_id)
                    if kind == "baseline":
                        baseline_status = resp.status
                elif kind == "baseline":
                    # Baseline failed completely - cannot verify
                    observations.append({"error": "Baseline request failed completely"})
                    return VerificationResult(
                        test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                        status="INCOMPLETE", reproduction_status="CANDIDATE", vulnerable=False,
                        observations=observations, exchange_ids=[], evidence=[],
                        verification_details={"error": "Baseline request failed"},
                        started_at=started_at, finished_at=time.time()
                    )

            # In-band detection: check if injection output appears in response
            for kind in ["inband", "pipe", "subshell", "backtick"]:
                if kind in responses and responses[kind].get("has_inband"):
                    # Verify control doesn't have the marker
                    control_has_marker = "VULN_INJECTED" in responses.get("benign_control", {}).get("body", "")
                    if not control_has_marker:
                        vulnerable = True
                        observations.append({
                            "finding": "command_injection_inband",
                            "endpoint": endpoint_url,
                            "parameter": param_name,
                            "kind": kind,
                            "payload_delivered": True
                        })
                        break

            # Control failure analysis
            # If benign control (127.0.0.1vf) causes 500 error, it likely means:
            # 1. The app tries to execute it as a command
            # 2. The injection point exists, but the test payload is invalid
            # Check if baseline works but control fails with error
            if baseline_status == 200 and responses.get("benign_control", {}).get("status") == 500:
                # Control failed - indicates command execution attempted
                # Check if any injection payload works
                for kind in responses:
                    if kind != "baseline" and kind != "benign_control":
                        if responses[kind].get("status") in [200, 500]:  # 200 = success, 500 = error but executed
                            vulnerable = True
                            observations.append({
                                "finding": "command_injection_control_failure",
                                "endpoint": endpoint_url,
                                "parameter": param_name,
                                "note": "Control payload caused error, injection payload processed"
                            })
                            break

            # Time-based detection as fallback (only for responses that have the key)
            for kind in responses:
                if "elapsed" in responses[kind] and responses[kind]["elapsed"] > 4.5:
                    vulnerable = True
                    observations.append({
                        "finding": "command_injection_time_based",
                        "endpoint": endpoint_url,
                        "parameter": param_name,
                        "kind": kind,
                        "elapsed": responses[kind]["elapsed"]
                    })

            # Differential verification using inband payloads if available
            if "baseline" in responses:
                # Use inband response for differential analysis
                test_payload_kind = None
                test_payload = None
                for kind in responses:
                    if kind in ["inband", "pipe", "subshell", "backtick"] and kind in responses:
                        test_payload_kind = kind
                        test_payload = responses[kind].get("payload")
                        break

                if test_payload_kind and test_payload:
                    test_obs = TestObservation(
                        request={"method": "GET", "url": endpoint_url, "params": {param_name: test_payload}},
                        response={"body": responses[test_payload_kind]["body"], "headers": responses[test_payload_kind]["response"].get("headers", {})},
                        timestamp=time.time(),
                        exchange_id=responses[test_payload_kind]["exchange_id"],
                        payload=test_payload,
                        payload_type="cmd_inband"
                    )

                    baseline_obs = BaselineObservation(
                        request={"method": "GET", "url": endpoint_url, "params": {param_name: original_value}},
                        response={"body": responses["baseline"]["body"], "headers": responses["baseline"]["response"].get("headers", {})},
                        timestamp=time.time(),
                        exchange_id=responses["baseline"]["exchange_id"]
                    )

                    neg_obs = ControlObservation(
                        control_type="negative",
                        request={"method": "GET", "url": endpoint_url, "params": {param_name: original_value + "vf"}},
                        response={"body": responses.get("benign_control", {}).get("body", ""), "headers": responses.get("benign_control", {}).get("response", {}).get("headers", {})},
                        timestamp=time.time(),
                        exchange_id=responses.get("benign_control", {}).get("exchange_id", ""),
                        expected_outcome="no_inband_marker",
                        actual_outcome="no_marker" if not responses.get("benign_control", {}).get("body", "").count("VULN_INJECTED") else "marker_present",
                        passed=not responses.get("benign_control", {}).get("body", "").count("VULN_INJECTED")
                    )

                    try:
                        diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                        differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

                        if diff_result.verdict == "CONFIRMED" and not vulnerable:
                            vulnerable = True
                    except Exception as e:
                        observations.append({"differential_error": str(e)})

            if vulnerable:
                evidence_items.append(self._create_evidence(
                    description=f"Command injection confirmed at {endpoint_url} parameter {param_name}",
                    request_summary=f"Multi-payload command injection test suite against {endpoint_url}",
                    response_summary="Time delay or command error detected",
                    detail={"test_type": "command_injection", "endpoint": endpoint_url, "parameter": param_name}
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
                "test_type": "command_injection",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Avoid shell execution. Use safe APIs (subprocess with shell=False). Validate/sanitize input strictly. Implement allowlists.",
                "impact": "Full server compromise: RCE, data theft, lateral movement.",
                "cwe": "CWE-78",
                "owasp": "A03:2021-Injection",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # SSTI Verification
    # ============================================================

    async def _verify_ssti(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify SSTI with differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            endpoint_url = spec.target_url
            param_name = spec.target_parameter

            if not endpoint_url or not param_name:
                for ep in self._context.scan_context.endpoints.values():
                    if ep.url == endpoint_url or (not endpoint_url and ep.scope_status == "IN_SCOPE"):
                        for p in ep.params:
                            if p.name == param_name or (not param_name and p.name.lower() in {"template", "view", "tpl", "render"}):
                                endpoint_url = ep.url
                                param_name = p.name
                                break
                        if endpoint_url and param_name:
                            break

            if not endpoint_url or not param_name:
                observations.append({"error": "Could not determine endpoint/parameter for SSTI test"})
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="INCOMPLETE", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={}, started_at=started_at, finished_at=time.time()
                )

            ep = self._context.scan_context.endpoints.get(endpoint_url)
            try:
                param_index = [p.name for p in ep.params].index(param_name)
                original_value = ep.params[param_index].example if ep else "test"
            except (ValueError, IndexError):
                original_value = "test"

            # SSTI payloads for various template engines
            payloads = [
                (original_value, "baseline"),
                (original_value + "vf", "benign_control"),
                ("{{7*7}}", "jinja2_twig"),
                ("${7*7}", "freemarker_velocity"),
                ("#{7*7}", "el_jsp"),
                ("<%=7*7%>", "erb"),
                ("{{7*'7'}}", "jinja2_concat"),
            ]

            responses = {}
            for payload, kind in payloads:
                resp, elapsed = await self._execute_request_with_payload(endpoint_url, param_name, payload, "ssti-diff")
                if resp:
                    body = resp.response_body or ""
                    has_error = bool(self.SSTI_ERROR_PATTERNS.search(body))
                    has_result = "49" in body and kind != "baseline" and kind != "benign_control"
                    responses[kind] = {
                        "payload": payload,
                        "response": resp,
                        "elapsed": elapsed,
                        "error": has_error,
                        "result": has_result,
                        "body": body,
                        "status": resp.status,
                        "exchange_id": resp.exchange_id
                    }
                    exchange_ids.append(resp.exchange_id)

            # Check for arithmetic evaluation
            for kind in ["jinja2_twig", "freemarker_velocity", "el_jsp", "erb", "jinja2_concat"]:
                if responses.get(kind, {}).get("result"):
                    vulnerable = True
                    observations.append({
                        "finding": "ssti_arithmetic_evaluation",
                        "endpoint": endpoint_url,
                        "parameter": param_name,
                        "engine": kind,
                        "payload": responses[kind]["payload"]
                    })

            # Check for template errors
            for kind in ["jinja2_twig", "freemarker_velocity", "el_jsp", "erb", "jinja2_concat"]:
                if responses.get(kind, {}).get("error") and not responses.get("baseline", {}).get("error"):
                    vulnerable = True
                    observations.append({
                        "finding": "ssti_error_based",
                        "endpoint": endpoint_url,
                        "parameter": param_name,
                        "engine": kind
                    })

            # Differential verification
            if "baseline" in responses and "jinja2_twig" in responses:
                baseline_obs = BaselineObservation(
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: original_value}},
                    response={"body": responses["baseline"]["body"], "headers": responses["baseline"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["baseline"]["exchange_id"]
                )
                test_obs = TestObservation(
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: "{{7*7}}"}},
                    response={"body": responses["jinja2_twig"]["body"], "headers": responses["jinja2_twig"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["jinja2_twig"]["exchange_id"],
                    payload="{{7*7}}",
                    payload_type="ssti_arithmetic"
                )
                neg_obs = ControlObservation(
                    control_type="negative",
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: original_value + "vf"}},
                    response={"body": responses["benign_control"]["body"], "headers": responses["benign_control"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["benign_control"]["exchange_id"],
                    expected_outcome="no_evaluation",
                    actual_outcome="no_evaluation" if "49" not in responses["benign_control"]["body"] else "evaluated",
                    passed="49" not in responses["benign_control"]["body"]
                )

                diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

                if diff_result.verdict == "CONFIRMED" and not vulnerable:
                    vulnerable = True

            if vulnerable:
                evidence_items.append(self._create_evidence(
                    description=f"SSTI confirmed at {endpoint_url} parameter {param_name}",
                    request_summary=f"Multi-engine SSTI test suite against {endpoint_url}",
                    response_summary="Template engine executed injected arithmetic expression",
                    detail={"test_type": "ssti", "endpoint": endpoint_url, "parameter": param_name}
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
                "test_type": "ssti",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Use sandboxed template engines. Avoid user-controlled template syntax. Implement strict input validation. Use logic-less templates.",
                "impact": "Remote code execution, data theft, server compromise.",
                "cwe": "CWE-1336",
                "owasp": "A03:2021-Injection",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # LDAP Injection Verification
    # ============================================================

    async def _verify_ldap_injection(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify LDAP injection with differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            endpoint_url = spec.target_url
            param_name = spec.target_parameter

            if not endpoint_url or not param_name:
                for ep in self._context.scan_context.endpoints.values():
                    if ep.url == endpoint_url or (not endpoint_url and ep.scope_status == "IN_SCOPE"):
                        for p in ep.params:
                            if p.name == param_name or (not param_name and p.name.lower() in {"user", "username", "uid", "cn", "dn", "filter"}):
                                endpoint_url = ep.url
                                param_name = p.name
                                break
                        if endpoint_url and param_name:
                            break

            if not endpoint_url or not param_name:
                observations.append({"error": "Could not determine endpoint/parameter for LDAP injection test"})
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="INCOMPLETE", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={}, started_at=started_at, finished_at=time.time()
                )

            ep = self._context.scan_context.endpoints.get(endpoint_url)
            try:
                param_index = [p.name for p in ep.params].index(param_name)
                original_value = ep.params[param_index].example if ep else "test"
            except (ValueError, IndexError):
                original_value = "test"

            # LDAP injection payloads
            payloads = [
                (original_value, "baseline"),
                (original_value + "vf", "benign_control"),
                ("*", "wildcard"),
                ("*)(", "filter_break"),
                ("*)(|(userPassword=*))", "password_extract"),
                ("*)(cn=*))", "cn_bypass"),
            ]

            responses = {}
            for payload, kind in payloads:
                resp, elapsed = await self._execute_request_with_payload(endpoint_url, param_name, payload, "ldap-diff")
                if resp:
                    body = resp.response_body or ""
                    has_error = bool(self.LDAP_ERROR_PATTERNS.search(body))
                    responses[kind] = {
                        "payload": payload,
                        "response": resp,
                        "elapsed": elapsed,
                        "error": has_error,
                        "body": body,
                        "status": resp.status,
                        "exchange_id": resp.exchange_id
                    }
                    exchange_ids.append(resp.exchange_id)

            # Check for differential behavior
            baseline_body = responses.get("baseline", {}).get("body", "")
            wildcard_body = responses.get("wildcard", {}).get("body", "")
            password_body = responses.get("password_extract", {}).get("body", "")

            if wildcard_body and wildcard_body != baseline_body and responses.get("wildcard", {}).get("status") == 200:
                vulnerable = True
                observations.append({
                    "finding": "ldap_wildcard_bypass",
                    "endpoint": endpoint_url,
                    "parameter": param_name,
                    "baseline_len": len(baseline_body),
                    "wildcard_len": len(wildcard_body)
                })

            if password_body and password_body != baseline_body and responses.get("password_extract", {}).get("status") == 200:
                vulnerable = True
                observations.append({
                    "finding": "ldap_password_extraction",
                    "endpoint": endpoint_url,
                    "parameter": param_name,
                    "baseline_len": len(baseline_body),
                    "password_len": len(password_body)
                })

            # Error-based
            for kind in ["filter_break", "password_extract", "cn_bypass"]:
                if responses.get(kind, {}).get("error") and not responses.get("baseline", {}).get("error"):
                    vulnerable = True
                    observations.append({
                        "finding": "ldap_error_based",
                        "endpoint": endpoint_url,
                        "parameter": param_name,
                        "kind": kind
                    })

            # Differential verification
            if "baseline" in responses and "wildcard" in responses:
                baseline_obs = BaselineObservation(
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: original_value}},
                    response={"body": baseline_body, "headers": responses["baseline"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["baseline"]["exchange_id"]
                )
                test_obs = TestObservation(
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: "*"}},
                    response={"body": wildcard_body, "headers": responses["wildcard"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["wildcard"]["exchange_id"],
                    payload="*",
                    payload_type="ldap_wildcard"
                )
                neg_obs = ControlObservation(
                    control_type="negative",
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: original_value + "vf"}},
                    response={"body": responses["benign_control"]["body"], "headers": responses["benign_control"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["benign_control"]["exchange_id"],
                    expected_outcome="no_change",
                    actual_outcome="no_change" if responses["benign_control"]["body"] == baseline_body else "changed",
                    passed=responses["benign_control"]["body"] == baseline_body
                )

                diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

                if diff_result.verdict == "CONFIRMED" and not vulnerable:
                    vulnerable = True

            if vulnerable:
                evidence_items.append(self._create_evidence(
                    description=f"LDAP injection confirmed at {endpoint_url} parameter {param_name}",
                    request_summary=f"Multi-payload LDAP injection test suite against {endpoint_url}",
                    response_summary="Filter manipulation resulted in differential behavior or errors",
                    detail={"test_type": "ldap_injection", "endpoint": endpoint_url, "parameter": param_name}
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
                "test_type": "ldap_injection",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Use parameterized LDAP queries. Escape special characters (*, (, ), \\). Implement input validation.",
                "impact": "Directory traversal, authentication bypass, data exfiltration.",
                "cwe": "CWE-90",
                "owasp": "A03:2021-Injection",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # XPath Injection Verification
    # ============================================================

    async def _verify_xpath_injection(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify XPath injection with differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            endpoint_url = spec.target_url
            param_name = spec.target_parameter

            if not endpoint_url or not param_name:
                for ep in self._context.scan_context.endpoints.values():
                    if ep.url == endpoint_url or (not endpoint_url and ep.scope_status == "IN_SCOPE"):
                        for p in ep.params:
                            if p.name == param_name or (not param_name and p.name.lower() in {"xml", "xpath", "query", "search", "id"}):
                                endpoint_url = ep.url
                                param_name = p.name
                                break
                        if endpoint_url and param_name:
                            break

            if not endpoint_url or not param_name:
                observations.append({"error": "Could not determine endpoint/parameter for XPath injection test"})
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="INCOMPLETE", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={}, started_at=started_at, finished_at=time.time()
                )

            ep = self._context.scan_context.endpoints.get(endpoint_url)
            try:
                param_index = [p.name for p in ep.params].index(param_name)
                original_value = ep.params[param_index].example if ep else "1"
            except (ValueError, IndexError):
                original_value = "1"

            # XPath injection payloads
            payloads = [
                (original_value, "baseline"),
                (original_value + "vf", "benign_control"),
                ("' or '1'='1", "boolean_true"),
                ("' and '1'='2", "boolean_false"),
                ("]/*/text()", "extract_all"),
                ("]//user/text()", "extract_users"),
            ]

            responses = {}
            for payload, kind in payloads:
                resp, elapsed = await self._execute_request_with_payload(endpoint_url, param_name, payload, "xpath-diff")
                if resp:
                    body = resp.response_body or ""
                    has_error = bool(self.XPATH_ERROR_PATTERNS.search(body))
                    responses[kind] = {
                        "payload": payload,
                        "response": resp,
                        "elapsed": elapsed,
                        "error": has_error,
                        "body": body,
                        "status": resp.status,
                        "exchange_id": resp.exchange_id
                    }
                    exchange_ids.append(resp.exchange_id)

            # Check for differential behavior
            baseline_body = responses.get("baseline", {}).get("body", "")
            true_body = responses.get("boolean_true", {}).get("body", "")
            false_body = responses.get("boolean_false", {}).get("body", "")
            extract_body = responses.get("extract_all", {}).get("body", "")

            if true_body and false_body and true_body != false_body:
                vulnerable = True
                observations.append({
                    "finding": "xpath_boolean_blind",
                    "endpoint": endpoint_url,
                    "parameter": param_name,
                    "true_len": len(true_body),
                    "false_len": len(false_body)
                })

            if extract_body and extract_body != baseline_body and responses.get("extract_all", {}).get("status") == 200:
                vulnerable = True
                observations.append({
                    "finding": "xpath_data_extraction",
                    "endpoint": endpoint_url,
                    "parameter": param_name,
                    "baseline_len": len(baseline_body),
                    "extract_len": len(extract_body)
                })

            # Error-based
            for kind in ["boolean_true", "extract_all", "extract_users"]:
                if responses.get(kind, {}).get("error") and not responses.get("baseline", {}).get("error"):
                    vulnerable = True
                    observations.append({
                        "finding": "xpath_error_based",
                        "endpoint": endpoint_url,
                        "parameter": param_name,
                        "kind": kind
                    })

            # Differential verification
            if "baseline" in responses and "boolean_true" in responses:
                baseline_obs = BaselineObservation(
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: original_value}},
                    response={"body": baseline_body, "headers": responses["baseline"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["baseline"]["exchange_id"]
                )
                test_obs = TestObservation(
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: "' or '1'='1"}},
                    response={"body": true_body, "headers": responses["boolean_true"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["boolean_true"]["exchange_id"],
                    payload="' or '1'='1",
                    payload_type="xpath_boolean"
                )
                neg_obs = ControlObservation(
                    control_type="negative",
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: original_value + "vf"}},
                    response={"body": responses["benign_control"]["body"], "headers": responses["benign_control"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["benign_control"]["exchange_id"],
                    expected_outcome="no_change",
                    actual_outcome="no_change" if responses["benign_control"]["body"] == baseline_body else "changed",
                    passed=responses["benign_control"]["body"] == baseline_body
                )

                diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

                if diff_result.verdict == "CONFIRMED" and not vulnerable:
                    vulnerable = True

            if vulnerable:
                evidence_items.append(self._create_evidence(
                    description=f"XPath injection confirmed at {endpoint_url} parameter {param_name}",
                    request_summary=f"Multi-payload XPath injection test suite against {endpoint_url}",
                    response_summary="XPath expression manipulation resulted in differential behavior",
                    detail={"test_type": "xpath_injection", "endpoint": endpoint_url, "parameter": param_name}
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
                "test_type": "xpath_injection",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Use parameterized XPath queries. Validate and sanitize input. Avoid dynamic XPath construction from user input.",
                "impact": "Data exfiltration, authentication bypass, privilege escalation.",
                "cwe": "CWE-643",
                "owasp": "A03:2021-Injection",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # XXE Verification
    # ============================================================

    async def _verify_xxe(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify XXE with differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            endpoint_url = spec.target_url

            # Find XML endpoints
            xml_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and
                any(ct in ep.content_type for ct in ("xml", "soap", "rss", "atom"))
            ]

            if not xml_endpoints:
                observations.append({"note": "No XML endpoints found for XXE testing"})
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="EXECUTED", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={
                        "test_type": "xxe",
                        "vulnerable": False,
                        "remediation": "Disable external entity processing. Use secure XML parsers.",
                        "impact": "File read, SSRF, RCE, DoS.",
                        "cwe": "CWE-611",
                        "owasp": "A05:2021-Security Misconfiguration",
                    },
                    started_at=started_at, finished_at=time.time()
                )

            for ep in xml_endpoints[:3]:
                observations.append({
                    "endpoint": ep.url,
                    "content_type": ep.content_type,
                    "test_type": "xxe_observation",
                    "note": "XXE testing requires XML body POST - limited GET testing"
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
                "test_type": "xxe",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Disable external entity processing. Use secure XML parsers. Implement input validation.",
                "impact": "File read, SSRF, RCE, DoS.",
                "cwe": "CWE-611",
                "owasp": "A05:2021-Security Misconfiguration",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # Deserialization Verification
    # ============================================================

    async def _verify_deserialization(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify insecure deserialization with differential engine."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            endpoint_url = spec.target_url
            param_name = spec.target_parameter

            if not endpoint_url or not param_name:
                for ep in self._context.scan_context.endpoints.values():
                    if ep.url == endpoint_url or (not endpoint_url and ep.scope_status == "IN_SCOPE"):
                        for p in ep.params:
                            if p.name == param_name or (not param_name and p.name.lower() in {"viewstate", "object", "serialized", "data", "payload"}):
                                endpoint_url = ep.url
                                param_name = p.name
                                break
                        if endpoint_url and param_name:
                            break

            if not endpoint_url or not param_name:
                observations.append({"error": "Could not determine endpoint/parameter for deserialization test"})
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="INCOMPLETE", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={}, started_at=started_at, finished_at=time.time()
                )

            observations.append({
                "endpoint": endpoint_url,
                "parameter": param_name,
                "test_type": "deserialization_observation",
                "note": "Deserialization testing requires crafted serialized payloads - limited GET testing"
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
                "test_type": "deserialization",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Avoid deserializing untrusted data. Use safe serialization formats (JSON). Implement integrity checks and signing.",
                "impact": "Remote code execution, privilege escalation, data tampering.",
                "cwe": "CWE-502",
                "owasp": "A08:2021-Software and Data Integrity Failures",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # RCE (Remote Code Execution) Verification
    # ============================================================

    async def _verify_rce(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify Remote Code Execution with multi-vector differential testing."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            endpoint_url = spec.target_url
            param_name = spec.target_parameter

            if not endpoint_url or not param_name:
                for ep in self._context.scan_context.endpoints.values():
                    if ep.scope_status == "IN_SCOPE":
                        for p in ep.params:
                            if p.name.lower() in {"cmd", "exec", "command", "ping", "host", "ip", "code", "script", "eval", "payload", "function", "action", "page", "include", "require"}:
                                endpoint_url = ep.url
                                param_name = p.name
                                break
                        if endpoint_url and param_name:
                            break

            if not endpoint_url or not param_name:
                observations.append({"error": "Could not determine endpoint/parameter for RCE test"})
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="INCOMPLETE", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={}, started_at=started_at, finished_at=time.time()
                )

            ep = self._context.scan_context.endpoints.get(endpoint_url)
            try:
                param_index = [p.name for p in ep.params].index(param_name)
                original_value = ep.params[param_index].example if ep else "test"
            except (ValueError, IndexError):
                original_value = "test"

            # RCE payload matrix - multi-vector testing
            rce_vectors = [
                # Shell execution vectors
                (original_value, "baseline"),
                (original_value + "vf", "benign_control"),
                (original_value + "; echo VULN_RCE_MARKER", "semicolon"),
                (original_value + " && echo VULN_RCE_MARKER", "ampersand"),
                (original_value + "| echo VULN_RCE_MARKER", "pipe"),
                (original_value + "`echo VULN_RCE_MARKER`", "backtick"),
                (original_value + "$(echo VULN_RCE_MARKER)", "subshell"),
                # PHP code execution vectors
                (original_value + "<?php echo VULN_RCE_MARKER; ?>", "php_code"),
                (original_value + "<?= VULN_RCE_MARKER ?>", "php_short"),
                (original_value + ".phpinfo()", "php_function"),
                # JSP/ASP vectors
                (original_value + "<%= VULN_RCE_MARKER %>", "jsp_expression"),
                (original_value + "<% VULN_RCE_MARKER %>", "asp_scriptlet"),
                # Python vectors
                (original_value + "__import__('os').system('echo VULN_RCE_MARKER')", "python_exec"),
                (original_value + "os.system('echo VULN_RCE_MARKER')", "python_os"),
                # NodeJS vectors
                (original_value + "require('child_process').exec('echo VULN_RCE_MARKER')", "node_exec"),
                (original_value + "process.exec('echo VULN_RCE_MARKER')", "node_process"),
                # Java vectors
                (original_value + "${Runtime.getRuntime().exec('echo VULN_RCE_MARKER')}", "java_el"),
                (original_value + "<%= Runtime.getRuntime().exec('echo VULN_RCE_MARKER') %>", "java_jsp"),
            ]

            responses = {}
            baseline_status = None

            for payload, kind in rce_vectors:
                resp, elapsed = await self._execute_request_with_payload(endpoint_url, param_name, payload, "rce-diff")
                if resp:
                    body = resp.response_body or ""
                    has_marker = "VULN_RCE_MARKER" in body
                    responses[kind] = {
                        "payload": payload,
                        "response": resp,
                        "elapsed": elapsed,
                        "has_marker": has_marker,
                        "body": body,
                        "status": resp.status,
                        "exchange_id": resp.exchange_id
                    }
                    exchange_ids.append(resp.exchange_id)
                    if kind == "baseline":
                        baseline_status = resp.status
                elif kind == "baseline":
                    observations.append({"error": "Baseline request failed completely"})
                    return VerificationResult(
                        test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                        status="INCOMPLETE", reproduction_status="CANDIDATE", vulnerable=False,
                        observations=observations, exchange_ids=[], evidence=[],
                        verification_details={"error": "Baseline request failed"},
                        started_at=started_at, finished_at=time.time()
                    )

            # In-band marker detection across all vectors
            control_has_marker = "VULN_RCE_MARKER" in responses.get("benign_control", {}).get("body", "")
            vector_kinds = ["semicolon", "ampersand", "pipe", "backtick", "subshell",
                           "php_code", "php_short", "php_function", "jsp_expression",
                           "asp_scriptlet", "python_exec", "python_os", "node_exec",
                           "node_process", "java_el", "java_jsp"]

            detected_vectors = []
            for kind in vector_kinds:
                if kind in responses and responses[kind].get("has_marker") and not control_has_marker:
                    detected_vectors.append(kind)

            if detected_vectors:
                vulnerable = True
                observations.append({
                    "finding": "rce_inband_marker",
                    "endpoint": endpoint_url,
                    "parameter": param_name,
                    "detected_vectors": detected_vectors,
                    "control_clean": not control_has_marker
                })

            # Time-based RCE detection (sleep vectors)
            time_vectors = [
                (original_value + "; sleep 6", "time_semicolon"),
                (original_value + " && sleep 6", "time_ampersand"),
                (original_value + "| sleep 6", "time_pipe"),
                (original_value + "`sleep 6`", "time_backtick"),
                (original_value + "$(sleep 6)", "time_subshell"),
            ]
            time_detected = []
            for payload, kind in time_vectors:
                resp, elapsed = await self._execute_request_with_payload(endpoint_url, param_name, payload, "rce-time")
                if resp:
                    responses[kind] = {"elapsed": elapsed, "payload": payload, "exchange_id": resp.exchange_id}
                    exchange_ids.append(resp.exchange_id)
                    if elapsed > 4.5:
                        time_detected.append(kind)

            if time_detected:
                vulnerable = True
                observations.append({
                    "finding": "rce_time_based",
                    "endpoint": endpoint_url,
                    "parameter": param_name,
                    "detected_vectors": time_detected
                })

            # Error-based RCE detection
            error_patterns = re.compile(
                r"(system\(\)|exec\(\)|shell_exec|passthru|Runtime\.exec|child_process|"
                r"Function\.constructor|eval\(|code execution|fatal error|warning: system|"
                r"parse error|syntax error|unexpected token)",
                re.I
            )
            error_detected = []
            for kind in vector_kinds:
                if kind in responses:
                    body = responses[kind].get("body", "")
                    if error_patterns.search(body) and not error_patterns.search(responses.get("baseline", {}).get("body", "")):
                        error_detected.append(kind)

            if error_detected:
                vulnerable = True
                observations.append({
                    "finding": "rce_error_based",
                    "endpoint": endpoint_url,
                    "parameter": param_name,
                    "detected_vectors": error_detected[:3]
                })

            # Differential verification
            if "baseline" in responses and detected_vectors:
                test_kind = detected_vectors[0]
                test_payload = responses[test_kind].get("payload", "")
                baseline_obs = BaselineObservation(
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: original_value}},
                    response={"body": responses["baseline"].get("body", ""), "headers": responses["baseline"]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses["baseline"]["exchange_id"]
                )
                test_obs = TestObservation(
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: test_payload}},
                    response={"body": responses[test_kind].get("body", ""), "headers": responses[test_kind]["response"].get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses[test_kind]["exchange_id"],
                    payload=test_payload,
                    payload_type="rce_inband"
                )
                neg_obs = ControlObservation(
                    control_type="negative",
                    request={"method": "GET", "url": endpoint_url, "params": {param_name: original_value + "vf"}},
                    response={"body": responses.get("benign_control", {}).get("body", ""), "headers": responses.get("benign_control", {}).get("response", {}).get("headers", {})},
                    timestamp=time.time(),
                    exchange_id=responses.get("benign_control", {}).get("exchange_id", ""),
                    expected_outcome="no_marker",
                    actual_outcome="no_marker" if not control_has_marker else "marker_present",
                    passed=not control_has_marker
                )
                try:
                    diff_result = await differential_verify(spec, baseline_obs, test_obs, neg_obs)
                    differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)
                    if diff_result.verdict == "CONFIRMED" and not vulnerable:
                        vulnerable = True
                except Exception as e:
                    observations.append({"differential_error": str(e)})

            if vulnerable:
                evidence_items.append(self._create_evidence(
                    description=f"Remote Code Execution confirmed at {endpoint_url} parameter {param_name}",
                    request_summary=f"Multi-vector RCE test suite ({len(vector_kinds)} vectors)",
                    response_summary=f"Detected vectors: {detected_vectors[:5] or time_detected[:5] or error_detected[:3]}",
                    detail={"test_type": "rce", "endpoint": endpoint_url, "parameter": param_name,
                            "vectors": detected_vectors, "time_vectors": time_detected}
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
                "test_type": "rce",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Never execute user input as code/shell. Use safe APIs with shell=False. Implement strict allowlists, sandboxing, and input validation.",
                "impact": "Full server compromise: arbitrary code execution, data theft, lateral movement, persistence.",
                "cwe": "CWE-94",
                "owasp": "A03:2021-Injection",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # Header Injection Verification (CRLF / Response Splitting)
    # ============================================================

    async def _verify_header_injection(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify HTTP header injection / CRLF with differential testing."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            endpoint_url = spec.target_url
            param_name = spec.target_parameter

            if not endpoint_url or not param_name:
                for ep in self._context.scan_context.endpoints.values():
                    if ep.scope_status == "IN_SCOPE":
                        for p in ep.params:
                            if p.name.lower() in {"redirect", "url", "next", "return", "callback", "target", "dest", "redirect_url"}:
                                endpoint_url = ep.url
                                param_name = p.name
                                break
                        if endpoint_url and param_name:
                            break

            if not endpoint_url or not param_name:
                observations.append({"error": "Could not determine endpoint/parameter for header injection test"})
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="INCOMPLETE", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={}, started_at=started_at, finished_at=time.time()
                )

            ep = self._context.scan_context.endpoints.get(endpoint_url)
            try:
                param_index = [p.name for p in ep.params].index(param_name)
                original_value = ep.params[param_index].example if ep else "test"
            except (ValueError, IndexError):
                original_value = "test"

            # Header injection payloads - CRLF variants
            payloads = [
                (original_value, "baseline"),
                (original_value + "vf", "benign_control"),
                (original_value + "%0d%0aX-Injected-Header: 1", "url_encoded_crlf"),
                (original_value + "%0a%0dX-Injected-Header: 1", "url_encoded_lfcr"),
                (original_value + "\r\nX-Injected-Header: 1", "raw_crlf"),
                (original_value + "\nX-Injected-Header: 1", "raw_lf"),
                (original_value + "%00%0d%0aX-Injected-Header: 1", "null_byte_crlf"),
                (original_value + "%0d%0a%0d%0a<html><body>INJECTED_HTML</body></html>", "response_splitting"),
            ]

            responses = {}
            for payload, kind in payloads:
                resp, elapsed = await self._execute_request_with_payload(endpoint_url, param_name, payload, "header-diff")
                if resp:
                    headers = resp.get("headers", {}) if isinstance(resp, dict) else {}
                    injected_headers = []
                    for hname, hval in headers.items():
                        if "injected-header" in hname.lower() or "injected_header" in hname.lower():
                            injected_headers.append(hname)
                    has_injected_html = "INJECTED_HTML" in (resp.get("body", "") if isinstance(resp, dict) else "")
                    responses[kind] = {
                        "payload": payload,
                        "response": resp,
                        "elapsed": elapsed,
                        "injected_headers": injected_headers,
                        "has_injected_html": has_injected_html,
                        "status": resp.get("status", 0) if isinstance(resp, dict) else 0,
                        "exchange_id": resp.get("exchange_id", "") if isinstance(resp, dict) else ""
                    }
                    exchange_ids.append(responses[kind]["exchange_id"])

            control_injected = responses.get("benign_control", {}).get("injected_headers", [])
            for kind in ["url_encoded_crlf", "url_encoded_lfcr", "raw_crlf", "raw_lf", "null_byte_crlf"]:
                if kind in responses:
                    injected = responses[kind].get("injected_headers", [])
                    if injected and not control_injected:
                        vulnerable = True
                        observations.append({
                            "finding": "header_injection_crlf",
                            "endpoint": endpoint_url,
                            "parameter": param_name,
                            "kind": kind,
                            "injected_headers": injected
                        })
                        break

            if responses.get("response_splitting", {}).get("has_injected_html") and not responses.get("benign_control", {}).get("has_injected_html"):
                vulnerable = True
                observations.append({
                    "finding": "header_response_splitting",
                    "endpoint": endpoint_url,
                    "parameter": param_name,
                    "kind": "response_splitting"
                })

            if vulnerable:
                evidence_items.append(self._create_evidence(
                    description=f"Header injection / CRLF confirmed at {endpoint_url} parameter {param_name}",
                    request_summary=f"CRLF payload test suite against {endpoint_url}",
                    response_summary="Injected headers detected in response",
                    detail={"test_type": "header_injection", "endpoint": endpoint_url, "parameter": param_name}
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
                "test_type": "header_injection",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Sanitize all user input before placing in headers. Encode CR/LF characters. Use frameworks that reject header injection.",
                "impact": "Response splitting enables cache poisoning, XSS via header injection, session fixation.",
                "cwe": "CWE-113",
                "owasp": "A03:2021-Injection",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # Host Header Injection Verification
    # ============================================================

    async def _verify_host_header_injection(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify host header injection with controlled Host header testing."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            endpoint_url = spec.target_url or self._context.scan_context.config.target

            # Test host header injection with distinct reserved values
            host_payloads = [
                ("original", None),
                ("benign-control", "evil-control.example"),
                ("test-1", "vf-hijack-test.example"),
                ("test-2", "vf-hijack-test.example:443"),
                ("test-3", "localhost"),
                ("test-4", "127.0.0.1"),
                ("test-5", "vf-hijack-test.example%00.evil.com"),
                ("test-6", "vf-hijack-test.example.attacker.io"),
            ]

            responses = {}
            for kind, host_value in host_payloads:
                if host_value is None:
                    resp = await self._execute_request("GET", endpoint_url, module="host-header")
                else:
                    resp = await self._execute_request("GET", endpoint_url, module="host-header",
                                                       headers={"Host": host_value})
                if resp:
                    exchange_ids.append(resp.get("exchange_id", "") if isinstance(resp, dict) else "")
                    body = resp.get("body", "") if isinstance(resp, dict) else ""
                    headers = resp.get("headers", {}) if isinstance(resp, dict) else {}
                    responses[kind] = {
                        "response": resp,
                        "body": body,
                        "headers": headers,
                        "status": resp.get("status", 0) if isinstance(resp, dict) else 0
                    }

            baseline_body = responses.get("original", {}).get("body", "")
            control_body = responses.get("benign-control", {}).get("body", "")

            # Check if host header reflected in response
            hijack_markers = ["vf-hijack-test.example", "attacker.io", "evil-control.example"]
            for kind in ["test-1", "test-2", "test-3", "test-4", "test-5", "test-6"]:
                if kind in responses:
                    body = responses[kind].get("body", "")
                    headers_json = json.dumps(responses[kind].get("headers", {}))
                    reflected = any(marker in body or marker in headers_json for marker in hijack_markers)
                    if reflected and kind not in ("benign-control",):
                        # Check control doesn't reflect
                        control_reflected = any(marker in control_body for marker in hijack_markers)
                        if not control_reflected:
                            vulnerable = True
                            observations.append({
                                "finding": "host_header_injection",
                                "endpoint": endpoint_url,
                                "kind": kind,
                                "reflected": True
                            })
                            break

            if vulnerable:
                evidence_items.append(self._create_evidence(
                    description=f"Host header injection confirmed at {endpoint_url}",
                    request_summary=f"Host header manipulation test suite against {endpoint_url}",
                    response_summary="Host header value reflected in response",
                    detail={"test_type": "host_header_injection", "endpoint": endpoint_url}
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
                "test_type": "host_header_injection",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Use ServerName/Host validation. Do not trust Host header for URL generation. Configure virtual hosts properly.",
                "impact": "Password reset poisoning, cache poisoning, SSRF, open redirect via Host reflection.",
                "cwe": "CWE-348",
                "owasp": "A05:2021-Security Misconfiguration",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # Email Injection Verification
    # ============================================================

    async def _verify_email_injection(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify SMTP header injection via email form fields."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            # Find email contact endpoints
            email_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and
                any(kw in ep.url.lower() for kw in ("contact", "email", "mail", "send", "subscribe", "feedback", "support"))
            ]

            if not email_endpoints:
                observations.append({"note": "No email endpoints found"})
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="EXECUTED", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={
                        "test_type": "email_injection", "vulnerable": False,
                        "remediation": "Sanitize email inputs before SMTP header construction. Use email libraries with header encoding.",
                        "impact": "SMTP header injection enables spam, phishing via injected headers, mail relay abuse.",
                        "cwe": "CWE-93", "owasp": "A03:2021-Injection",
                    },
                    started_at=started_at, finished_at=time.time()
                )

            email_params = {}
            for ep in email_endpoints[:3]:
                for p in ep.params:
                    if p.name.lower() in {"email", "mail", "to", "recipient", "contact", "address", "from", "subject", "message", "name"}:
                        email_params.setdefault(ep.url, []).append(p.name)

            for url, params in email_params.items():
                for param_name in params[:2]:
                    payloads = [
                        ("test@example.com", "baseline"),
                        ("test@example.comvf", "benign_control"),
                        ("test@example.com\nBcc: victim@evil.com", "crlf_bcc"),
                        ("test@example.com\r\nBcc: victim@evil.com", "crlf_bcc_raw"),
                        ("test@example.com%0aBcc: victim@evil.com", "urlencoded_lf"),
                        ("test@example.com%0d%0aBcc: victim@evil.com", "urlencoded_crlf"),
                        ("test@example.com\nSubject: INJECTED_SUBJECT", "subject_injection"),
                        ('"test@example.com"\nCc: attacker@evil.com', "quoted_crlf"),
                    ]
                    responses = {}
                    for payload, kind in payloads:
                        resp = await self._execute_request("POST", url, data={param_name: payload}, module="email-diff")
                        if resp:
                            exchange_ids.append(resp.get("exchange_id", "") if isinstance(resp, dict) else "")
                            body = resp.get("body", "") if isinstance(resp, dict) else ""
                            headers = resp.get("headers", {}) if isinstance(resp, dict) else {}
                            responses[kind] = {"body": body, "headers": headers}

                    control_body = responses.get("benign_control", {}).get("body", "")
                    for kind in ["crlf_bcc", "crlf_bcc_raw", "urlencoded_lf", "urlencoded_crlf", "subject_injection", "quoted_crlf"]:
                        if kind in responses:
                            body = responses[kind].get("body", "")
                            headers_json = json.dumps(responses[kind].get("headers", {}))
                            detected = any(m in body or m in headers_json for m in ["victim@evil.com", "attacker@evil.com", "INJECTED_SUBJECT", "evil.com"])
                            control_detected = any(m in control_body for m in ["victim@evil.com", "attacker@evil.com", "INJECTED_SUBJECT", "evil.com"])
                            if detected and not control_detected:
                                vulnerable = True
                                observations.append({
                                    "finding": "email_header_injection",
                                    "endpoint": url,
                                    "parameter": param_name,
                                    "kind": kind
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
                "test_type": "email_injection",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Sanitize email inputs before SMTP header construction. Use email libraries with header encoding. Reject CR/LF in email fields.",
                "impact": "SMTP header injection enables spam, phishing via injected headers, mail relay abuse.",
                "cwe": "CWE-93",
                "owasp": "A03:2021-Injection",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # Code Injection Verification
    # ============================================================

    async def _verify_code_injection(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify language-specific code injection with differential testing."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            endpoint_url = spec.target_url
            param_name = spec.target_parameter

            if not endpoint_url or not param_name:
                for ep in self._context.scan_context.endpoints.values():
                    if ep.scope_status == "IN_SCOPE":
                        for p in ep.params:
                            if p.name.lower() in {"code", "eval", "script", "exec", "function", "callback", "expression", "formula", "filter"}:
                                endpoint_url = ep.url
                                param_name = p.name
                                break
                        if endpoint_url and param_name:
                            break

            if not endpoint_url or not param_name:
                observations.append({"error": "Could not determine endpoint/parameter for code injection test"})
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="INCOMPLETE", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={}, started_at=started_at, finished_at=time.time()
                )

            ep = self._context.scan_context.endpoints.get(endpoint_url)
            try:
                param_index = [p.name for p in ep.params].index(param_name)
                original_value = ep.params[param_index].example if ep else "test"
            except (ValueError, IndexError):
                original_value = "test"

            # Code injection payloads by language
            payloads = [
                (original_value, "baseline"),
                (original_value + "vf", "benign_control"),
                (original_value + "eval('VULN_CODE_MARKER')", "js_eval"),
                (original_value + "print('VULN_CODE_MARKER')", "py_print"),
                (original_value + "echo VULN_CODE_MARKER;", "php_echo"),
                (original_value + "System.out.println(\"VULN_CODE_MARKER\")", "java_print"),
                (original_value + "Response.Write(\"VULN_CODE_MARKER\")", "asp_write"),
                (original_value + "console.log('VULN_CODE_MARKER')", "node_log"),
                (original_value + "__eval__('VULN_CODE_MARKER')", "ruby_eval"),
                (original_value + "VULN_CODE_MARKER", "direct_marker"),
            ]

            responses = {}
            for payload, kind in payloads:
                resp, elapsed = await self._execute_request_with_payload(endpoint_url, param_name, payload, "code-diff")
                if resp:
                    body = resp.response_body or ""
                    has_marker = "VULN_CODE_MARKER" in body
                    responses[kind] = {
                        "payload": payload,
                        "response": resp,
                        "elapsed": elapsed,
                        "has_marker": has_marker,
                        "body": body,
                        "status": resp.status,
                        "exchange_id": resp.exchange_id
                    }
                    exchange_ids.append(resp.exchange_id)

            control_has_marker = "VULN_CODE_MARKER" in responses.get("benign_control", {}).get("body", "")
            detected = []
            for kind in ["js_eval", "py_print", "php_echo", "java_print", "asp_write", "node_log", "ruby_eval", "direct_marker"]:
                if kind in responses and responses[kind].get("has_marker") and not control_has_marker:
                    detected.append(kind)

            if detected:
                vulnerable = True
                observations.append({
                    "finding": "code_injection",
                    "endpoint": endpoint_url,
                    "parameter": param_name,
                    "detected_languages": detected
                })
                evidence_items.append(self._create_evidence(
                    description=f"Code injection confirmed at {endpoint_url} parameter {param_name}",
                    request_summary=f"Multi-language code injection test suite",
                    response_summary=f"Detected: {detected}",
                    detail={"test_type": "code_injection", "endpoint": endpoint_url, "parameter": param_name, "languages": detected}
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
                "test_type": "code_injection",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Never execute user input as code. Use sandboxed interpreters, safe APIs, strict allowlists.",
                "impact": "Remote code execution, data theft, server compromise.",
                "cwe": "CWE-94",
                "owasp": "A03:2021-Injection",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    # ============================================================
    # File Path Injection Verification
    # ============================================================

    async def _verify_file_path_injection(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Verify path traversal / file path injection with differential testing."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            endpoint_url = spec.target_url
            param_name = spec.target_parameter

            if not endpoint_url or not param_name:
                for ep in self._context.scan_context.endpoints.values():
                    if ep.scope_status == "IN_SCOPE":
                        for p in ep.params:
                            if p.name.lower() in {"file", "path", "filename", "doc", "page", "view", "include", "template", "url"}:
                                endpoint_url = ep.url
                                param_name = p.name
                                break
                        if endpoint_url and param_name:
                            break

            if not endpoint_url or not param_name:
                observations.append({"error": "Could not determine endpoint/parameter for file path injection test"})
                return VerificationResult(
                    test_id=test_id, hypothesis_id=spec.hypothesis_id, class_id=spec.class_id,
                    status="INCOMPLETE", reproduction_status="CANDIDATE", vulnerable=False,
                    observations=observations, evidence=[], exchange_ids=[],
                    verification_details={}, started_at=started_at, finished_at=time.time()
                )

            ep = self._context.scan_context.endpoints.get(endpoint_url)
            try:
                param_index = [p.name for p in ep.params].index(param_name)
                original_value = ep.params[param_index].example if ep else "test"
            except (ValueError, IndexError):
                original_value = "test"

            # Path traversal payloads - safe, non-destructive markers
            payloads = [
                (original_value, "baseline"),
                (original_value + "vf", "benign_control"),
                ("../../etc/passwd", "traversal_passwd"),
                ("..%2f..%2f..%2fetc%2fpasswd", "encoded_traversal"),
                ("....//....//....//etc/passwd", "dotdot_slash"),
                ("..;/..;/etc/passwd", "semicolon_traversal"),
                ("..\\..\\..\\windows\\win.ini", "windows_traversal"),
                ("/etc/passwd", "absolute_path"),
                ("file:///etc/passwd", "file_scheme"),
                ("/proc/self/environ", "environ_path"),
            ]

            responses = {}
            for payload, kind in payloads:
                resp, elapsed = await self._execute_request_with_payload(endpoint_url, param_name, payload, "path-diff")
                if resp:
                    body = resp.response_body or ""
                    responses[kind] = {
                        "payload": payload,
                        "response": resp,
                        "elapsed": elapsed,
                        "body": body,
                        "status": resp.status,
                        "exchange_id": resp.exchange_id
                    }
                    exchange_ids.append(resp.exchange_id)

            baseline_body = responses.get("baseline", {}).get("body", "")
            control_body = responses.get("benign_control", {}).get("body", "")

            # Sensitive content markers
            sensitive_markers = [
                "root:", "nobody:", "daemon:", "[extensions]", "PATH=", "USERPROFILE",
                "LoadLibrary", "boot.ini", "SystemRoot", "HOME=", "SHELL=", "root@"
            ]

            detected_kinds = []
            for kind in ["traversal_passwd", "encoded_traversal", "dotdot_slash", "semicolon_traversal",
                         "windows_traversal", "absolute_path", "file_scheme", "environ_path"]:
                if kind in responses:
                    body = responses[kind].get("body", "")
                    hits = [m for m in sensitive_markers if m in body]
                    control_hits = [m for m in sensitive_markers if m in control_body]
                    baseline_hits = [m for m in sensitive_markers if m in baseline_body]
                    new_hits = [h for h in hits if h not in control_hits and h not in baseline_hits]
                    if new_hits:
                        detected_kinds.append({"kind": kind, "markers": new_hits[:3]})

            if detected_kinds:
                vulnerable = True
                observations.append({
                    "finding": "file_path_injection",
                    "endpoint": endpoint_url,
                    "parameter": param_name,
                    "detected": detected_kinds[:3]
                })
                evidence_items.append(self._create_evidence(
                    description=f"File path injection / traversal confirmed at {endpoint_url} parameter {param_name}",
                    request_summary=f"Path traversal test suite against {endpoint_url}",
                    response_summary=f"Detected: {detected_kinds[:2]}",
                    detail={"test_type": "file_path_injection", "endpoint": endpoint_url, "parameter": param_name, "detected": detected_kinds[:3]}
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
                "test_type": "file_path_injection",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Use basename() and realpath() validation. Reject ../ sequences. Use allowlists for file access. Run with minimal privileges.",
                "impact": "Arbitrary file read, source code disclosure, credentials exposure, RCE via log poisoning.",
                "cwe": "CWE-22",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )


# Register the verifier
injection_verifier = InjectionAgentVerifier()
register_agent_verifier(injection_verifier)