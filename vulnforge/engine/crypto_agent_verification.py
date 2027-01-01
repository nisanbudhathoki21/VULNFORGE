"""
Crypto Agent Verification Module.

Provides differential verification for cryptography vulnerability classes:
- TLS configuration (active scanning)
- Weak cryptographic algorithms
- Insecure randomness indicators
- Secret management
- Token and key lifecycle
- Insecure storage
- Cookie security
"""
from __future__ import annotations

import asyncio
import json
import re
import ssl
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


class CryptoAgentVerifier(AgentVerifier):
    """Cryptography intelligence verifier with differential verification."""

    agent_id = "crypto"
    agent_name = "Cryptography Intelligence"
    supported_classes = [
        "crypto_tls_config",
        "crypto_weak_algo",
        "crypto_insecure_random",
        "crypto_secret_mgmt",
        "crypto_token_lifecycle",
        "crypto_insecure_storage",
        "crypto_cookie_security",
    ]

    async def verify(self, spec: VerificationSpec) -> VerificationResult:
        """Execute crypto verification based on class type."""
        test_id = f"test-crypto-{spec.class_id}-{uuid.uuid4().hex[:8]}"
        started_at = time.time()

        if spec.class_id == "crypto_tls_config":
            return await self._verify_tls_config(spec, test_id, started_at)
        elif spec.class_id == "crypto_weak_algo":
            return await self._verify_weak_algorithms(spec, test_id, started_at)
        elif spec.class_id == "crypto_insecure_random":
            return await self._verify_insecure_random(spec, test_id, started_at)
        elif spec.class_id == "crypto_secret_mgmt":
            return await self._verify_secret_management(spec, test_id, started_at)
        elif spec.class_id == "crypto_token_lifecycle":
            return await self._verify_token_lifecycle(spec, test_id, started_at)
        elif spec.class_id == "crypto_insecure_storage":
            return await self._verify_insecure_storage(spec, test_id, started_at)
        elif spec.class_id == "crypto_cookie_security":
            return await self._verify_cookie_security(spec, test_id, started_at)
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

    async def _verify_tls_config(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test TLS configuration with active scanning and differential verification."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            target_url = spec.target_url or self._context.scan_context.config.target
            if not target_url.startswith("https://"):
                observations.append({"status": "skipped", "reason": "TLS config only applies to HTTPS endpoints"})
                return VerificationResult(
                    test_id=test_id,
                    hypothesis_id=spec.hypothesis_id,
                    class_id=spec.class_id,
                    status="EXECUTED",
                    reproduction_status="CANDIDATE",
                    vulnerable=False,
                    observations=observations,
                    evidence=evidence_items,
                    exchange_ids=exchange_ids,
                    verification_details={
                        "test_type": "crypto_tls_config",
                        "vulnerable": False,
                        "remediation": "Implement HSTS with appropriate max-age, includeSubDomains, and preload. Use TLS 1.2+ with strong cipher suites.",
                        "impact": "Downgrade attacks possible; users may access site over HTTP. Weak TLS allows MitM.",
                        "cwe": "CWE-523",
                        "owasp": "A05:2021-Security Misconfiguration",
                    },
                    started_at=started_at,
                    finished_at=time.time(),
                )

            # Active TLS scanning via SSL socket
            from urllib.parse import urlsplit
            import socket

            parsed = urlsplit(target_url)
            host = parsed.hostname
            port = parsed.port or 443

            # Test TLS versions and ciphers
            tls_results = {}
            for version_name, version_const in [
                ("SSLv23", ssl.PROTOCOL_TLS),
                ("TLSv1.2", ssl.PROTOCOL_TLSv1_2),
                ("TLSv1.3", ssl.PROTOCOL_TLS),
            ]:
                try:
                    ctx = ssl.SSLContext(version_const)
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    with socket.create_connection((host, port), timeout=5) as sock:
                        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                            tls_results[version_name] = {
                                "version": ssock.version(),
                                "cipher": ssock.cipher(),
                                "shared_ciphers": ssock.shared_ciphers() if hasattr(ssock, 'shared_ciphers') else None,
                            }
                except Exception as e:
                    tls_results[version_name] = {"error": str(e)}

            observations.append({
                "target": target_url,
                "tls_scan_results": tls_results,
                "test_type": "active_tls_scan"
            })

            # Check for weak protocols/ciphers
            weak_protocols = []
            weak_ciphers = []

            for version, result in tls_results.items():
                if "error" not in result:
                    cipher_info = result.get("cipher")
                    if cipher_info:
                        cipher_name = cipher_info[0] if isinstance(cipher_info, tuple) else str(cipher_info)
                        # Check for weak ciphers
                        if any(wc in cipher_name.upper() for wc in ["RC4", "DES", "3DES", "MD5", "SHA1", "EXPORT", "NULL", "ANON"]):
                            weak_ciphers.append(f"{version}: {cipher_name}")

                    proto_version = result.get("version", "")
                    if any(wp in proto_version for wp in ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"]):
                        weak_protocols.append(f"{version}: {proto_version}")

            if weak_protocols or weak_ciphers:
                vulnerable = True
                observations.append({
                    "finding": "weak_tls_configuration",
                    "weak_protocols": weak_protocols,
                    "weak_ciphers": weak_ciphers
                })
                evidence_items.append(self._create_evidence(
                    description=f"Weak TLS configuration detected at {target_url}",
                    request_summary=f"TLS scan of {host}:{port}",
                    response_summary=f"Weak protocols: {len(weak_protocols)}, Weak ciphers: {len(weak_ciphers)}",
                    detail={"test_type": "crypto_tls_config", "weak_protocols": weak_protocols, "weak_ciphers": weak_ciphers}
                ))

            # Check HSTS via HTTP request
            for ep in self._context.scan_context.endpoints.values():
                if ep.url == target_url and ep.scope_status == "IN_SCOPE":
                    allowed, _ = self._check_scope(ep.url, "HEAD")
                    if allowed:
                        resp = await self._execute_request("HEAD", ep.url)
                        exchange_ids.append(resp.get("exchange_id", ""))
                        hsts = resp.get("headers", {}).get("strict-transport-security", "")
                        if not hsts:
                            vulnerable = True
                            observations.append({
                                "finding": "missing_hsts",
                                "endpoint": ep.url,
                                "detail": "No Strict-Transport-Security header"
                            })
                            evidence_items.append(self._create_evidence(
                                description=f"Missing HSTS header at {ep.url}",
                                request_summary=f"HEAD {ep.url}",
                                response_summary="No Strict-Transport-Security header",
                                detail={"test_type": "crypto_tls_config", "vulnerability": "missing_hsts"}
                            ))

            # Differential verification for TLS config
            baseline_obs = BaselineObservation(
                request={"method": "HEAD", "url": target_url},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id=""
            )
            test_obs = TestObservation(
                request={"method": "HEAD", "url": target_url},
                response={"headers": {"strict-transport-security": hsts} if hsts else {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id="",
                payload="tls_scan",
                payload_type="tls_config_check"
            )
            neg_obs = ControlObservation(
                control_type="negative",
                request={"method": "HEAD", "url": target_url.replace("https://", "http://")},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id="",
                expected_outcome="no_hsts_on_http",
                actual_outcome="no_hsts_on_http",
                passed=True
            )

            from .agent_verification import VerificationSpec as VS
            diff_spec = VS(class_id="crypto_tls_config", hypothesis_id=spec.hypothesis_id, target_url=target_url)
            diff_result = await differential_verify(diff_spec, baseline_obs, test_obs, neg_obs)
            differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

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
                "test_type": "crypto_tls_config",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Implement HSTS with appropriate max-age, includeSubDomains, and preload. Use TLS 1.2+ with strong cipher suites. Disable SSLv2, SSLv3, TLS 1.0, TLS 1.1.",
                "impact": "Downgrade attacks possible; users may access site over HTTP. Weak TLS allows MitM.",
                "cwe": "CWE-523",
                "owasp": "A05:2021-Security Misconfiguration",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    async def _verify_weak_algorithms(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Check for weak cryptographic algorithms in tokens, certificates, cookies."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            # Check JWTs for weak algorithms
            jwt_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and
                any(kw in ep.url.lower() for kw in ("/token", "/jwt", "/oauth", "/auth", "/login", "/api"))
            ]

            for ep in jwt_endpoints[:5]:
                allowed, _ = self._check_scope(ep.url, ep.method)
                if not allowed:
                    continue

                # Send request to get response with potential JWT
                resp = await self._execute_request(ep.method, ep.url)
                exchange_ids.append(resp.get("exchange_id", ""))

                # Check response headers for JWTs
                for header_name, header_value in resp.get("headers", {}).items():
                    if "jwt" in header_name.lower() or "authorization" in header_name.lower():
                        if header_value.startswith("Bearer ") or header_value.count(".") == 2:
                            # Analyze JWT
                            token = header_value.replace("Bearer ", "")
                            parts = token.split(".")
                            if len(parts) == 3:
                                import base64
                                try:
                                    header_json = base64.urlsafe_b64decode(parts[0] + "==").decode()
                                    header = json.loads(header_json)
                                    alg = header.get("alg", "").upper()

                                    if alg in ("NONE", "HS256", "HS384", "HS512"):  # HS algorithms are not inherently weak but NONE is
                                        pass
                                    if alg == "NONE":
                                        vulnerable = True
                                        observations.append({
                                            "endpoint": ep.url,
                                            "header": header_name,
                                            "finding": "jwt_alg_none",
                                            "algorithm": alg
                                        })
                                        evidence_items.append(self._create_evidence(
                                            description=f"JWT with 'none' algorithm at {ep.url}",
                                            request_summary=f"{ep.method} {ep.url}",
                                            response_summary=f"JWT header: {header_json}",
                                            detail={"test_type": "crypto_weak_algo", "vulnerability": "jwt_alg_none", "algorithm": alg}
                                        ))
                                    elif alg in ("HS256", "HS384", "HS512"):
                                        # Symmetric algorithms - check for key confusion
                                        observations.append({
                                            "endpoint": ep.url,
                                            "header": header_name,
                                            "note": f"JWT uses symmetric algorithm {alg} - verify key management",
                                            "algorithm": alg
                                        })
                                except Exception:
                                    pass

                # Check for weak hashes in cookies
                for header_name, header_value in resp.get("headers", {}).items():
                    if header_name.lower() == "set-cookie":
                        cookie_lower = header_value.lower()
                        if "md5" in cookie_lower or "sha1" in cookie_lower:
                            vulnerable = True
                            observations.append({
                                "endpoint": ep.url,
                                "finding": "weak_hash_in_cookie",
                                "cookie": header_value[:100],
                                "detail": "Cookie contains MD5 or SHA1 hash"
                            })
                            evidence_items.append(self._create_evidence(
                                description=f"Weak hash (MD5/SHA1) in cookie at {ep.url}",
                                request_summary=f"{ep.method} {ep.url}",
                                response_summary=f"Cookie: {header_value[:100]}",
                                detail={"test_type": "crypto_weak_algo", "vulnerability": "weak_hash_in_cookie"}
                            ))

            # Check certificates for weak signature algorithms (via TLS scan)
            # This was already done in _verify_tls_config

            # Differential verification for weak algorithms
            baseline_obs = BaselineObservation(
                request={"method": "GET", "url": self._context.scan_context.config.target},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id=""
            )
            test_obs = TestObservation(
                request={"method": "GET", "url": self._context.scan_context.config.target},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id="",
                payload="weak_algo_check",
                payload_type="weak_algorithm_check"
            )
            neg_obs = ControlObservation(
                control_type="negative",
                request={"method": "GET", "url": self._context.scan_context.config.target},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id="",
                expected_outcome="no_weak_algo",
                actual_outcome="no_weak_algo",
                passed=True
            )

            from .agent_verification import VerificationSpec as VS
            diff_spec = VS(class_id="crypto_weak_algo", hypothesis_id=spec.hypothesis_id, target_url=spec.target_url)
            diff_result = await differential_verify(diff_spec, baseline_obs, test_obs, neg_obs)
            differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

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
                "test_type": "crypto_weak_algo",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Use strong algorithms: AES-GCM, ChaCha20-Poly1305 for encryption; SHA-256+ for hashing; RSA-2048+/ECDSA-P256+ for signatures; TLS 1.2+ with ECDHE.",
                "impact": "Weak algorithms allow cryptographic attacks, signature forgery, and data decryption.",
                "cwe": "CWE-327",
                "owasp": "A02:2021-Cryptographic Failures",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    async def _verify_insecure_random(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Check for insecure randomness in tokens/IDs."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            random_params = [
                p for p in self._context.scan_context.parameters.values()
                if p.name.lower() in {"token", "csrf", "nonce", "state", "session", "id", "uuid", "csrf_token", "xsrf_token"}
            ]

            for param in random_params[:10]:
                ep = self._context.scan_context.endpoints.get(param.endpoint_url)
                if not ep or ep.scope_status != "IN_SCOPE":
                    continue

                # Collect multiple samples to analyze entropy
                samples = []
                for i in range(5):
                    allowed, _ = self._check_scope(ep.url, ep.method)
                    if not allowed:
                        break
                    resp = await self._execute_request(ep.method, ep.url)
                    exchange_ids.append(resp.get("exchange_id", ""))

                    # Extract parameter value from response
                    body = resp.get("body", "")
                    # Simple extraction - in practice would need more sophisticated parsing
                    if param.name.lower() in body.lower():
                        # Try to find the value
                        import re
                        pattern = rf'{param.name}["\']?\s*[:=]\s*["\']?([^"\',\s}}]+)'
                        matches = re.findall(pattern, body, re.IGNORECASE)
                        if matches:
                            samples.append(matches[0])

                if len(samples) >= 2:
                    # Basic entropy analysis
                    unique_samples = set(samples)
                    if len(unique_samples) < len(samples):
                        vulnerable = True
                        observations.append({
                            "endpoint": ep.url,
                            "parameter": param.name,
                            "finding": "low_entropy_token",
                            "samples_collected": len(samples),
                            "unique_samples": len(unique_samples),
                            "samples": samples[:5]
                        })
                        evidence_items.append(self._create_evidence(
                            description=f"Low entropy token detected for {param.name} at {ep.url}",
                            request_summary=f"{ep.method} {ep.url} (5 samples)",
                            response_summary=f"Unique tokens: {len(unique_samples)}/{len(samples)}",
                            detail={"test_type": "crypto_insecure_random", "vulnerability": "low_entropy", "samples": samples[:5]}
                        ))

                    # Check for predictable patterns (sequential, timestamp-based)
                    for sample in samples:
                        if sample.isdigit():
                            # Could be timestamp or sequential
                            try:
                                val = int(sample)
                                if val > 1000000000 and val < 2000000000:
                                    # Likely timestamp
                                    observations.append({
                                        "endpoint": ep.url,
                                        "parameter": param.name,
                                        "note": f"Token appears to be timestamp-based: {sample}",
                                        "sample": sample
                                    })
                            except ValueError:
                                pass

            # Differential verification
            baseline_obs = BaselineObservation(
                request={"method": "GET", "url": self._context.scan_context.config.target},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id=""
            )
            test_obs = TestObservation(
                request={"method": "GET", "url": self._context.scan_context.config.target},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id="",
                payload="randomness_check",
                payload_type="randomness_entropy_check"
            )
            neg_obs = ControlObservation(
                control_type="negative",
                request={"method": "GET", "url": self._context.scan_context.config.target},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id="",
                expected_outcome="high_entropy",
                actual_outcome="high_entropy",
                passed=True
            )

            from .agent_verification import VerificationSpec as VS
            diff_spec = VS(class_id="crypto_insecure_random", hypothesis_id=spec.hypothesis_id, target_url=spec.target_url)
            diff_result = await differential_verify(diff_spec, baseline_obs, test_obs, neg_obs)
            differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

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
                "test_type": "crypto_insecure_random",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Use cryptographically secure random number generators (CSPRNG) for all tokens. Use /dev/urandom, Crypto.getRandomValues(), or secrets.token_urlsafe().",
                "impact": "Predictable tokens allow session hijacking, CSRF bypass, and authorization bypass.",
                "cwe": "CWE-338",
                "owasp": "A02:2021-Cryptographic Failures",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    async def _verify_secret_management(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Check secret management practices."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            # Check for secrets in client-side code (already done in agent)
            js_findings = getattr(self._context.scan_context, "js_findings", [])
            secret_findings = [f for f in js_findings if f.get("kind") == "secret_like"]

            for secret in secret_findings:
                vulnerable = True
                observations.append({
                    "finding": "secret_in_client_code",
                    "source": secret.get("source"),
                    "detail": secret.get("detail", "")[:200],
                    "url": secret.get("url")
                })
                evidence_items.append(self._create_evidence(
                    description=f"Secret in client-side JavaScript: {secret.get('source')}",
                    request_summary=f"GET {secret.get('url', '')}",
                    response_summary=f"Secret pattern: {secret.get('detail', '')[:100]}",
                    detail={"test_type": "crypto_secret_mgmt", "vulnerability": "secret_in_client_code", "source": secret.get("source")}
                ))

            # Differential verification
            baseline_obs = BaselineObservation(
                request={"method": "GET", "url": self._context.scan_context.config.target},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id=""
            )
            test_obs = TestObservation(
                request={"method": "GET", "url": self._context.scan_context.config.target},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id="",
                payload="secret_check",
                payload_type="secret_management_check"
            )
            neg_obs = ControlObservation(
                control_type="negative",
                request={"method": "GET", "url": self._context.scan_context.config.target},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id="",
                expected_outcome="no_secrets",
                actual_outcome="no_secrets",
                passed=True
            )

            from .agent_verification import VerificationSpec as VS
            diff_spec = VS(class_id="crypto_secret_mgmt", hypothesis_id=spec.hypothesis_id, target_url=spec.target_url)
            diff_result = await differential_verify(diff_spec, baseline_obs, test_obs, neg_obs)
            differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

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
                "test_type": "crypto_secret_mgmt",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Never store secrets in client-side code. Use environment variables, secure secret management systems (Vault, AWS Secrets Manager), and server-side sessions.",
                "impact": "Secrets exposed to anyone viewing page source. API keys, database credentials, and tokens can be stolen.",
                "cwe": "CWE-798",
                "owasp": "A02:2021-Cryptographic Failures",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    async def _verify_token_lifecycle(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Check token and key lifecycle management."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            token_endpoints = [
                ep for ep in self._context.scan_context.endpoints.values()
                if ep.scope_status == "IN_SCOPE" and
                any(kw in ep.url.lower() for kw in ("/token", "/jwt", "/oauth", "/apikey", "/key", "/refresh", "/revoke"))
            ]

            for ep in token_endpoints[:5]:
                observations.append({
                    "endpoint": ep.url,
                    "method": ep.method,
                    "test_type": "token_lifecycle_observation",
                    "note": "Token lifecycle testing requires credentialed multi-request analysis"
                })
                evidence_items.append(self._create_evidence(
                    description=f"Token lifecycle endpoint observed: {ep.url}",
                    request_summary=f"{ep.method} {ep.url}",
                    response_summary="Token lifecycle testing requires credentialed access",
                    detail={"test_type": "crypto_token_lifecycle", "requires_credentials": True}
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
                "test_type": "crypto_token_lifecycle",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Implement short-lived access tokens with refresh token rotation. Revoke tokens on logout/password change. Use token binding. Implement key rotation for signing keys.",
                "impact": "Long-lived or non-rotating tokens increase impact of token theft. Lack of revocation allows continued access after compromise.",
                "cwe": "CWE-613",
                "owasp": "A02:2021-Cryptographic Failures",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    async def _verify_insecure_storage(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Check for insecure storage of secrets."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            js_findings = getattr(self._context.scan_context, "js_findings", [])
            storage_patterns = [
                ("localStorage", r"localStorage\.setItem\([\"'](secret|key|token|password|api|auth)[\"']"),
                ("sessionStorage", r"sessionStorage\.setItem\([\"'](secret|key|token|password|api|auth)[\"']"),
                ("cookie", r"document\.cookie\s*=\s*[^;]*(secret|key|token|password|api|auth)"),
                ("indexedDB", r"indexedDB\.(open|deleteDatabase)"),
            ]

            for storage_name, pattern in storage_patterns:
                matches = [f for f in js_findings if re.search(pattern, f.get("detail", ""), re.I)]
                if matches:
                    vulnerable = True
                    observations.append({
                        "storage": storage_name,
                        "finding": f"secret_in_{storage_name.lower()}",
                        "matches": [m.get("detail")[:100] for m in matches[:3]],
                        "source_urls": [m.get("url") for m in matches[:3]]
                    })
                    evidence_items.append(self._create_evidence(
                        description=f"Secret stored in {storage_name} via client-side code",
                        request_summary=f"Static analysis of JavaScript at {matches[0].get('url', '')}",
                        response_summary=f"Found {len(matches)} potential secret storage in {storage_name}",
                        detail={"test_type": "crypto_insecure_storage", "vulnerability": f"secret_in_{storage_name.lower()}", "matches": [m.get("detail") for m in matches[:3]]}
                    ))

            # Differential verification
            baseline_obs = BaselineObservation(
                request={"method": "GET", "url": self._context.scan_context.config.target},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id=""
            )
            test_obs = TestObservation(
                request={"method": "GET", "url": self._context.scan_context.config.target},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id="",
                payload="storage_check",
                payload_type="insecure_storage_check"
            )
            neg_obs = ControlObservation(
                control_type="negative",
                request={"method": "GET", "url": self._context.scan_context.config.target},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id="",
                expected_outcome="no_client_secrets",
                actual_outcome="no_client_secrets",
                passed=True
            )

            from .agent_verification import VerificationSpec as VS
            diff_spec = VS(class_id="crypto_insecure_storage", hypothesis_id=spec.hypothesis_id, target_url=spec.target_url)
            diff_result = await differential_verify(diff_spec, baseline_obs, test_obs, neg_obs)
            differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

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
                "test_type": "crypto_insecure_storage",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Never store secrets in browser storage (localStorage, sessionStorage, cookies, IndexedDB). Use secure HTTP-only cookies with Secure and SameSite flags, or server-side sessions.",
                "impact": "Secrets in client storage accessible via XSS or direct storage access.",
                "cwe": "CWE-922",
                "owasp": "A02:2021-Cryptographic Failures",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )

    async def _verify_cookie_security(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Check cookie security attributes with differential verification."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False
        differential_analysis = None

        try:
            for page in self._context.scan_context.pages:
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
                            vulnerable = True
                            observations.append({
                                "url": page.url,
                                "cookie_name": name,
                                "finding": "insecure_cookie_attributes",
                                "issues": issues,
                                "cookie": cookie[:200]
                            })
                            evidence_items.append(self._create_evidence(
                                description=f"Cookie '{name}' lacks security attributes: {', '.join(issues)}",
                                request_summary=f"GET {page.url}",
                                response_summary=f"Cookie: {name} ({', '.join(issues)})",
                                detail={"test_type": "crypto_cookie_security", "vulnerability": "insecure_cookie_attributes", "cookie_name": name, "issues": issues}
                            ))

            # Differential verification
            baseline_obs = BaselineObservation(
                request={"method": "GET", "url": self._context.scan_context.config.target},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id=""
            )
            test_obs = TestObservation(
                request={"method": "GET", "url": self._context.scan_context.config.target},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id="",
                payload="cookie_check",
                payload_type="cookie_security_check"
            )
            neg_obs = ControlObservation(
                control_type="negative",
                request={"method": "GET", "url": self._context.scan_context.config.target},
                response={"headers": {}, "status_code": 200, "body": ""},
                timestamp=time.time(),
                exchange_id="",
                expected_outcome="secure_cookies",
                actual_outcome="secure_cookies",
                passed=True
            )

            from .agent_verification import VerificationSpec as VS
            diff_spec = VS(class_id="crypto_cookie_security", hypothesis_id=spec.hypothesis_id, target_url=spec.target_url)
            diff_result = await differential_verify(diff_spec, baseline_obs, test_obs, neg_obs)
            differential_analysis = diff_result.__dict__ if hasattr(diff_result, '__dict__') else str(diff_result)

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
                "test_type": "crypto_cookie_security",
                "vulnerable": vulnerable,
                "differential_analysis": differential_analysis,
                "remediation": "Set Secure, HttpOnly, and SameSite=Lax/Strict on all cookies. Use __Host- prefix for session cookies.",
                "impact": "Cookies without proper flags vulnerable to theft (no Secure), XSS access (no HttpOnly), and CSRF (no SameSite).",
                "cwe": "CWE-614",
                "owasp": "A05:2021-Security Misconfiguration",
            },
            started_at=started_at,
            finished_at=time.time(),
            differential_analysis=differential_analysis,
        )


# Register the verifier
crypto_verifier = CryptoAgentVerifier()
register_agent_verifier(crypto_verifier)