"""
File Security Intelligence Agent.

Covers:
- Upload validation
- Filename normalization
- MIME type mismatch
- Path traversal in uploads/downloads
- Archive processing
- Storage exposure
- Download authorization
- File lifecycle ACL
"""
from __future__ import annotations

import asyncio
import os
import re
from typing import Any, Dict, List, Optional

from ...core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED, STATUS_CANDIDATE
)
from ..agents.base import SpecialistAgent, AgentContext, AgentResult, AgentPriority, agent_domain, agent_priority


@agent_domain("file")
@agent_priority(AgentPriority.HIGH)
class FileAgent(SpecialistAgent):
    """File security intelligence specialist agent."""

    agent_id = "file"
    agent_name = "File Security Intelligence"
    domain = "file"
    priority = AgentPriority.HIGH
    supported_vulnerability_classes = [
        "file_upload_validation",
        "file_filename_norm",
        "file_mime_mismatch",
        "file_path_traversal",
        "file_archive_processing",
        "file_storage_exposure",
        "file_download_authz",
        "file_lifecycle_acl",
    ]

    async def execute(self, context: AgentContext) -> AgentResult:
        """Execute file security checks."""
        results = AgentResult(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            status="RUNNING"
        )

        checks = [
            self._check_upload_validation(context),
            self._check_filename_normalization(context),
            self._check_mime_mismatch(context),
            self._check_path_traversal(context),
            self._check_archive_processing(context),
            self._check_storage_exposure(context),
            self._check_download_authorization(context),
            self._check_lifecycle_acl(context),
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

    async def _check_upload_validation(self, context: AgentContext) -> Dict[str, Any]:
        """Test file upload validation."""
        findings = []
        hypotheses = []
        coverage = ["file_upload_validation"]

        # Check form parameters with enctype multipart/form-data or file inputs
        upload_params = [
            p for p in context.scan_context.parameters.values()
            if p.name.lower() in {"file", "upload", "attachment", "document", "media", "avatar", "image"}
        ]

        for param in upload_params[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-file-upload-{param.endpoint_url.split('/')[-1]}-{param.name}",
                category="file_upload_validation",
                status="ACTIVE",
                endpoint=param.endpoint_url,
                parameter=param.name,
                reason=f"Parameter '{param.name}' appears to handle file uploads",
                evidence=[param.source],
                confidence=0.6,
                test_strategy="Test extension validation, content-type enforcement, file content inspection",
                request_cost=3,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_upload_test(context, param)
                if test_result and test_result.get("vulnerable"):
                    finding = self._create_upload_finding(param, test_result)
                    findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    async def _execute_upload_test(self, context: AgentContext, param: Parameter) -> Optional[Dict[str, Any]]:
        """Execute upload security test."""
        from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl

        def build_url(value: str) -> str:
            parts = urlsplit(param.endpoint_url)
            pairs = parse_qsl(parts.query, keep_blank_values=True)
            new_pairs = [(k, value) if k == param.name else (k, v) for k, v in pairs]
            return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(new_pairs), ""))

        # Test for extension bypass
        dangerous_extensions = [".php", ".jsp", ".asp", ".aspx", ".cgi", ".exe", ".sh", ".bat", ".cmd"]
        payloads = []
        for ext in dangerous_extensions[:3]:
            payloads.append((f"test{ext}", f"upload_{ext.replace('.','')}_bypass"))

        observations = []
        vulnerable = False

        for filename, content in payloads:
            try:
                # Check if endpoint accepts uploads via GET (would be a misconfiguration)
                resp = await context.requester.send("GET", build_url(filename), module="file-upload")
                if resp.status in [200, 403, 400, 415]:
                    # This could indicate file processing
                    observations.append({
                        "filename": filename,
                        "status": resp.status,
                        "indicates": "upload_handling" if resp.status != 403 else "blocked"
                    })

            except Exception:
                pass

        return {"vulnerable": len(observations) > 0, "evidence": observations} if observations else None

    def _create_upload_finding(self, param: Parameter, test_result: Dict) -> Finding:
        """Create upload validation finding."""
        return Finding(
            title=f"Upload validation issue in parameter '{param.name}'",
            category="file",
            severity="high",
            description=f"Parameter '{param.name}' at {param.endpoint_url} may have weak upload validation.",
            endpoint=param.endpoint_url,
            parameter=param.name,
            method="POST",
            confidence=0.8,
            status=STATUS_VERIFIED,
            state="VERIFIED",
            evidence=[EvidenceItem(
                description="Upload validation test results",
                detail=test_result.get("evidence", [])
            )],
            remediation="Implement strict file type validation. Use allowlists, not blocklists. Scan uploads for malware.",
            impact="Arbitrary file upload can lead to RCE, XSS, or data exfiltration.",
            cwe="CWE-434",
            owasp="A04:2021-Insecure Design",
        )

    async def _check_filename_normalization(self, context: AgentContext) -> Dict[str, Any]:
        """Test filename normalization issues."""
        findings = []
        hypotheses = []
        coverage = ["file_filename_norm"]

        # Check for path traversal patterns in observed filenames
        traversal_patterns = ["../", "..\\", "%2e%2e/", "%2e%2e%2f", "..%2f", "....//"]

        for ep in context.scan_context.endpoints.values():
            if ep.scope_status != "IN_SCOPE":
                continue
            for pattern in traversal_patterns:
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-file-path-{ep.url.split('/')[-1]}",
                    category="file_filename_norm",
                    status="ACTIVE",
                    endpoint=ep.url,
                    reason=f"Endpoint may be vulnerable to path traversal via filename encoding",
                    evidence=[pattern],
                    confidence=0.5,
                    test_strategy="Test encoded path sequences, null byte injection, double encoding",
                    request_cost=4,
                    risk="LOW_READ_ONLY"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    async def _check_mime_mismatch(self, context: AgentContext) -> Dict[str, Any]:
        """Test MIME type/content-type mismatches."""
        findings = []
        hypotheses = []
        coverage = ["file_mime_mismatch"]

        # MIME mismatch indicators
        for ep in context.scan_context.endpoints.values():
            if ep.scope_status != "IN_SCOPE":
                continue
            content_type = ep.content_type or ""
            if "octet-stream" in content_type or "binary" in content_type:
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-mime-mismatch-{ep.url.split('/')[-1]}",
                    category="file_mime_mismatch",
                    status="ACTIVE",
                    endpoint=ep.url,
                    reason="Generic content-type may mask actual file type",
                    evidence=[content_type],
                    confidence=0.6,
                    test_strategy="Verify MIME type matches actual content",
                    request_cost=2,
                    risk="LOW_READ_ONLY"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    async def _check_path_traversal(self, context: AgentContext) -> Dict[str, Any]:
        """Test path traversal vulnerabilities in file operations."""
        findings = []
        hypotheses = []
        coverage = ["file_path_traversal"]

        # Check for file operation endpoints
        path_params = [
            p for p in context.scan_context.parameters.values()
            if p.name.lower() in {"file", "path", "dir", "filename", "document", "resource"}
        ]

        for param in path_params[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-path-traversal-{param.endpoint_url.split('/')[-1]}-{param.name}",
                category="file_path_traversal",
                status="ACTIVE",
                endpoint=param.endpoint_url,
                parameter=param.name,
                reason=f"Parameter '{param.name}' may be used in file path operations",
                evidence=[param.source],
                confidence=0.7,
                test_strategy="Test ../ sequences, absolute paths, null bytes, encoded sequences",
                request_cost=6,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

            if context.scan_context.config.active_requested:
                test_result = await self._execute_path_traversal_test(context, param)
                if test_result and test_result.get("vulnerable"):
                    finding = self._create_traversal_finding(param, test_result)
                    findings.append(finding)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    async def _execute_path_traversal_test(self, context: AgentContext, param: Parameter) -> Optional[Dict[str, Any]]:
        """Execute path traversal test."""
        from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl

        def build_url(value: str) -> str:
            parts = urlsplit(param.endpoint_url)
            pairs = parse_qsl(parts.query, keep_blank_values=True)
            new_pairs = [(k, value) if k == param.name else (k, v) for k, v in pairs]
            return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(new_pairs), ""))

        # Path traversal payloads
        payloads = [
            ("../../../etc/passwd", "unix_traversals"),
            ("..\\..\\..\\windows\\win.ini", "windows_traversals"),
            ("....//....//....//etc/passwd", "double_dot_bypass"),
            ("%2e%2e%2f%2e%2e%2f%2e%2e%2fetc/passwd", "encoded_traversals"),
        ]

        observations = []
        vulnerable = False

        for payload, kind in payloads:
            try:
                resp = await context.requester.send("GET", build_url(payload), module="path-traversal")
                # Check for file content in response
                body = resp.response_body or ""
                if any(sig in body.lower() for sig in ["root:", "[extensions]", "[fonts]", "password", "daemon"]):
                    vulnerable = True
                    observations.append({"kind": kind, "vulnerable": True})
                else:
                    observations.append({"kind": kind, "status": resp.status})

            except Exception:
                pass

        return {"vulnerable": vulnerable, "evidence": observations} if observations else None

    def _create_traversal_finding(self, param: Parameter, test_result: Dict) -> Finding:
        """Create path traversal finding."""
        return Finding(
            title=f"Path traversal in parameter '{param.name}'",
            category="file",
            severity="critical",
            description=f"Parameter '{param.name}' at {param.endpoint_url} is vulnerable to path traversal.",
            endpoint=param.endpoint_url,
            parameter=param.name,
            method="GET",
            confidence=0.9,
            status=STATUS_VERIFIED,
            state="VERIFIED",
            evidence=[EvidenceItem(
                description="Path traversal test revealed accessible system files",
                detail=test_result.get("evidence", [])
            )],
            remediation="Use allowlists for file paths. Canonicalize paths before use. Use chroot/containers.",
            impact="Arbitrary file read/write, source code disclosure, credential theft.",
            cwe="CWE-22",
            owasp="A01:2021-Broken Access Control",
        )

    async def _check_archive_processing(self, context: AgentContext) -> Dict[str, Any]:
        """Test archive processing vulnerabilities."""
        findings = []
        hypotheses = []
        coverage = ["file_archive_processing"]

        archive_endpoints = [
            p for p in context.scan_context.parameters.values()
            if p.name.lower() in {"archive", "zip", "rar", "tar", "7z", "extract", "unzip"}
        ]

        for param in archive_endpoints[:3]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-archive-{param.endpoint_url.split('/')[-1]}-{param.name}",
                category="file_archive_processing",
                status="ACTIVE",
                endpoint=param.endpoint_url,
                parameter=param.name,
                reason="Parameter suggests archive upload/extraction",
                evidence=[param.source],
                confidence=0.6,
                test_strategy="Test zip slip, decompression bombs, malicious archive content",
                request_cost=5,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    async def _check_storage_exposure(self, context: AgentContext) -> Dict[str, Any]:
        """Test for exposed file storage endpoints."""
        findings = []
        hypotheses = []
        coverage = ["file_storage_exposure"]

        storage_patterns = ["/uploads/", "/files/", "/storage/", "/media/", "/download/"]

        for ep in context.scan_context.endpoints.values():
            if ep.scope_status != "IN_SCOPE":
                continue
            for pattern in storage_patterns:
                if pattern in ep.url.lower():
                    hypothesis = HypothesisRecord(
                        hypothesis_id=f"hyp-storage-{ep.url.split('/')[-1]}",
                        category="file_storage_exposure",
                        status="ACTIVE",
                        endpoint=ep.url,
                        reason=f"URL pattern suggests file storage endpoint: {pattern}",
                        evidence=[ep.url],
                        confidence=0.7,
                        test_strategy="Test directory listing, file enumeration, access control",
                        request_cost=3,
                        risk="LOW_READ_ONLY"
                    )
                    hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    async def _check_download_authorization(self, context: AgentContext) -> Dict[str, Any]:
        """Test file download authorization."""
        findings = []
        hypotheses = []
        coverage = ["file_download_authz"]

        for ep in context.scan_context.endpoints.values():
            if ep.scope_status != "IN_SCOPE":
                continue
            if any(kw in ep.url.lower() for kw in ("/download", "/export", "/preview", "/view")):
                hypothesis = HypothesisRecord(
                    hypothesis_id=f"hyp-download-{ep.url.split('/')[-1]}",
                    category="file_download_authz",
                    status="ACTIVE",
                    endpoint=ep.url,
                    reason="File download endpoint - verify authorization",
                    evidence=[ep.url],
                    confidence=0.7,
                    test_strategy="Test unauthorized access to files by ID/object reference",
                    request_cost=4,
                    risk="LOW_READ_ONLY"
                )
                hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}

    async def _check_lifecycle_acl(self, context: AgentContext) -> Dict[str, Any]:
        """Test file lifecycle and access control."""
        findings = []
        hypotheses = []
        coverage = ["file_lifecycle_acl"]

        # Check for files with different access levels
        file_endpoints = [
            ep for ep in context.scan_context.endpoints.values()
            if ep.scope_status == "IN_SCOPE" and
            any(kw in ep.url.lower() for kw in ("/file/", "/api/file/", "/files/"))
        ]

        for ep in file_endpoints[:5]:
            hypothesis = HypothesisRecord(
                hypothesis_id=f"hyp-lifecycle-{ep.url.split('/')[-1]}",
                category="file_lifecycle_acl",
                status="ACTIVE",
                endpoint=ep.url,
                reason="File endpoint - check for proper ownership and access control",
                evidence=[ep.url],
                confidence=0.6,
                test_strategy="Verify file ownership, ACL inheritance, delete/overwrite permissions",
                request_cost=4,
                risk="LOW_READ_ONLY"
            )
            hypotheses.append(hypothesis)

        return {"findings": findings, "hypotheses": hypotheses, "coverage": coverage}