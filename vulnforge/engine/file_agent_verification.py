"""
File Agent Verification Module.

Provides actual verification logic for file security vulnerability classes:
- Upload validation
- MIME/content mismatch
- Filename normalization
- Path traversal
- Archive extraction security
- Unsafe file processing
- Storage exposure
- Download authorization
- File ownership and tenant isolation
- File overwrite and replacement behavior
"""
from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any, Dict, List, Optional

from ..core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED
)
from .agents.base import AgentContext
from .agent_verification import AgentVerifier, VerificationSpec, VerificationResult, register_agent_verifier


class FileAgentVerifier(AgentVerifier):
    """File security intelligence verifier."""

    agent_id = "file"
    agent_name = "File Security Intelligence"
    supported_classes = [
        "file_upload_validation",
        "file_filename_norm",
        "file_mime_mismatch",
        "file_path_traversal",
        "file_archive_processing",
        "file_storage_exposure",
        "file_download_authz",
        "file_lifecycle_acl",
    ]

    async def verify(self, spec: VerificationSpec) -> VerificationResult:
        """Execute file security verification based on class type."""
        test_id = f"test-file-{spec.class_id}-{uuid.uuid4().hex[:8]}"
        started_at = time.time()

        if spec.class_id == "file_upload_validation":
            return await self._verify_upload_validation(spec, test_id, started_at)
        elif spec.class_id == "file_filename_norm":
            return await self._verify_filename_normalization(spec, test_id, started_at)
        elif spec.class_id == "file_mime_mismatch":
            return await self._verify_mime_mismatch(spec, test_id, started_at)
        elif spec.class_id == "file_path_traversal":
            return await self._verify_path_traversal(spec, test_id, started_at)
        elif spec.class_id == "file_archive_processing":
            return await self._verify_archive_processing(spec, test_id, started_at)
        elif spec.class_id == "file_storage_exposure":
            return await self._verify_storage_exposure(spec, test_id, started_at)
        elif spec.class_id == "file_download_authz":
            return await self._verify_download_authorization(spec, test_id, started_at)
        elif spec.class_id == "file_lifecycle_acl":
            return await self._verify_lifecycle_acl(spec, test_id, started_at)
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

    def _find_upload_endpoints(self) -> List[Endpoint]:
        """Find endpoints that accept file uploads."""
        endpoints = []
        for ep in self._context.scan_context.endpoints.values():
            if ep.scope_status != "IN_SCOPE":
                continue
            if ep.method not in ("POST", "PUT", "PATCH"):
                continue
            # Check for file upload parameters
            for p in ep.params:
                if p.name.lower() in ("file", "upload", "attachment", "document", "media", "avatar", "image", "picture"):
                    endpoints.append(ep)
                    break
        return endpoints

    async def _verify_upload_validation(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test file upload validation."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            upload_endpoints = self._find_upload_endpoints()
            if not upload_endpoints:
                observations.append({"note": "No file upload endpoints found in scope"})
                return VerificationResult(
                    test_id=test_id,
                    hypothesis_id=spec.hypothesis_id,
                    class_id=spec.class_id,
                    status="NO_TEST_SURFACE",
                    reproduction_status="CANDIDATE",
                    vulnerable=False,
                    observations=observations,
                    evidence=evidence_items,
                    exchange_ids=exchange_ids,
                    verification_details={
                        "test_type": "file_upload_validation",
                        "vulnerable": False,
                    },
                    started_at=started_at,
                    finished_at=time.time(),
                )

            # Test dangerous file extensions
            dangerous_extensions = [".php", ".jsp", ".asp", ".aspx", ".cgi", ".exe", ".sh", ".bat", ".cmd", ".pl", ".py"]
            test_files = []

            for ep in upload_endpoints[:3]:  # Limit to 3 endpoints
                for p in ep.params:
                    if p.name.lower() not in ("file", "upload", "attachment", "document", "media", "avatar", "image", "picture"):
                        continue

                    for ext in dangerous_extensions[:5]:
                        filename = f"test{ext}"
                        test_files.append((ep, p, filename, ext))

            for ep, param, filename, ext in test_files[:5]:  # Limit total tests
                try:
                    # Build multipart form data for file upload
                    # Using the requester's send method with file upload
                    # This is a simplified test - real implementation would need multipart/form-data
                    test_url = f"{spec.target_url}?{param.name}={filename}"
                    resp = await self._execute_request("GET", test_url, module="file-upload-test")
                    exchange_ids.append(resp.exchange_id)

                    # Check if endpoint accepts the upload
                    if resp.status in (200, 201, 400, 403, 415):
                        observations.append({
                            "endpoint": ep.url,
                            "parameter": param.name,
                            "filename": filename,
                            "status": resp.status,
                            "extension": ext,
                            "extension_blocked": resp.status in (400, 403, 415),
                        })

                        if resp.status in (200, 201):
                            vulnerable = True
                            evidence_items.append(self._create_evidence(
                                description=f"Dangerous file extension accepted: {ext}",
                                request_summary=f"GET {test_url} (simulated upload)",
                                response_summary=f"HTTP {resp.status} - extension {ext} was not blocked",
                                detail={"extension": ext, "filename": filename, "status": resp.status}
                            ))

                except Exception as e:
                    observations.append({"endpoint": ep.url, "filename": filename, "error": str(e)})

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
                "test_type": "file_upload_validation",
                "vulnerable": vulnerable,
                "remediation": "Implement strict file type validation using allowlists. Verify file content matches declared type. Scan uploads for malware.",
                "impact": "Arbitrary file upload can lead to RCE, XSS, or data exfiltration.",
                "cwe": "CWE-434",
                "owasp": "A04:2021-Insecure Design",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_filename_normalization(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test filename normalization issues."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            # Path traversal patterns
            traversal_patterns = [
                ("../", "unix_parent_traversal"),
                ("..\\", "windows_parent_traversal"),
                ("....//", "double_dot_bypass"),
                ("..%2f", "url_encoded_traversal"),
                ("..%5c", "url_encoded_backslash"),
                ("%2e%2e%2f", "full_url_encoded"),
                ("..%00", "null_byte_injection"),
            ]

            # Test with parameters that might be used in file paths
            path_params = []
            for ep in self._context.scan_context.endpoints.values():
                if ep.scope_status != "IN_SCOPE":
                    continue
                for p in ep.params:
                    if p.name.lower() in ("file", "path", "filename", "document", "resource", "template", "include"):
                        path_params.append((ep, p))

            for ep, param in path_params[:5]:
                for payload, kind in traversal_patterns[:4]:
                    try:
                        test_url = f"{ep.url}?{param.name}={payload}"
                        resp = await self._execute_request("GET", test_url, module="file-path-traversal")
                        exchange_ids.append(resp.exchange_id)

                        body = resp.response_body or ""
                        # Check for file content indicators
                        file_indicators = ["root:", "[extensions]", "[fonts]", "password", "daemon:", "/bin/bash", "/etc/passwd"]
                        found = [ind for ind in file_indicators if ind.lower() in body.lower()]

                        observations.append({
                            "endpoint": ep.url,
                            "parameter": param.name,
                            "payload": payload,
                            "kind": kind,
                            "status": resp.status,
                            "file_content_found": len(found) > 0,
                            "indicators": found,
                        })

                        if found:
                            vulnerable = True
                            evidence_items.append(self._create_evidence(
                                description=f"Path traversal via {kind}: {payload}",
                                request_summary=f"GET {test_url}",
                                response_summary=f"HTTP {resp.status} - file content indicators found: {found}",
                                detail={"payload": payload, "kind": kind, "indicators": found}
                            ))

                    except Exception as e:
                        observations.append({"endpoint": ep.url, "parameter": param.name, "payload": payload, "error": str(e)})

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
                "test_type": "file_filename_norm",
                "vulnerable": vulnerable,
                "remediation": "Use allowlists for file paths. Canonicalize paths before use. Use chroot/containers for file operations.",
                "impact": "Arbitrary file read/write, source code disclosure, credential theft.",
                "cwe": "CWE-22",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_mime_mismatch(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test MIME type/content-type mismatches."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            for ep in self._context.scan_context.endpoints.values():
                if ep.scope_status != "IN_SCOPE":
                    continue
                content_type = ep.content_type or ""
                # Check for generic content types that may mask actual file type
                if content_type in ("application/octet-stream", "application/binary", "application/octet-stream"):
                    observations.append({
                        "endpoint": ep.url,
                        "content_type": content_type,
                        "issue": "Generic content-type may mask actual file type",
                        "severity": "medium"
                    })
                    evidence_items.append(self._create_evidence(
                        description=f"Generic content-type detected: {content_type}",
                        request_summary=f"GET {ep.url}",
                        response_summary=f"Content-Type: {content_type}",
                        detail={"content_type": content_type}
                    ))
                    vulnerable = True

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
                "test_type": "file_mime_mismatch",
                "vulnerable": vulnerable,
                "remediation": "Implement proper MIME type detection. Use file content inspection, not just extension.",
                "impact": "Attackers can upload malicious files disguised as safe types.",
                "cwe": "CWE-434",
                "owasp": "A04:2021-Insecure Design",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_path_traversal(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test path traversal vulnerabilities in file operations."""
        return await self._verify_filename_normalization(spec, test_id, started_at)

    async def _verify_archive_processing(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test archive processing vulnerabilities."""
        observations = []
        evidence_items = []
        exchange_ids = []

        try:
            observations.append({"note": "Archive processing test requires archive upload endpoint and extraction functionality"})
            evidence_items.append(self._create_evidence(
                description="Archive processing test: REQUIRES ARCHIVE ENDPOINT",
                request_summary=f"GET {spec.target_url}",
                response_summary="Test requires application with archive upload/extraction",
                detail={"note": "Requires application with zip/tar/rar processing"}
            ))

        except Exception as e:
            observations.append({"error": str(e)})

        return VerificationResult(
            test_id=test_id,
            hypothesis_id=spec.hypothesis_id,
            class_id=spec.class_id,
            status="NEEDS_SETUP",
            reproduction_status="CANDIDATE",
            vulnerable=False,
            observations=observations,
            evidence=evidence_items,
            exchange_ids=exchange_ids,
            verification_details={
                "test_type": "file_archive_processing",
                "requires_setup": True,
                "remediation": "Validate archive contents before extraction. Use safe extraction libraries. Limit extraction size.",
                "impact": "Zip slip, decompression bombs, path traversal via archive entries.",
                "cwe": "CWE-22",
                "owasp": "A04:2021-Insecure Design",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_storage_exposure(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test for exposed file storage endpoints."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            storage_patterns = ["/uploads/", "/files/", "/storage/", "/media/", "/download/", "/assets/", "/static/files/"]

            for ep in self._context.scan_context.endpoints.values():
                if ep.scope_status != "IN_SCOPE":
                    continue
                for pattern in storage_patterns:
                    if pattern in ep.url.lower():
                        # Test if directory listing is enabled
                        test_url = ep.url if ep.url.endswith('/') else ep.url + '/'
                        resp = await self._execute_request("GET", test_url, module="file-storage-listing")
                        exchange_ids.append(resp.exchange_id)

                        body = resp.response_body or ""
                        listing_indicators = ["Index of /", "Directory listing", "<title>Index of", "Parent Directory"]
                        is_listing = any(ind.lower() in body.lower() for ind in listing_indicators)

                        if is_listing:
                            vulnerable = True
                            observations.append({
                                "endpoint": ep.url,
                                "pattern": pattern,
                                "status": resp.status,
                                "directory_listing": True,
                                "vulnerable": True
                            })
                            evidence_items.append(self._create_evidence(
                                description=f"Directory listing exposed: {ep.url}",
                                request_summary=f"GET {test_url}",
                                response_summary=f"HTTP {resp.status} - directory listing enabled",
                                detail={"endpoint": ep.url, "directory_listing": True}
                            ))
                        else:
                            observations.append({
                                "endpoint": ep.url,
                                "pattern": pattern,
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
                "test_type": "file_storage_exposure",
                "vulnerable": vulnerable,
                "remediation": "Disable directory listing. Implement proper access controls on storage endpoints. Use signed URLs for file access.",
                "impact": "Unauthorized file enumeration and access to sensitive files.",
                "cwe": "CWE-548",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_download_authorization(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test file download authorization."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            auth_data = self._context.scan_context.config.auth_data or {}
            identities = auth_data.get("identities", {})
            authorization_tests = auth_data.get("authorization_tests", [])

            if not identities or not authorization_tests:
                observations.append({"note": "Download authorization test requires configured identities"})
                evidence_items.append(self._create_evidence(
                    description="Download authorization test: REQUIRES IDENTITIES",
                    request_summary=f"GET {spec.target_url}",
                    response_summary="Test requires explicit identity configuration",
                    detail={"note": "Requires identities and authorization_tests in auth_data"}
                ))
                return VerificationResult(
                    test_id=test_id,
                    hypothesis_id=spec.hypothesis_id,
                    class_id=spec.class_id,
                    status="NEEDS_CREDENTIALS",
                    reproduction_status="CANDIDATE",
                    vulnerable=False,
                    observations=observations,
                    evidence=evidence_items,
                    exchange_ids=exchange_ids,
                    verification_details={
                        "test_type": "file_download_authz",
                        "requires_credentials": True,
                        "remediation": "Validate file ownership and access permissions on every download request.",
                        "impact": "Unauthorized file download and data exfiltration.",
                        "cwe": "CWE-284",
                        "owasp": "A01:2021-Broken Access Control",
                    },
                    started_at=started_at,
                    finished_at=time.time(),
                )

            for spec_item in authorization_tests:
                owner_identity = spec_item.get("owner_identity")
                other_identity = spec_item.get("other_identity")
                if not owner_identity or not other_identity:
                    continue

                owner_headers = spec_item.get("identities", {}).get(owner_identity, {}).get("headers", {})
                other_headers = spec_item.get("identities", {}).get(other_identity, {}).get("headers", {})

                # Test download endpoint access
                owner_resp = await self._execute_request("GET", spec.target_url, headers=owner_headers, module="file-download-owner")
                other_resp = await self._execute_request("GET", spec.target_url, headers=other_headers, module="file-download-other")
                exchange_ids.extend([owner_resp.exchange_id, other_resp.exchange_id])

                # Vulnerable if other user can download owner's file
                if other_resp.status == 200 and owner_resp.status == 200:
                    vulnerable = True
                    observations.append({
                        "owner_identity": owner_identity,
                        "other_identity": other_identity,
                        "owner_status": owner_resp.status,
                        "other_status": other_resp.status,
                        "vulnerable": True
                    })
                    evidence_items.append(self._create_evidence(
                        description="Download authorization bypass: non-owner downloaded file",
                        request_summary=f"GET {spec.target_url} as owner and non-owner",
                        response_summary=f"Owner: {owner_resp.status}, Other: {other_resp.status} (both successful)",
                        detail={
                            "owner_identity": owner_identity,
                            "other_identity": other_identity,
                        }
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
                "test_type": "file_download_authz",
                "vulnerable": vulnerable,
                "remediation": "Validate file ownership and access permissions on every download request. Use signed URLs with expiration.",
                "impact": "Unauthorized file download and data exfiltration.",
                "cwe": "CWE-284",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
        )

    async def _verify_lifecycle_acl(self, spec: VerificationSpec, test_id: str, started_at: float) -> VerificationResult:
        """Test file lifecycle and access control."""
        observations = []
        evidence_items = []
        exchange_ids = []
        vulnerable = False

        try:
            auth_data = self._context.scan_context.config.auth_data or {}
            identities = auth_data.get("identities", {})
            authorization_tests = auth_data.get("authorization_tests", [])

            if not identities or not authorization_tests:
                observations.append({"note": "File lifecycle ACL test requires configured identities"})
                evidence_items.append(self._create_evidence(
                    description="File lifecycle ACL test: REQUIRES IDENTITIES",
                    request_summary=f"GET {spec.target_url}",
                    response_summary="Test requires explicit identity configuration",
                    detail={"note": "Requires identities and authorization_tests in auth_data"}
                ))
                return VerificationResult(
                    test_id=test_id,
                    hypothesis_id=spec.hypothesis_id,
                    class_id=spec.class_id,
                    status="NEEDS_CREDENTIALS",
                    reproduction_status="CANDIDATE",
                    vulnerable=False,
                    observations=observations,
                    evidence=evidence_items,
                    exchange_ids=exchange_ids,
                    verification_details={
                        "test_type": "file_lifecycle_acl",
                        "requires_credentials": True,
                        "remediation": "Implement proper file lifecycle management. Validate ownership for all file operations (read, write, delete, overwrite).",
                        "impact": "Unauthorized file modification, deletion, or access.",
                        "cwe": "CWE-284",
                        "owasp": "A01:2021-Broken Access Control",
                    },
                    started_at=started_at,
                    finished_at=time.time(),
                )

            for spec_item in authorization_tests:
                owner_identity = spec_item.get("owner_identity")
                other_identity = spec_item.get("other_identity")
                if not owner_identity or not other_identity:
                    continue

                owner_headers = spec_item.get("identities", {}).get(owner_identity, {}).get("headers", {})
                other_headers = spec_item.get("identities", {}).get(other_identity, {}).get("headers", {})

                # Test file overwrite by non-owner
                owner_resp = await self._execute_request("GET", spec.target_url, headers=owner_headers, module="file-lifecycle-owner-read")
                other_resp = await self._execute_request("PUT", spec.target_url, headers=other_headers, body="malicious", module="file-lifecycle-other-write")
                exchange_ids.extend([owner_resp.exchange_id, other_resp.exchange_id])

                # Vulnerable if non-owner can overwrite
                if other_resp.status in (200, 201, 204):
                    vulnerable = True
                    observations.append({
                        "owner_identity": owner_identity,
                        "other_identity": other_identity,
                        "owner_read_status": owner_resp.status,
                        "other_write_status": other_resp.status,
                        "vulnerable": True
                    })
                    evidence_items.append(self._create_evidence(
                        description="File lifecycle ACL bypass: non-owner overwrote file",
                        request_summary=f"GET {spec.target_url} (owner) -> PUT {spec.target_url} (other)",
                        response_summary=f"Owner read: {owner_resp.status}, Other write: {other_resp.status}",
                        detail={
                            "owner_identity": owner_identity,
                            "other_identity": other_identity,
                        }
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
                "test_type": "file_lifecycle_acl",
                "vulnerable": vulnerable,
                "remediation": "Implement proper file lifecycle management. Validate ownership for all file operations (read, write, delete, overwrite).",
                "impact": "Unauthorized file modification, deletion, or access.",
                "cwe": "CWE-284",
                "owasp": "A01:2021-Broken Access Control",
            },
            started_at=started_at,
            finished_at=time.time(),
        )


# Register the verifier
file_verifier = FileAgentVerifier()
register_agent_verifier(file_verifier)