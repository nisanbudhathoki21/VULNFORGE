"""
Differential Verification Engine — Core Implementation.

Provides baseline/test/control comparison, response normalization,
evidence correlation, reproducibility checks, contradictory-evidence detection
and evidence-quality-based confidence assessment for all specialist agents.

State Machine:
  NOT_TESTED → EXECUTED → OBSERVED → {REPRODUCED, INCONCLUSIVE, REJECTED, CONFIRMED}

Each state transition is driven by differential analysis between baseline,
test, and control observations.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Callable

from ..core.models import (
    ScanContext, EvidenceItem, Finding, HypothesisRecord, Parameter, Endpoint,
    STATUS_VERIFIED
)
from .agent_verification import VerificationSpec, VerificationResult


class EngineState(Enum):
    """Differential engine state machine."""
    NOT_TESTED = "NOT_TESTED"
    EXECUTED = "EXECUTED"
    OBSERVED = "OBSERVED"
    REPRODUCED = "REPRODUCED"
    INCONCLUSIVE = "INCONCLUSIVE"
    REJECTED = "REJECTED"
    CONFIRMED = "CONFIRMED"


class NormalizationProfile(Enum):
    """Response normalization profiles by content type."""
    JSON_STRICT = "json_strict"
    JSON_LENIENT = "json_liant"
    HTML_STRICT = "html_strict"
    HTML_LENIENT = "html_liant"
    HTML_SEMANTIC = "html_semantic"
    HEADERS_CANONICAL = "headers_canonical"
    TEXT_SIMPLIFIED = "text_simplified"
    COOKIE_PARSED = "cookie_parsed"
    XML_STRICT = "xml_strict"
    MULTIPART_FORM = "multipart_form"


class DiffResult(Enum):
    """Differential analysis result."""
    IDENTICAL = "identical"
    DIFFERENT = "different"
    INCONCLUSIVE = "inconclusive"


class ConfidenceLevel(Enum):
    """Confidence levels based on evidence quality."""
    EXCELLENT = 1.0
    GOOD = 0.8
    FAIR = 0.6
    POOR = 0.4


@dataclass
class NormalizationRules:
    """Rules for normalizing a specific content type."""
    profile: NormalizationProfile
    normalize_body: Callable[[str], str]
    normalize_headers: Callable[[Dict[str, str]], Dict[str, str]]
    normalize_cookies: Callable[[str], Dict[str, Any]]


@dataclass
class BaselineObservation:
    """Baseline observation for differential testing."""
    request: Dict[str, Any]
    response: Dict[str, Any]
    timestamp: float
    exchange_id: str
    body_normalized: str = ""
    headers_normalized: Dict[str, str] = field(default_factory=dict)
    cookies_normalized: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TestObservation:
    """Test observation for differential testing."""
    request: Dict[str, Any]
    response: Dict[str, Any]
    timestamp: float
    exchange_id: str
    payload: str
    payload_type: str
    body_normalized: str = ""
    headers_normalized: Dict[str, str] = field(default_factory=dict)
    cookies_normalized: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ControlObservation:
    """Control observation (positive or negative)."""
    control_type: str  # "positive" or "negative"
    request: Dict[str, Any]
    response: Dict[str, Any]
    timestamp: float
    exchange_id: str
    expected_outcome: str
    actual_outcome: str
    passed: bool
    body_normalized: str = ""
    headers_normalized: Dict[str, str] = field(default_factory=dict)
    cookies_normalized: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DifferentialAnalysis:
    """Result of differential analysis between observations."""
    baseline: BaselineObservation
    test: TestObservation
    negative_control: Optional[ControlObservation] = None
    positive_control: Optional[ControlObservation] = None

    # Normalized versions (now in the observation objects)
    status: EngineState = EngineState.OBSERVED
    differences: List[str] = field(default_factory=list)
    similarities: List[str] = field(default_factory=list)

    # Confidence assessment
    confidence: float = 0.0
    evidence_quality: ConfidenceLevel = ConfidenceLevel.FAIR
    reproducibility_score: float = 1.0

    # Verdict
    verdict: str = "INCONCLUSIVE"  # "CONFIRMED" | "REJECTED" | "INCONCLUSIVE" | "REPRODUCED"
    vulnerability_indicator: bool = False

    # Detailed analysis
    normalization_profile: NormalizationProfile = NormalizationProfile.JSON_STRICT
    identity_aware: bool = False
    identity_factors: Dict[str, Any] = field(default_factory=dict)


class DifferentialEngine:
    """
    Core differential verification engine.

    Compares baseline, test, and control observations to determine
    whether a vulnerability is confirmed, rejected, or inconclusive,
    based on reproducible evidence and quality assessment.
    """

    # Normalization rules by content type
    _NORMALIZATION_RULES = {
        NormalizationProfile.JSON_STRICT: NormalizationRules(
            profile=NormalizationProfile.JSON_STRICT,
            normalize_body=lambda body: json.dumps(
                json.loads(body), sort_keys=True, default=str
            ) if body else "",
            normalize_headers=lambda headers: {
                k.strip().lower(): v.strip()
                for k, v in headers.items()
                if k.lower() not in ("connection", "keep-alive")
            },
            normalize_cookies=lambda cookie_str: {
                _parse_cookie_name_value(c.strip()): _parse_cookie_flags(c.strip())
                for c in cookie_str.split(";") if c.strip()
            } if cookie_str else {},
        ),
        NormalizationProfile.HTML_STRICT: NormalizationRules(
            profile=NormalizationProfile.HTML_STRICT,
            normalize_body=lambda body: _normalize_html(body),
            normalize_headers=lambda headers: {
                k.strip().lower(): v.strip()
                for k, v in headers.items()
            },
            normalize_cookies=lambda cookie_str: _parse_cookies_simple(cookie_str),
        ),
        NormalizationProfile.XML_STRICT: NormalizationRules(
            profile=NormalizationProfile.XML_STRICT,
            normalize_body=lambda body: _normalize_xml(body),
            normalize_headers=lambda headers: {
                k.strip().lower(): v.strip()
                for k, v in headers.items()
            },
            normalize_cookies=lambda cookie_str: _parse_cookies_simple(cookie_str),
        ),
        NormalizationProfile.HEADERS_CANONICAL: NormalizationRules(
            profile=NormalizationProfile.HEADERS_CANONICAL,
            normalize_headers=lambda headers: {
                k.strip().lower(): _canonicalize_header_value(v.strip())
                for k, v in headers.items()
            },
            normalize_body=lambda body: body or "",
            normalize_cookies=lambda cookie_str: _parse_cookies_simple(cookie_str),
        ),
        NormalizationProfile.TEXT_SIMPLIFIED: NormalizationRules(
            profile=NormalizationProfile.TEXT_SIMPLIFIED,
            normalize_body=lambda body: _normalize_text(body),
            normalize_headers=lambda headers: {},
            normalize_cookies=lambda cookie_str: _parse_cookies_simple(cookie_str),
        ),
        NormalizationProfile.COOKIE_PARSED: NormalizationRules(
            profile=NormalizationProfile.COOKIE_PARSED,
            normalize_cookies=lambda cookie_str: _parse_cookie_full(cookie_str),
            normalize_headers=lambda headers: {
                k.strip().lower(): v.strip()
                for k, v in headers.items()
                if k.lower() not in ("set-cookie",)
            },
            normalize_body=lambda body: body or "",
        ),
        NormalizationProfile.JSON_LENIENT: NormalizationRules(
            profile=NormalizationProfile.JSON_LENIENT,
            normalize_body=lambda body: json.dumps(
                json.loads(body), sort_keys=True, default=str
            ) if body else "",
            normalize_headers=lambda headers: {
                k.strip().lower(): v.strip()
                for k, v in headers.items()
                if k.lower() not in ("connection", "keep-alive")
            },
            normalize_cookies=lambda cookie_str: {
                _parse_cookie_name_value(c.strip()): _parse_cookie_flags(c.strip())
                for c in cookie_str.split(";") if c.strip()
            } if cookie_str else {},
        ),
        NormalizationProfile.HTML_SEMANTIC: NormalizationRules(
            profile=NormalizationProfile.HTML_SEMANTIC,
            normalize_body=lambda body: _normalize_html_semantic(body),
            normalize_headers=lambda headers: {
                k.strip().lower(): v.strip()
                for k, v in headers.items()
            },
            normalize_cookies=lambda cookie_str: _parse_cookies_simple(cookie_str),
        ),
        NormalizationProfile.HTML_LENIENT: NormalizationRules(
            profile=NormalizationProfile.HTML_LENIENT,
            normalize_body=lambda body: _normalize_html_lenient(body),
            normalize_headers=lambda headers: {
                k.strip().lower(): v.strip()
                for k, v in headers.items()
            },
            normalize_cookies=lambda cookie_str: _parse_cookies_simple(cookie_str),
        ),
        NormalizationProfile.MULTIPART_FORM: NormalizationRules(
            profile=NormalizationProfile.MULTIPART_FORM,
            normalize_body=lambda body: _normalize_multipart(body),
            normalize_headers=lambda headers: {
                k.strip().lower(): v.strip()
                for k, v in headers.items()
            },
            normalize_cookies=lambda cookie_str: _parse_cookies_simple(cookie_str),
        ),
    }

    # Vulnerability-class-specific normalization profiles
    _VPNORMALIZATION = {
        "sqli": NormalizationProfile.JSON_STRICT,
        "command_injection": NormalizationProfile.TEXT_SIMPLIFIED,
        "xss_stored": NormalizationProfile.HTML_STRICT,
        "xss_reflected": NormalizationProfile.HTML_STRICT,
        "ssti": NormalizationProfile.HTML_STRICT,
        "nosqli": NormalizationProfile.JSON_STRICT,
        "ldap_injection": NormalizationProfile.TEXT_SIMPLIFIED,
        "xpath_injection": NormalizationProfile.TEXT_SIMPLIFIED,
        "header_injection": NormalizationProfile.HEADERS_CANONICAL,
        "code_injection": NormalizationProfile.TEXT_SIMPLIFIED,
        "deserialization": NormalizationProfile.JSON_STRICT,
        "crypto_weak_algo": NormalizationProfile.TEXT_SIMPLIFIED,
        "crypto_tls_config": NormalizationProfile.HEADERS_CANONICAL,
        "nav_open_redirect": NormalizationProfile.TEXT_SIMPLIFIED,
        "file_path_traversal": NormalizationProfile.TEXT_SIMPLIFIED,
        "api_bola": NormalizationProfile.JSON_STRICT,
        "api_bfla": NormalizationProfile.JSON_STRICT,
    }

    async def analyze(
        self,
        spec: VerificationSpec,
        baseline_obs: Optional["BaselineObservation"] = None,
        test_obs: Optional["TestObservation"] = None,
        negative_control: Optional["ControlObservation"] = None,
        positive_control: Optional["ControlObservation"] = None,
    ) -> "DifferentialAnalysis":
        """
        Execute differential analysis between baseline, test, and control observations.
        """
        analysis = DifferentialAnalysis(
            baseline=baseline_obs or BaselineObservation(request={}, response={}, timestamp=time.time(), exchange_id=""),
            test=test_obs or TestObservation(request={}, response={}, timestamp=time.time(), exchange_id="", payload="", payload_type=""),
            negative_control=negative_control,
            positive_control=positive_control,
            normalization_profile=self._get_normalization_profile(spec.class_id),
        )

        # Step 1: Collect observations
        obs_result = await self._collect_observations(analysis)
        if obs_result["status"] == EngineState.NOT_TESTED:
            return analysis._replace(status=EngineState.NOT_TESTED)

        # Step 2: Normalize observations
        norm_result = await self._normalize_observations(analysis)
        analysis = analysis._replace(**{
            k: v for k, v in norm_result.items()
            if k in analysis.__dataclass_fields__
        })

        # Step 3: Differential comparison
        diff_result = await self._differential_comparison(analysis)
        analysis = analysis._replace(
            status=diff_result["state"],
            differences=diff_result["differences"],
            similarities=diff_result["similarities"],
        )

        # Step 4: Confidence assessment
        conf_result = await self._assess_confidence(analysis)
        analysis = analysis._replace(
            **{k: v for k, v in conf_result.items() if k in analysis.__dataclass_fields__}
        )

        # Step 5: Verdict determination
        verdict = await self._determine_verdict(analysis)
        analysis = analysis._replace(verdict=verdict)

        return analysis

    def _get_normalization_profile(self, class_id: str) -> NormalizationProfile:
        return self._VPNORMALIZATION.get(class_id, NormalizationProfile.JSON_STRICT)

    async def _collect_observations(self, analysis: DifferentialAnalysis) -> Dict[str, Any]:
        has_baseline = analysis.baseline is not None and analysis.baseline.exchange_id != ""
        has_test = analysis.test is not None and analysis.test.exchange_id != ""

        if not has_baseline or not has_test:
            return {"status": EngineState.NOT_TESTED, "analysis": analysis}

        if not analysis.baseline.response:
            analysis = analysis._replace(baseline=analysis.baseline._replace(response={}))
        if not analysis.test.response:
            analysis = analysis._replace(test=analysis.test._replace(response={}))

        return {"status": EngineState.EXECUTED, "analysis": analysis}

    async def _normalize_observations(self, analysis: DifferentialAnalysis) -> Dict[str, Any]:
        profile = analysis.normalization_profile
        rules = self._NORMALIZATION_RULES.get(
            profile, self._NORMALIZATION_RULES[NormalizationProfile.JSON_STRICT]
        )

        # Normalize baseline body
        if analysis.baseline.response.get("body"):
            analysis = analysis._replace(
                baseline=analysis.baseline._replace(
                    body_normalized=rules.normalize_body(analysis.baseline.response["body"])
                )
            )
        else:
            analysis = analysis._replace(baseline=analysis.baseline._replace(body_normalized=""))

        # Normalize baseline headers
        if analysis.baseline.response.get("headers"):
            analysis = analysis._replace(
                baseline=analysis.baseline._replace(
                    headers_normalized=rules.normalize_headers(analysis.baseline.response["headers"])
                )
            )
        else:
            analysis = analysis._replace(
                baseline=analysis.baseline._replace(headers_normalized={})
            )

        # Normalize baseline cookies
        if analysis.baseline.response.get("cookies"):
            analysis = analysis._replace(
                baseline=analysis.baseline._replace(
                    cookies_normalized=rules.normalize_cookies(analysis.baseline.response["cookies"])
                )
            )
        else:
            analysis = analysis._replace(
                baseline=analysis.baseline._replace(cookies_normalized={})
            )

        # Normalize test body
        if analysis.test.response.get("body"):
            analysis = analysis._replace(
                test=analysis.test._replace(
                    body_normalized=rules.normalize_body(analysis.test.response["body"])
                )
            )
        else:
            analysis = analysis._replace(test=analysis.test._replace(body_normalized=""))

        # Normalize test headers
        if analysis.test.response.get("headers"):
            analysis = analysis._replace(
                test=analysis.test._replace(
                    headers_normalized=rules.normalize_headers(analysis.test.response["headers"])
                )
            )
        else:
            analysis = analysis._replace(test=analysis.test._replace(headers_normalized={}))

        # Normalize test cookies
        if analysis.test.response.get("cookies"):
            analysis = analysis._replace(
                test=analysis.test._replace(
                    cookies_normalized=rules.normalize_cookies(analysis.test.response["cookies"])
                )
            )
        else:
            analysis = analysis._replace(test=analysis.test._replace(cookies_normalized={}))

        # Normalize negative control if present
        if analysis.negative_control and analysis.negative_control.response:
            if analysis.negative_control.response.get("body"):
                analysis = analysis._replace(
                    negative_control=analysis.negative_control._replace(
                        body_normalized=rules.normalize_body(analysis.negative_control.response["body"])
                    )
                )
            else:
                analysis = analysis._replace(
                    negative_control=analysis.negative_control._replace(body_normalized="")
                )
            if analysis.negative_control.response.get("headers"):
                analysis = analysis._replace(
                    negative_control=analysis.negative_control._replace(
                        headers_normalized=rules.normalize_headers(analysis.negative_control.response["headers"])
                    )
                )
            else:
                analysis = analysis._replace(
                    negative_control=analysis.negative_control._replace(headers_normalized={})
                )

        # Normalize positive control if present
        if analysis.positive_control and analysis.positive_control.response:
            if analysis.positive_control.response.get("body"):
                analysis = analysis._replace(
                    positive_control=analysis.positive_control._replace(
                        body_normalized=rules.normalize_body(analysis.positive_control.response["body"])
                    )
                )
            else:
                analysis = analysis._replace(
                    positive_control=analysis.positive_control._replace(body_normalized="")
                )
            if analysis.positive_control.response.get("headers"):
                analysis = analysis._replace(
                    positive_control=analysis.positive_control._replace(
                        headers_normalized=rules.normalize_headers(analysis.positive_control.response["headers"])
                    )
                )
            else:
                analysis = analysis._replace(
                    positive_control=analysis.positive_control._replace(headers_normalized={})
                )

        return {"status": EngineState.OBSERVED, "analysis": analysis}

    async def _differential_comparison(self, analysis: DifferentialAnalysis) -> Dict[str, Any]:
        differences = []
        similarities = []
        vulnerability_indicator = False

        baseline_body = analysis.baseline.body_normalized or ""
        test_body = analysis.test.body_normalized or ""

        # Compare test vs. baseline
        if baseline_body == test_body:
            similarities.append("response_body_identical")
        else:
            differences.append("response_body_different")
            diff_details = self._analyze_body_difference(baseline_body, test_body)
            differences.extend(diff_details["described_differences"])
            if diff_details.get("vulnerability_indicator"):
                vulnerability_indicator = True

        # Compare test vs. negative control
        if analysis.negative_control and analysis.negative_control.body_normalized:
            neg_body = analysis.negative_control.body_normalized or ""
            if test_body == neg_body:
                similarities.append("test_matches_negative_control")
            else:
                differences.append("test_different_from_negative_control")
                if vulnerability_indicator:
                    pass  # Keep vulnerability indicator

        # Compare test vs. positive control
        if analysis.positive_control and analysis.positive_control.body_normalized:
            pos_body = analysis.positive_control.body_normalized or ""
            if test_body == pos_body:
                similarities.append("test_matches_positive_control")

        # Determine state
        state = EngineState.OBSERVED
        if not differences and not vulnerability_indicator:
            state = EngineState.REPRODUCED
        elif vulnerability_indicator and not analysis.negative_control:
            state = EngineState.INCONCLUSIVE
        elif vulnerability_indicator and analysis.negative_control and not self._test_matches_negative_control(
            test_body, analysis.negative_control.body_normalized or ""
        ):
            state = EngineState.CONFIRMED
        elif not vulnerability_indicator and analysis.negative_control:
            state = EngineState.REJECTED

        if not differences:
            similarities.append("no_significant_differences")

        return {
            "state": state,
            "differences": differences,
            "similarities": similarities,
            "vulnerability_indicator": vulnerability_indicator,
        }

    @staticmethod
    def _analyze_body_difference(baseline: str, test: str) -> Dict[str, Any]:
        described_differences = []
        vulnerability_indicator = False

        if not baseline and test:
            described_differences.append("baseline_missing_test_present")
            vulnerability_indicator = True
        elif baseline and not test:
            described_differences.append("baseline_present_test_missing")
            vulnerability_indicator = True
        elif not baseline and not test:
            described_differences.append("both_responses_empty")
        else:
            baseline_lines = set(baseline.splitlines())
            test_lines = set(test.splitlines())

            only_in_test = test_lines - baseline_lines
            only_in_baseline = baseline_lines - test_lines
            common = baseline_lines & test_lines

            if only_in_test:
                described_differences.append(f"content_only_in_test: {len(only_in_test)} unique lines")
                for line in list(only_in_test)[:5]:
                    if any(kw in line.lower() for kw in ["error", "exception", "stack", "alert", "exec", "system"]):
                        vulnerability_indicator = True
                        described_differences.append(f"vulnerability_suspect: {line[:80]}")

            if only_in_baseline:
                described_differences.append(f"content_only_in_baseline: {len(only_in_baseline)} unique lines")

            if common:
                described_differences.append(f"common_content: {len(common)} lines in both")

        return {"described_differences": described_differences, "vulnerability_indicator": vulnerability_indicator}

    @staticmethod
    def _test_matches_negative_control(test_body: str, neg_body: str) -> bool:
        if test_body == neg_body:
            return True
        if not test_body and not neg_body:
            return True
        if not test_body or not neg_body:
            return False
        test_lines = set(test_body.splitlines())
        neg_lines = set(neg_body.splitlines())
        return test_lines.issubset(neg_lines)

    async def _assess_confidence(self, analysis: DifferentialAnalysis) -> Dict[str, Any]:
        base = 0.5
        evidence_score = 0.0
        obs_count = 0

        if analysis.baseline.exchange_id:
            evidence_score += 1.0
            obs_count += 1
        if analysis.test.exchange_id:
            evidence_score += 1.0
            obs_count += 1
        if analysis.negative_control and analysis.negative_control.exchange_id:
            evidence_score += 1.0
            obs_count += 1
        if analysis.positive_control and analysis.positive_control.exchange_id:
            evidence_score += 1.0
            obs_count += 1

        evidence_score /= max(obs_count, 1)

        repro = 1.0
        if analysis.baseline.timestamp and analysis.test.timestamp:
            time_diff = abs(analysis.baseline.timestamp - analysis.test.timestamp)
            if time_diff < 300:
                repro = 1.0
            elif time_diff < 3600:
                repro = 0.9
            else:
                repro = 0.7

        identity_factor = 1.0
        if analysis.identity_aware and analysis.identity_factors:
            if analysis.identity_factors.get("identities_verified"):
                identity_factor = 1.0
            else:
                identity_factor = 0.8
        else:
            identity_factor = 0.9

        control_pass = 1.0
        if analysis.negative_control:
            if analysis.negative_control.passed is True:
                control_pass = 1.0
            elif analysis.negative_control.passed is False:
                control_pass = 0.5
            else:
                control_pass = 0.8

        confidence = base * evidence_score * repro * identity_factor * control_pass
        confidence = max(0.1, min(1.0, confidence))

        if evidence_score >= 3.0 and confidence >= 0.8:
            quality = ConfidenceLevel.EXCELLENT
        elif evidence_score >= 2.0 and confidence >= 0.6:
            quality = ConfidenceLevel.GOOD
        elif evidence_score >= 1.0 and confidence >= 0.4:
            quality = ConfidenceLevel.FAIR
        else:
            quality = ConfidenceLevel.POOR

        return {
            "confidence": round(confidence, 3),
            "evidence_quality": quality,
            "reproducibility_score": round(repro, 3),
        }

    async def _determine_verdict(self, analysis: DifferentialAnalysis) -> str:
        state = analysis.status
        confidence = analysis.confidence
        vulnerability_indicator = analysis.vulnerability_indicator
        differences = analysis.differences
        negative_control = analysis.negative_control

        if (state == EngineState.CONFIRMED or
            (vulnerability_indicator and confidence >= 0.7 and negative_control and negative_control.passed)):
            return "CONFIRMED"

        if (state == EngineState.REJECTED or
            (not vulnerability_indicator and negative_control and negative_control.passed) or
            (analysis.similarities and "test_matches_negative_control" in analysis.similarities)):
            return "REJECTED"

        if state == EngineState.REPRODUCED or (not differences and confidence >= 0.5):
            return "REPRODUCED"

        return "INCONCLUSIVE"

    @staticmethod
    def _normalize_html(body: str) -> str:
        import re
        body = re.sub(r'&(#?[xX][0-9a-fA-F]+|[a-zA-Z]+);', lambda m: _html_entity_decode(m.group(1)), body)
        body = re.sub(r'<([a-zA-Z]+)[^>]*>', lambda m: f"<{m.group(1).lower()}>", body)
        body = re.sub(r'<[^>]+\s+', lambda m: _compress_tag_attrs(m.group(0)), body)
        body = re.sub(r'>\s+<', '><', body)
        return body.strip()

    @staticmethod
    def _normalize_xml(body: str) -> str:
        import re
        body = re.sub(r'&(#?[xX][0-9a-fA-F]+|[a-zA-Z]+);', lambda m: _html_entity_decode(m.group(1)), body)
        body = re.sub(r'>\s+<', '><', body)
        body = re.sub(r'\<\?xml[^>]+\?\>', '', body)
        return body.strip()

    @staticmethod
    def _html_entity_decode(entity: str) -> str:
        entities = {
            'amp': '&', 'lt': '<', 'gt': '>', 'quot': '"', 'apos': "'",
        }
        name = entity
        if name in entities:
            return entities[name]
        if name.startswith('x'):
            try:
                return chr(int(name[1:], 16))
            except ValueError:
                return entity
        try:
            return chr(int(name[1:]))
        except ValueError:
            return entity

    @staticmethod
    def _compress_tag_attrs(tag: str) -> str:
        return re.sub(r'>\s+', '>', tag)

    @staticmethod
    def _canonicalize_header_value(value: str) -> str:
        return value.strip().lower()


def _parse_cookie_name_value(cookie_part: str) -> tuple:
    if '=' in cookie_part:
        name, value = cookie_part.split('=', 1)
        return name.strip(), value.strip()
    return cookie_part.strip(), ""


def _parse_cookie_flags(cookie_part: str) -> Dict[str, bool]:
    flags = {}
    cookie_part = cookie_part.lower()
    if 'secure' in cookie_part:
        flags['secure'] = True
    if 'httponly' in cookie_part or 'http-only' in cookie_part:
        flags['httponly'] = True
    if 'samesite' in cookie_part:
        import re
        match = re.search(r'samesite=(\w+)', cookie_part)
        if match:
            flags['samesite'] = match.group(1).lower()
    return flags


def _parse_cookies_simple(cookie_str: str) -> Dict[str, str]:
    result = {}
    if cookie_str:
        for part in cookie_str.split(";"):
            part = part.strip()
            if '=' in part:
                name, value = part.split('=', 1)
                result[name.strip()] = value.strip()
    return result


def _parse_cookie_full(cookie_str: str) -> Dict[str, Any]:
    result = {}
    if cookie_str:
        for part in cookie_str.split(";"):
            part = part.strip()
            if '=' in part:
                name, value = part.split('=', 1)
                name = name.strip()
                value = value.strip()
                flags = _parse_cookie_flags(value)
                result[name] = {"value": value, "flags": flags}
            else:
                result[name] = value
    return result


def _normalize_html_semantic(body: str) -> str:
    """Semantic HTML normalization - preserves structure but removes volatile content."""
    import re
    # Remove script/style content
    body = re.sub(r'<script[^>]*>.*?</script>', '<script></script>', body, flags=re.DOTALL | re.IGNORECASE)
    body = re.sub(r'<style[^>]*>.*?</style>', '<style></style>', body, flags=re.DOTALL | re.IGNORECASE)
    # Remove comments
    body = re.sub(r'<!--.*?-->', '', body, flags=re.DOTALL)
    # Normalize attributes (sort them, remove volatile ones)
    body = re.sub(r'\s+(data-[a-zA-Z-]+|id|class)=["\'][^"\']*["\']', '', body)
    # Decode HTML entities
    body = re.sub(r'&(#?[xX][0-9a-fA-F]+|[a-zA-Z]+);', lambda m: _html_entity_decode(m.group(1)), body)
    # Normalize tags
    body = re.sub(r'<([a-zA-Z]+)[^>]*>', lambda m: f"<{m.group(1).lower()}>", body)
    # Normalize whitespace
    body = re.sub(r'>\s+<', '><', body)
    return body.strip()


def _normalize_html_lenient(body: str) -> str:
    """Lenient HTML normalization - minimal processing for comparison."""
    import re
    # Just decode entities and normalize whitespace
    body = re.sub(r'&(#?[xX][0-9a-fA-F]+|[a-zA-Z]+);', lambda m: _html_entity_decode(m.group(1)), body)
    body = re.sub(r'>\s+<', '><', body)
    return body.strip()


def _normalize_text(body: str) -> str:
    """Normalize plain text responses."""
    import re
    # Normalize whitespace
    body = re.sub(r'\s+', ' ', body)
    return body.strip()


def _normalize_multipart(body: str) -> str:
    """Normalize multipart form data."""
    import re
    # Extract boundary
    boundary_match = re.search(r'boundary=([^;\s]+)', body)
    if not boundary_match:
        return _normalize_text(body)
    boundary = boundary_match.group(1)
    # Normalize each part
    parts = body.split(f'--{boundary}')
    normalized_parts = []
    for part in parts:
        if not part.strip() or part.strip() == '--':
            continue
        # Normalize headers
        part = re.sub(r'^\s*', '', part)
        part = re.sub(r'\r\n', '\n', part)
        normalized_parts.append(part.strip())
    return '\n'.join(normalized_parts)


def _normalize_xml(body: str) -> str:
    import re
    body = re.sub(r'&(#?[xX][0-9a-fA-F]+|[a-zA-Z]+);', lambda m: _html_entity_decode(m.group(1)), body)
    body = re.sub(r'>\s+<', '><', body)
    body = re.sub(r'\<\?xml[^>]+\?\>', '', body)
    return body.strip()


def _html_entity_decode(entity: str) -> str:
    entities = {
        'amp': '&', 'lt': '<', 'gt': '>', 'quot': '"', 'apos': "'",
    }
    name = entity
    if name in entities:
        return entities[name]
    if name.startswith('x'):
        try:
            return chr(int(name[1:], 16))
        except ValueError:
            return entity
    try:
        return chr(int(name[1:]))
    except ValueError:
        return entity


def _canonicalize_header_value(value: str) -> str:
    return value.strip().lower()


def _compress_tag_attrs(tag: str) -> str:
    return re.sub(r'>\s+', '>', tag)


# Global engine instance
_differential_engine = DifferentialEngine()


def get_differential_engine() -> DifferentialEngine:
    return _differential_engine


async def differential_verify(
    spec: VerificationSpec,
    baseline_obs: Optional["BaselineObservation"] = None,
    test_obs: Optional["TestObservation"] = None,
    negative_control: Optional["ControlObservation"] = None,
    positive_control: Optional["ControlObservation"] = None,
) -> DifferentialAnalysis:
    engine = get_differential_engine()
    return await engine.analyze(spec, baseline_obs, test_obs, negative_control, positive_control)