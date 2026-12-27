"""CWE domain classification and detection applicability.

Domain: deterministic ordered keyword rules over Name + Description. Each result records the rule that matched
(`domain_basis`). These are heuristics: they are not expert-reviewed per entry, and they can be wrong.

Applicability: only entries in CURATED_DETECTORS get an evidence-backed value, with a rationale and the existing
VULNFORGE detector class. Every other entry is UNREVIEWED_DEFAULT = MANUAL_REVIEW. That default is a placeholder
meaning "no evidence that VULNFORGE can automate this"; it is not a detection claim.
"""
import re
from typing import Dict, Optional, Tuple

DOMAINS = (
    "Web application security", "API security", "Authentication and authorization", "Injection",
    "Memory safety", "Input validation", "Cryptography", "Configuration", "Network security",
    "Operating system security", "Cloud security", "Container security", "Mobile security",
    "Hardware and firmware", "Software supply chain", "AI and machine learning security", "Other / cross-domain",
)

APPLICABILITY = (
    "BLACK_BOX_DETECTABLE", "PASSIVE_DETECTABLE", "SOURCE_CODE_ANALYSIS", "CONFIGURATION_ANALYSIS",
    "INFRASTRUCTURE_ANALYSIS", "MANUAL_REVIEW", "MULTIPLE_METHODS", "NOT_DIRECTLY_AUTOMATABLE",
)

# Ordered: first match wins. Patterns are matched against lowercased Name + Description.
_DOMAIN_RULES = [
    ("supply_chain", "Software supply chain", r"supply chain|third-party (component|librar|package)|dependenc(y|ies) (confusion|from)|untrusted (source|package)|code signing"),
    ("ai_ml", "AI and machine learning security", r"machine learning|generative ai|\bai\b|\bllm\b|neural|model (inversion|poisoning|extraction)|prompt"),
    ("hardware", "Hardware and firmware", r"firmware|hardware|jtag|\bbios\b|\buefi\b|bootloader|microcontroller|\bfpga\b|side-channel|speculative"),
    ("mobile", "Mobile security", r"\bandroid\b|\bios\b|mobile|intent (redirect|spoof)|\bapk\b"),
    ("container", "Container security", r"container|docker|kubernetes|\bpod\b|\bimage\b.*\bregistry\b"),
    ("cloud", "Cloud security", r"\bcloud\b|\baws\b|\bazure\b|\bgcp\b|\bs3\b|serverless|cloud metadata"),
    ("crypto", "Cryptography", r"cryptograph|encrypt|cipher|\bnonce\b|\bprng\b|random|\btls\b|\bssl\b|certificate|\bhash(es|ing)?\b|padding oracle|\bkeys?\b.*(length|size|generat)"),
    ("memory", "Memory safety", r"buffer|use after free|double free|out-of-bounds|out of bounds|integer (overflow|underflow|wrap)|memory|null pointer|uninitiali[sz]ed|format string|stack-based|heap-based"),
    ("injection", "Injection", r"injection|neutrali[sz]ation of special elements|neutrali[sz]ation of (data|directives|formula|crlf|input)|\bcommand\b|\bquery\b|directives in dynamically|code generation"),
    ("os_links", "Operating system security", r"symlink|symbolic link|hard link"),
    ("authz", "Authentication and authorization", r"authenticat|authoriz|credential|password|session|privilege|access control|permission|\bsso\b|\boauth\b|\bsaml\b|\bjwt\b|login"),
    ("api", "API security", r"\bapi\b|\brest\b|graphql|websocket|\bgrpc\b|webhook|\bjson\b"),
    ("web", "Web application security", r"cross-site|\bcsrf\b|redirect|frame|clickjack|cookie|\bweb\b|\bhtml\b|\burl\b|javascript|\bdom\b|\bhttp\b|\bcors\b|origin"),
    ("network", "Network security", r"\bnetwork\b|\btcp\b|\budp\b|\bdns\b|protocol|\bip\b|routing|spoof|man-in-the-middle"),
    ("config", "Configuration", r"configur|misconfig|default (setting|password|credential)|debug|\bdefault\b"),
    ("os", "Operating system security", r"operating system|\bsymlink\b|symbolic link|file permission|\bsetuid\b|\bsignal handler|\bsystem call|\bprivileged process"),
    ("input", "Input validation", r"validat|sanitiz|untrusted input|user input|uploaded file|improper (check|verification) of (input|data)|unexpected (input|data)"),
]
_COMPILED = [(rid, dom, re.compile(p, re.I)) for rid, dom, p in _DOMAIN_RULES]


def classify_domain(name: str, description: str) -> Tuple[str, str]:
    text = f"{name}\n{description}".lower()
    for rule_id, domain, pattern in _COMPILED:
        if pattern.search(text):
            return domain, f"rule:{rule_id}"
    return "Other / cross-domain", "rule:fallback"


# Evidence-backed detector mappings. `cwe` must exist in the CSV and `detector` must be a registry class_id; both are
# enforced by tests. `strength`: DIRECT = the detector tests the weakness itself; PARTIAL = the detector covers a
# subset or a symptom of the weakness.
CURATED_DETECTORS: Dict[str, dict] = {
    "CWE-89": dict(detector="sqli", strength="DIRECT", applicability="BLACK_BOX_DETECTABLE",
                   rationale="SQL injection verified by safe, configured probes in the existing SQLi verifier."),
    "CWE-79": dict(detector="xss", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                   rationale="Reflected XSS detector only; stored and DOM variants are separate detectors and are not claimed here."),
    "CWE-78": dict(detector="command_injection", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                   rationale="Command injection class registered; verification depth is recorded in the registry, not here."),
    "CWE-94": dict(detector="code_injection", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                   rationale="Code injection class registered; coverage limited to the registry's implementation status."),
    "CWE-1336": dict(detector="template_injection", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                     rationale="Server-side template injection class registered."),
    "CWE-917": dict(detector="expression_language_injection", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="Expression language injection class registered."),
    "CWE-943": dict(detector="nosqli", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="NoSQL query-logic injection class registered."),
    "CWE-611": dict(detector="xxe", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="XML external entity class registered."),
    "CWE-776": dict(detector="xml_entity_expansion", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="Entity expansion class registered; denial-of-service testing is restricted by the safety profile."),
    "CWE-22": dict(detector="path_traversal", strength="DIRECT", applicability="BLACK_BOX_DETECTABLE",
                   rationale="Path traversal verified by configured file-read probes with canary content."),
    "CWE-98": dict(detector="remote_file_inclusion", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                   rationale="PHP include-path control; detector covers observable inclusion only."),
    "CWE-601": dict(detector="open_redirect", strength="DIRECT", applicability="BLACK_BOX_DETECTABLE",
                    rationale="Open redirect verified by reading the Location header for a canary host."),
    "CWE-352": dict(detector="csrf", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="CSRF class registered; token and SameSite checks are heuristics."),
    "CWE-942": dict(detector="cors", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="CORS misconfiguration class; checks reflected origins only."),
    "CWE-346": dict(detector="cors", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="Origin validation failure observed through CORS response headers."),
    "CWE-918": dict(detector="ssrf", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="SSRF class registered; out-of-band callbacks are not used by default."),
    "CWE-502": dict(detector="deserialization", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="Deserialization class registered."),
    "CWE-434": dict(detector="file_upload", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="Upload class registered; execution of uploaded files is not verified by default."),
    "CWE-444": dict(detector="http_request_smuggling", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="Request smuggling class registered; desync testing is restricted by the safety profile."),
    "CWE-1321": dict(detector="prototype_pollution", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                     rationale="Prototype pollution class registered."),
    "CWE-287": dict(detector="authentication_bypass", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="Identity-override probe covers one authentication-bypass pattern only."),
    "CWE-639": dict(detector="bola", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="Object-level authorization check on user-controlled keys, limited to configured resources."),
    "CWE-200": dict(detector="information_disclosure", strength="PARTIAL", applicability="PASSIVE_DETECTABLE",
                    rationale="Passive observation of disclosed sensitive content; exposure in responses only."),
    "CWE-209": dict(detector="error_disclosure", strength="PARTIAL", applicability="PASSIVE_DETECTABLE",
                    rationale="Error messages containing sensitive content observed in responses."),
    "CWE-1021": dict(detector="security_headers", strength="PARTIAL", applicability="PASSIVE_DETECTABLE",
                     rationale="Absence of frame-restriction headers is observable; clickjacking itself is not verified."),
    "CWE-1004": dict(detector="cookie_session", strength="PARTIAL", applicability="PASSIVE_DETECTABLE",
                     rationale="Set-Cookie attributes observed in responses."),
    "CWE-614": dict(detector="cookie_session", strength="PARTIAL", applicability="PASSIVE_DETECTABLE",
                    rationale="Set-Cookie Secure attribute observed in responses."),
    "CWE-1275": dict(detector="cookie_session", strength="PARTIAL", applicability="PASSIVE_DETECTABLE",
                     rationale="Set-Cookie SameSite attribute observed in responses."),
    "CWE-307": dict(detector="rate_limit", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="Rate-limit observation on configured endpoints; no lockout guarantee is tested."),
    "CWE-613": dict(detector="session_expiration", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="Session expiration observed through configured requests only."),
    "CWE-384": dict(detector="session_fixation", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="Session identifier change after login checked for one flow."),
    "CWE-1333": dict(detector="redos", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                     rationale="ReDoS class registered; timing tests are bounded by the safety profile."),
    "CWE-362": dict(detector="race_condition", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="Race condition class registered; concurrency testing is restricted."),
    "CWE-1385": dict(detector="cswsh", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                     rationale="Cross-site WebSocket hijacking class registered."),
    "CWE-208": dict(detector="timing_leakage", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="Timing leakage class registered; statistical evidence is required."),
    "CWE-338": dict(detector="weak_randomness", strength="PARTIAL", applicability="SOURCE_CODE_ANALYSIS",
                    rationale="Weak PRNG use is primarily a source-code property; black-box analysis is limited."),
    "CWE-93": dict(detector="crlf_injection", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                   rationale="CRLF injection class registered."),
    "CWE-117": dict(detector="log_injection", strength="PARTIAL", applicability="BLACK_BOX_DETECTABLE",
                    rationale="Log injection class registered; log output is observable only when configured."),
}

UNREVIEWED_DEFAULT = "MANUAL_REVIEW"
UNREVIEWED_BASIS = "unreviewed-default"


def applicability_for(cwe_id: str) -> Tuple[str, str]:
    curated = CURATED_DETECTORS.get(cwe_id)
    if curated:
        return curated["applicability"], f"curated:{curated['detector']}"
    return UNREVIEWED_DEFAULT, UNREVIEWED_BASIS
