"""Complete Phase 2 vulnerability roadmap with honest implementation status (Batch 2).

Every item the Phase 2 specification lists appears here exactly once.

* ``mapped_to`` non-empty: the item is covered by an existing registry class.
  The item inherits that class's implementation status. Nothing new is claimed.
* ``mapped_to`` empty: the item has no registry class yet. Its ``status`` is
  declared here and it becomes a registry row with that status.

Status vocabulary (``IMPLEMENTATION_STATUSES`` in ``vulnerability_registry``):
    IMPLEMENTED                  working detector plus verifier, with tests
    PARTIALLY_IMPLEMENTED        real detector covering a narrow case only
    PASSIVE_ONLY                 detection from already-captured traffic only
    MANUAL_VERIFICATION_REQUIRED surface inventory or heuristics; a human must verify
    PLANNED                      safe method identified; not built yet
    NOT_IMPLEMENTED              not built, and excluded by the safety policy or
                                 out of the web-assessment boundary

Entries marked PLANNED or NOT_IMPLEMENTED never produce findings.
"""
from __future__ import annotations

from typing import Dict, List, NamedTuple

PLANNED = "PLANNED"
MANUAL = "MANUAL_VERIFICATION_REQUIRED"
NOT_IMPL = "NOT_IMPLEMENTED"


class RoadmapItem(NamedTuple):
    item_id: str
    name: str
    family: str
    mapped_to: str          # existing registry class id, or ""
    status: str             # used only when mapped_to is empty
    note: str


_I = RoadmapItem

ROADMAP: List[RoadmapItem] = [
    # A. Injection
    _I("sqli", "SQL injection (error, union, boolean, time, second-order, OOB indicators)", "injection", "sqli", "", "Error-signature observation only; other techniques are not implemented."),
    _I("nosqli", "NoSQL injection", "injection", "nosqli", "", "Passive error-signature and parameter-name observation."),
    _I("os_command_injection", "OS command injection", "injection", "command_injection", "", "Passive error-signature observation only."),
    _I("code_injection", "Code injection", "injection", "", PLANNED, "Safe arithmetic canary in a controlled test; not built."),
    _I("ssti", "Server-side template injection", "injection", "template_injection", "", "Passive template-error observation; arithmetic canary planned."),
    _I("expression_language_injection", "Expression language / OGNL injection", "injection", "", PLANNED, "Arithmetic canary with negative control planned."),
    _I("ldap_injection", "LDAP injection", "injection", "", PLANNED, "Metacharacter probe with paired benign control planned."),
    _I("xpath_injection", "XPath injection", "injection", "", PLANNED, "Paired boolean-style probe planned."),
    _I("xml_xquery_injection", "XML and XQuery injection", "injection", "", PLANNED, "Malformed-XML differential planned."),
    _I("crlf_injection", "CRLF injection", "injection", "", PLANNED, "Harmless canary header in a controlled test planned."),
    _I("http_header_injection", "HTTP header injection", "injection", "", PLANNED, "Canary header reflection check planned."),
    _I("host_header_injection", "Host header injection", "injection", "", PLANNED, "Host reflection check with negative control planned; no callbacks."),
    _I("log_injection", "Log injection", "injection", "", MANUAL, "Requires access to application logs."),
    _I("email_header_injection", "Email header injection", "injection", "", MANUAL, "Requires observing outbound mail."),
    _I("csv_formula_injection", "CSV / formula injection", "injection", "", MANUAL, "Requires inspecting exported files."),
    _I("graphql_injection", "GraphQL injection", "injection", "", PLANNED, "Read-only argument probes planned."),
    _I("orm_injection", "ORM injection", "injection", "", MANUAL, "Requires application-specific query semantics."),
    _I("ssi_injection", "SSI injection", "injection", "", PLANNED, "Harmless directive canary planned."),
    _I("xslt_injection", "XSLT injection", "injection", "", MANUAL, "Requires observed XSLT processing."),
    _I("css_injection", "CSS injection", "injection", "", MANUAL, "Requires rendering context review."),
    _I("prompt_injection_indicators", "Prompt injection indicators (web-integrated AI)", "injection", "", MANUAL, "Requires an identified AI feature and manual review."),
    _I("out_of_band_callbacks", "Out-of-band callback confirmation", "injection", "", NOT_IMPL, "Requires external callbacks, which the safety policy prohibits."),

    # B. Access control
    _I("idor", "IDOR", "access_control", "bola", "", "Covered by configured two-identity BOLA comparison only."),
    _I("bopla", "BOPLA (object property-level authorization)", "access_control", "", PLANNED, "Two-identity field-level response comparison planned."),
    _I("bfla", "BFLA", "access_control", "bfla", "", "Surface inventory only."),
    _I("mass_assignment", "Mass assignment", "access_control", "mass_assignment", "", "Surface inventory only."),
    _I("horizontal_privilege_escalation", "Horizontal privilege escalation", "access_control", "bola", "", "Configured two-identity comparison only."),
    _I("vertical_privilege_escalation", "Vertical privilege escalation", "access_control", "privilege_escalation", "", "Surface inventory only."),
    _I("forced_browsing", "Forced browsing", "access_control", "", PLANNED, "Read-only GET probes of observed privileged paths planned."),
    _I("directory_traversal", "Directory traversal", "access_control", "path_traversal", "", "Passive file-content signature observation."),
    _I("local_file_inclusion", "Local file inclusion", "access_control", "path_traversal", "", "Passive file-content signature observation."),
    _I("remote_file_inclusion", "Remote file inclusion", "access_control", "", NOT_IMPL, "Requires an attacker-controlled remote resource; excluded."),
    _I("multi_tenant_isolation", "Multi-tenant isolation failures", "access_control", "cross_tenant_access", "", "Surface inventory only."),
    _I("http_parameter_pollution", "HTTP parameter pollution", "access_control", "", PLANNED, "Duplicate-parameter differential GET planned."),

    # C. Client-side
    _I("reflected_xss", "Reflected XSS", "client_side", "xss", "", "Inert canary plus markup probe on observed search parameters: LIKELY at most. No script is sent; no browser execution."),
    _I("xss", "Cross-site scripting (reflection heuristic)", "client_side", "xss", "", "Inert reflection check (bounded, GET only). Passive reflection observation also contributes."),
    _I("stored_xss", "Stored XSS", "client_side", "", MANUAL, "Requires a state-changing write and later render; manual."),
    _I("dom_xss", "DOM-based XSS", "client_side", "dom_xss", "", "Passive static sink-pattern observation."),
    _I("csrf", "Cross-site request forgery", "client_side", "csrf", "", "Passive form token inspection."),
    _I("cswsh", "Cross-site WebSocket hijacking", "client_side", "", PLANNED, "Handshake with a foreign Origin, read-only, planned."),
    _I("clickjacking", "Clickjacking", "client_side", "security_headers", "", "X-Frame-Options presence only; frame-ancestors evaluation and framing tests not implemented."),
    _I("cors", "CORS misconfiguration", "client_side", "cors", "", "Observation only; cannot confirm."),
    _I("postmessage_origin_validation", "postMessage origin validation", "client_side", "", PLANNED, "Static listener analysis planned."),
    _I("dom_clobbering", "DOM clobbering", "client_side", "", MANUAL, "Requires rendering and gadget review."),
    _I("open_redirect", "Open redirect", "client_side", "open_redirect", "", "Paired external-marker and same-origin control."),
    _I("prototype_pollution", "Prototype pollution", "client_side", "", PLANNED, "Static JavaScript merge-sink review planned."),
    _I("dangling_markup", "Dangling markup", "client_side", "", MANUAL, "Requires rendering context review."),
    _I("xssi", "XSSI", "client_side", "", MANUAL, "Requires cross-origin script-inclusion review."),
    _I("xs_leaks", "XS-Leaks", "client_side", "", MANUAL, "Requires browser timing review."),
    _I("service_worker_security", "Service worker security", "client_side", "", PLANNED, "Passive registration and importScripts review planned."),
    _I("browser_cache_storage_exposure", "Browser cache and storage exposure", "client_side", "", PLANNED, "Passive Cache-Control review of sensitive responses planned."),

    # D. Server-side
    _I("ssrf", "Server-side request forgery", "server_side", "ssrf", "", "Parameter-name surface inventory only."),
    _I("blind_ssrf", "Blind SSRF", "server_side", "", NOT_IMPL, "Requires out-of-band callbacks; excluded."),
    _I("xxe", "XML external entity injection", "server_side", "xxe", "", "Passive XML parser-error observation."),
    _I("insecure_deserialization", "Insecure deserialization", "server_side", "deserialization", "", "Passive serialized-value pattern observation."),
    _I("http_request_smuggling", "HTTP request smuggling", "server_side", "", NOT_IMPL, "Desync probing is disruptive; passive indicators are planned, not built."),
    _I("web_cache_poisoning", "Web cache poisoning", "server_side", "", NOT_IMPL, "Would write to shared caches that affect other users; excluded."),
    _I("web_cache_deception", "Web cache deception", "server_side", "", MANUAL, "Requires authenticated cache-key review."),
    _I("dns_rebinding", "DNS rebinding", "server_side", "", NOT_IMPL, "Requires DNS control and callbacks; excluded."),
    _I("type_juggling", "Type juggling", "server_side", "", MANUAL, "Requires known comparison semantics."),
    _I("format_string", "Format string vulnerabilities", "server_side", "", NOT_IMPL, "Not reachable through a safe web probe."),
    _I("unsafe_file_upload", "Unsafe file uploads", "server_side", "file_upload", "", "Upload surface inventory only."),
    _I("zip_slip", "Zip slip", "server_side", "", NOT_IMPL, "Requires writing crafted archives to the server; excluded."),
    _I("symlink_issues", "Symlink issues", "server_side", "", NOT_IMPL, "Requires server filesystem access; out of web scope."),
    _I("redos", "ReDoS", "server_side", "", NOT_IMPL, "Requires denial-of-service payloads; excluded."),
    _I("xml_entity_expansion", "XML entity expansion", "server_side", "", NOT_IMPL, "Requires resource-exhaustion payloads; excluded."),
    _I("pdf_renderer_security", "PDF renderer security issues", "server_side", "", MANUAL, "Requires controlled document rendering review."),
    _I("headless_browser_ssrf", "Headless browser SSRF", "server_side", "", NOT_IMPL, "Requires callbacks or browser-side network probing; excluded."),

    # E. Authentication and session
    _I("authentication_bypass", "Authentication bypass", "authentication", "authentication_bypass", "", "Surface observation only; no bypass attempts."),
    _I("account_takeover", "Account takeover risk indicators", "authentication", "account_takeover", "", "Path-name surface only."),
    _I("weak_authentication_controls", "Weak authentication controls", "authentication", "", MANUAL, "Requires credential-policy review with the researcher."),
    _I("rate_limiting_weakness", "Rate limiting weaknesses", "authentication", "rate_limit", "", "Passive header and status observation."),
    _I("mfa_weakness", "MFA implementation weaknesses", "authentication", "", MANUAL, "Requires an authenticated MFA flow."),
    _I("password_reset_weakness", "Password reset weaknesses", "authentication", "", MANUAL, "Requires controlled reset flow with researcher mailbox."),
    _I("session_fixation", "Session fixation", "authentication", "", MANUAL, "Requires two sessions and login observation."),
    _I("session_expiration", "Session expiration problems", "authentication", "", MANUAL, "Requires timed authenticated sessions."),
    _I("jwt_misconfiguration", "JWT misconfiguration", "authentication", "jwt_oauth", "", "Parameter and cookie-name surface only."),
    _I("oauth_security", "OAuth security issues", "authentication", "jwt_oauth", "", "Parameter-name surface only."),
    _I("saml_security", "SAML security issues", "authentication", "", MANUAL, "Requires SAML response analysis with researcher-supplied assertions."),
    _I("webauthn_passkey", "WebAuthn / passkey implementation issues", "authentication", "", MANUAL, "Requires ceremony review with a real authenticator."),

    # F. Cryptographic
    _I("tls_configuration", "TLS configuration weaknesses", "cryptography", "", PLANNED, "Read-only handshake inspection planned."),
    _I("insecure_cookie_transport", "Insecure cookie transport", "cryptography", "cookie_session", "", "Passive Secure-attribute review."),
    _I("exposed_secrets", "Exposed secrets", "cryptography", "sensitive_data_exposure", "", "Passive pattern observation in client-side assets; values redacted."),
    _I("weak_randomness", "Weak randomness", "cryptography", "", MANUAL, "Requires token sampling and statistical review."),
    _I("nonce_reuse", "Nonce reuse indicators", "cryptography", "", NOT_IMPL, "Requires ciphertext analysis beyond web-scope probing."),
    _I("padding_oracle", "Padding oracle indicators", "cryptography", "", NOT_IMPL, "Requires large numbers of crafted requests; excluded."),
    _I("timing_leakage", "Timing leakage indicators", "cryptography", "", NOT_IMPL, "Not reliable over the network without statistical infrastructure."),
    _I("insecure_crypto_configuration", "Insecure cryptographic configuration", "cryptography", "", PLANNED, "Shares the planned TLS inspection."),

    # G. Business logic (state-changing verification requires explicit human-approved workflows)
    _I("race_conditions", "Race conditions", "business_logic", "race_condition", "", "Path-name observation for manual review."),
    _I("payment_logic_flaws", "Payment logic flaws", "business_logic", "", MANUAL, "No real payments; requires a designated test environment."),
    _I("price_manipulation", "Price manipulation", "business_logic", "", MANUAL, "Requires a designated test environment."),
    _I("coupon_abuse", "Coupon abuse", "business_logic", "", MANUAL, "Requires a designated test environment."),
    _I("workflow_bypass", "Workflow bypass", "business_logic", "", MANUAL, "Read-only workflow observations exist; verdicts need a human."),
    _I("quota_bypass", "Quota and limit bypass", "business_logic", "", MANUAL, "Requires a designated test environment."),
    _I("inventory_manipulation", "Inventory manipulation", "business_logic", "", MANUAL, "Requires a designated test environment."),
    _I("duplicate_transactions", "Duplicate transaction risks", "business_logic", "", MANUAL, "Requires a designated test environment."),

    # H. API
    _I("rest_api_security", "REST API security", "api", "api_inconsistency", "", "Passive content-type and status consistency only."),
    _I("graphql_security", "GraphQL security", "api", "", PLANNED, "Read-only introspection and batching checks planned."),
    _I("websocket_security", "WebSocket security", "api", "websocket_authorization", "", "Passive stream observation only."),
    _I("grpc_security", "gRPC security", "api", "", MANUAL, "Requires a gRPC client and schema."),
    _I("webhook_security", "Webhook security", "api", "", MANUAL, "Requires an observed webhook registration."),
    _I("api_authentication_weakness", "API authentication weaknesses", "api", "api_authorization", "", "Unauthenticated-response observation only."),
    _I("api_authorization_weakness", "API authorization weaknesses", "api", "api_authorization", "", "Surface observation only."),
    _I("excessive_data_exposure", "Excessive data exposure", "api", "sensitive_data_exposure", "", "Passive pattern observation only."),
    _I("improper_input_validation", "Improper input validation", "api", "improper_input_validation", "", "JSON type-confusion methodology on numeric fields only (explicit consent for state-changing methods). Schema-aware negative testing is not implemented."),
    _I("api_rate_limiting", "API rate limiting", "api", "rate_limit", "", "Passive header and status observation."),
    _I("api_schema_documentation_exposure", "API schema and documentation exposure", "api", "public_documentation", "", "Passive documentation-path observation."),

    # I. Information disclosure and infrastructure
    _I("backup_files", "Exposed backup files", "information_disclosure", "", PLANNED, "Read-only GET probes with negative control planned."),
    _I("configuration_files", "Exposed configuration files", "information_disclosure", "configuration", "", "Passive observation only; probes planned."),
    _I("source_maps", "Exposed source maps", "information_disclosure", "information_disclosure", "", "sourceMappingURL references are extracted from analyzed JavaScript; map bodies are not fetched."),
    _I("admin_interfaces", "Exposed admin interfaces", "information_disclosure", "", PLANNED, "Read-only GET probes of known admin paths planned."),
    _I("debug_endpoints", "Debug endpoints", "information_disclosure", "debug_exposure", "", "Passive banner observation."),
    _I("stack_traces", "Stack traces", "information_disclosure", "information_disclosure", "", "Passive signature observation."),
    _I("sensitive_error_messages", "Sensitive error messages", "information_disclosure", "error_disclosure", "", "Passive signature observation."),
    _I("directory_listings", "Directory listings", "information_disclosure", "information_disclosure", "", "Passive signature observation."),
    _I("security_headers", "Security header issues", "information_disclosure", "security_headers", "", "Passive header presence observation."),
    _I("dns_subdomain_exposure", "DNS and subdomain exposure", "information_disclosure", "", MANUAL, "Subdomain enumeration is outside single-target scope."),
    _I("cloud_configuration_exposure", "Cloud configuration exposure", "information_disclosure", "", MANUAL, "Third-party cloud assets are outside target scope."),
    _I("exposed_database_services", "Exposed database services", "information_disclosure", "", NOT_IMPL, "Port scanning is outside the web-assessment boundary."),
    _I("container_misconfiguration", "Container and deployment misconfiguration", "information_disclosure", "", MANUAL, "Requires infrastructure access or an authorized host inventory."),
    _I("supply_chain_risk_indicators", "Dependency and supply chain risk indicators", "information_disclosure", "", MANUAL, "Requires a versioned advisory database; not bundled."),
]


def roadmap_items() -> List[RoadmapItem]:
    return list(ROADMAP)


def validate_roadmap(known_registry_ids: set) -> List[str]:
    """Return consistency problems. An empty list means the roadmap is well formed."""
    problems: List[str] = []
    seen: Dict[str, int] = {}
    for item in ROADMAP:
        seen[item.item_id] = seen.get(item.item_id, 0) + 1
        if item.mapped_to and item.mapped_to not in known_registry_ids:
            problems.append(f"{item.item_id} maps to unknown class {item.mapped_to!r}")
        if not item.mapped_to and item.status not in (PLANNED, MANUAL, NOT_IMPL):
            problems.append(f"{item.item_id} is unmapped and has invalid status {item.status!r}")
        if not item.note.strip():
            problems.append(f"{item.item_id} has no note")
    for item_id, count in seen.items():
        if count > 1:
            problems.append(f"duplicate roadmap id {item_id!r}")
    return problems


def render_coverage_markdown() -> str:
    """Render docs/COVERAGE_MATRIX.md from the registry and roadmap (single source of truth)."""
    from .vulnerability_registry import VULNERABILITY_CLASSES, SUPPORTED_STATUSES
    from collections import Counter

    lines: List[str] = [
        "# VULNFORGE coverage matrix",
        "",
        "Generated from `vulnforge/engine/coverage_roadmap.py` and `vulnforge/engine/vulnerability_registry.py`.",
        "Do not edit by hand: `vulnforge/tests/test_coverage_registry.py` fails if this file drifts.",
        "",
        "## Status definitions",
        "",
        "| Status | Meaning |",
        "|---|---|",
        "| IMPLEMENTED | Working detector and verifier with tests. None yet. |",
        "| PARTIALLY_IMPLEMENTED | A real detector or verifier covers a narrow case only. |",
        "| PASSIVE_ONLY | Deterministic checks over already-captured traffic. Observations, never verified vulnerabilities. |",
        "| MANUAL_VERIFICATION_REQUIRED | Surface or name heuristics only; a human must verify. |",
        "| PLANNED | A safe method is identified but not built. Produces no findings. |",
        "| NOT_IMPLEMENTED | Not built, and excluded by the safety policy or the web-assessment boundary. |",
        "",
    ]
    counts = Counter(row["implementation_status"] for row in VULNERABILITY_CLASSES.values())
    lines += ["## Summary (registry rows)", "", "| Status | Rows |", "|---|---:|"]
    for status in ("IMPLEMENTED", "PARTIALLY_IMPLEMENTED", "PASSIVE_ONLY", "MANUAL_VERIFICATION_REQUIRED",
                   "PLANNED", "NOT_IMPLEMENTED"):
        lines.append(f"| {status} | {counts.get(status, 0)} |")
    lines += ["", f"Total registry rows: {len(VULNERABILITY_CLASSES)}. Roadmap items: {len(ROADMAP)}. "
                  f"Roadmap items mapped to existing rows: {sum(1 for i in ROADMAP if i.mapped_to)}.", ""]

    lines += ["## Roadmap coverage", "",
              "| Family | Item | Status | Mapped registry class | Note |",
              "|---|---|---|---|---|"]
    for item in ROADMAP:
        if item.mapped_to:
            status = VULNERABILITY_CLASSES[item.mapped_to]["implementation_status"]
            mapped = f"`{item.mapped_to}`"
        else:
            status = item.status
            mapped = "(new row)"
        lines.append(f"| {item.family} | {item.name} | {status} | {mapped} | {item.note} |")
    lines += ["", "## Core registry classes", "",
              "| Class | Status | Supported | Confirmable | Note |", "|---|---|---|---|---|"]
    for class_id, row in VULNERABILITY_CLASSES.items():
        if row["registry_source"] != "core":
            continue
        supported = "yes" if row["supported"] else "no"
        confirmable = "yes" if row["can_confirm"] else "no"
        lines.append(f"| `{class_id}` | {row['implementation_status']} | {supported} | {confirmable} | "
                     f"{row['implementation_note'] or row['unsupported_reason']} |")
    lines.append("")
    return "\n".join(lines)
