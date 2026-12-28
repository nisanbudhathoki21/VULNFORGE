# VULNFORGE coverage matrix

Generated from `vulnforge/engine/coverage_roadmap.py` and `vulnforge/engine/vulnerability_registry.py`.
Do not edit by hand: `vulnforge/tests/test_coverage_registry.py` fails if this file drifts.

## Status definitions

| Status | Meaning |
|---|---|
| IMPLEMENTED | Working detector and verifier with tests. None yet. |
| PARTIALLY_IMPLEMENTED | A real detector or verifier covers a narrow case only. |
| PASSIVE_ONLY | Deterministic checks over already-captured traffic. Observations, never verified vulnerabilities. |
| MANUAL_VERIFICATION_REQUIRED | Surface or name heuristics only; a human must verify. |
| PLANNED | A safe method is identified but not built. Produces no findings. |
| NOT_IMPLEMENTED | Not built, and excluded by the safety policy or the web-assessment boundary. |

## Summary (registry rows)

| Status | Rows |
|---|---:|
| IMPLEMENTED | 0 |
| PARTIALLY_IMPLEMENTED | 9 |
| PASSIVE_ONLY | 25 |
| MANUAL_VERIFICATION_REQUIRED | 50 |
| PLANNED | 23 |
| NOT_IMPLEMENTED | 16 |

Total registry rows: 123. Roadmap items: 121. Roadmap items mapped to existing rows: 46.

## Roadmap coverage

| Family | Item | Status | Mapped registry class | Note |
|---|---|---|---|---|
| injection | SQL injection (error, union, boolean, time, second-order, OOB indicators) | PARTIALLY_IMPLEMENTED | `sqli` | Error-signature observation only; other techniques are not implemented. |
| injection | NoSQL injection | PASSIVE_ONLY | `nosqli` | Passive error-signature and parameter-name observation. |
| injection | OS command injection | PASSIVE_ONLY | `command_injection` | Passive error-signature observation only. |
| injection | Code injection | PLANNED | (new row) | Safe arithmetic canary in a controlled test; not built. |
| injection | Server-side template injection | PASSIVE_ONLY | `template_injection` | Passive template-error observation; arithmetic canary planned. |
| injection | Expression language / OGNL injection | PLANNED | (new row) | Arithmetic canary with negative control planned. |
| injection | LDAP injection | PLANNED | (new row) | Metacharacter probe with paired benign control planned. |
| injection | XPath injection | PLANNED | (new row) | Paired boolean-style probe planned. |
| injection | XML and XQuery injection | PLANNED | (new row) | Malformed-XML differential planned. |
| injection | CRLF injection | PLANNED | (new row) | Harmless canary header in a controlled test planned. |
| injection | HTTP header injection | PLANNED | (new row) | Canary header reflection check planned. |
| injection | Host header injection | PLANNED | (new row) | Host reflection check with negative control planned; no callbacks. |
| injection | Log injection | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires access to application logs. |
| injection | Email header injection | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires observing outbound mail. |
| injection | CSV / formula injection | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires inspecting exported files. |
| injection | GraphQL injection | PLANNED | (new row) | Read-only argument probes planned. |
| injection | ORM injection | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires application-specific query semantics. |
| injection | SSI injection | PLANNED | (new row) | Harmless directive canary planned. |
| injection | XSLT injection | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires observed XSLT processing. |
| injection | CSS injection | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires rendering context review. |
| injection | Prompt injection indicators (web-integrated AI) | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires an identified AI feature and manual review. |
| injection | Out-of-band callback confirmation | NOT_IMPLEMENTED | (new row) | Requires external callbacks, which the safety policy prohibits. |
| access_control | IDOR | PARTIALLY_IMPLEMENTED | `bola` | Covered by configured two-identity BOLA comparison only. |
| access_control | BOPLA (object property-level authorization) | PLANNED | (new row) | Two-identity field-level response comparison planned. |
| access_control | BFLA | MANUAL_VERIFICATION_REQUIRED | `bfla` | Surface inventory only. |
| access_control | Mass assignment | MANUAL_VERIFICATION_REQUIRED | `mass_assignment` | Surface inventory only. |
| access_control | Horizontal privilege escalation | PARTIALLY_IMPLEMENTED | `bola` | Configured two-identity comparison only. |
| access_control | Vertical privilege escalation | MANUAL_VERIFICATION_REQUIRED | `privilege_escalation` | Surface inventory only. |
| access_control | Forced browsing | PLANNED | (new row) | Read-only GET probes of observed privileged paths planned. |
| access_control | Directory traversal | PARTIALLY_IMPLEMENTED | `path_traversal` | Passive file-content signature observation. |
| access_control | Local file inclusion | PARTIALLY_IMPLEMENTED | `path_traversal` | Passive file-content signature observation. |
| access_control | Remote file inclusion | NOT_IMPLEMENTED | (new row) | Requires an attacker-controlled remote resource; excluded. |
| access_control | Multi-tenant isolation failures | MANUAL_VERIFICATION_REQUIRED | `cross_tenant_access` | Surface inventory only. |
| access_control | HTTP parameter pollution | PLANNED | (new row) | Duplicate-parameter differential GET planned. |
| client_side | Reflected XSS | PARTIALLY_IMPLEMENTED | `xss` | Inert canary plus markup probe on observed search parameters: LIKELY at most. No script is sent; no browser execution. |
| client_side | Cross-site scripting (reflection heuristic) | PARTIALLY_IMPLEMENTED | `xss` | Inert reflection check (bounded, GET only). Passive reflection observation also contributes. |
| client_side | Stored XSS | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires a state-changing write and later render; manual. |
| client_side | DOM-based XSS | PASSIVE_ONLY | `dom_xss` | Passive static sink-pattern observation. |
| client_side | Cross-site request forgery | PASSIVE_ONLY | `csrf` | Passive form token inspection. |
| client_side | Cross-site WebSocket hijacking | PLANNED | (new row) | Handshake with a foreign Origin, read-only, planned. |
| client_side | Clickjacking | PASSIVE_ONLY | `security_headers` | X-Frame-Options presence only; frame-ancestors evaluation and framing tests not implemented. |
| client_side | CORS misconfiguration | PARTIALLY_IMPLEMENTED | `cors` | Observation only; cannot confirm. |
| client_side | postMessage origin validation | PLANNED | (new row) | Static listener analysis planned. |
| client_side | DOM clobbering | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires rendering and gadget review. |
| client_side | Open redirect | PARTIALLY_IMPLEMENTED | `open_redirect` | Paired external-marker and same-origin control. |
| client_side | Prototype pollution | PLANNED | (new row) | Static JavaScript merge-sink review planned. |
| client_side | Dangling markup | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires rendering context review. |
| client_side | XSSI | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires cross-origin script-inclusion review. |
| client_side | XS-Leaks | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires browser timing review. |
| client_side | Service worker security | PLANNED | (new row) | Passive registration and importScripts review planned. |
| client_side | Browser cache and storage exposure | PLANNED | (new row) | Passive Cache-Control review of sensitive responses planned. |
| server_side | Server-side request forgery | MANUAL_VERIFICATION_REQUIRED | `ssrf` | Parameter-name surface inventory only. |
| server_side | Blind SSRF | NOT_IMPLEMENTED | (new row) | Requires out-of-band callbacks; excluded. |
| server_side | XML external entity injection | PASSIVE_ONLY | `xxe` | Passive XML parser-error observation. |
| server_side | Insecure deserialization | PASSIVE_ONLY | `deserialization` | Passive serialized-value pattern observation. |
| server_side | HTTP request smuggling | NOT_IMPLEMENTED | (new row) | Desync probing is disruptive; passive indicators are planned, not built. |
| server_side | Web cache poisoning | NOT_IMPLEMENTED | (new row) | Would write to shared caches that affect other users; excluded. |
| server_side | Web cache deception | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires authenticated cache-key review. |
| server_side | DNS rebinding | NOT_IMPLEMENTED | (new row) | Requires DNS control and callbacks; excluded. |
| server_side | Type juggling | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires known comparison semantics. |
| server_side | Format string vulnerabilities | NOT_IMPLEMENTED | (new row) | Not reachable through a safe web probe. |
| server_side | Unsafe file uploads | MANUAL_VERIFICATION_REQUIRED | `file_upload` | Upload surface inventory only. |
| server_side | Zip slip | NOT_IMPLEMENTED | (new row) | Requires writing crafted archives to the server; excluded. |
| server_side | Symlink issues | NOT_IMPLEMENTED | (new row) | Requires server filesystem access; out of web scope. |
| server_side | ReDoS | NOT_IMPLEMENTED | (new row) | Requires denial-of-service payloads; excluded. |
| server_side | XML entity expansion | NOT_IMPLEMENTED | (new row) | Requires resource-exhaustion payloads; excluded. |
| server_side | PDF renderer security issues | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires controlled document rendering review. |
| server_side | Headless browser SSRF | NOT_IMPLEMENTED | (new row) | Requires callbacks or browser-side network probing; excluded. |
| authentication | Authentication bypass | PARTIALLY_IMPLEMENTED | `authentication_bypass` | Surface observation only; no bypass attempts. |
| authentication | Account takeover risk indicators | MANUAL_VERIFICATION_REQUIRED | `account_takeover` | Path-name surface only. |
| authentication | Weak authentication controls | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires credential-policy review with the researcher. |
| authentication | Rate limiting weaknesses | PASSIVE_ONLY | `rate_limit` | Passive header and status observation. |
| authentication | MFA implementation weaknesses | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires an authenticated MFA flow. |
| authentication | Password reset weaknesses | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires controlled reset flow with researcher mailbox. |
| authentication | Session fixation | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires two sessions and login observation. |
| authentication | Session expiration problems | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires timed authenticated sessions. |
| authentication | JWT misconfiguration | MANUAL_VERIFICATION_REQUIRED | `jwt_oauth` | Parameter and cookie-name surface only. |
| authentication | OAuth security issues | MANUAL_VERIFICATION_REQUIRED | `jwt_oauth` | Parameter-name surface only. |
| authentication | SAML security issues | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires SAML response analysis with researcher-supplied assertions. |
| authentication | WebAuthn / passkey implementation issues | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires ceremony review with a real authenticator. |
| cryptography | TLS configuration weaknesses | PLANNED | (new row) | Read-only handshake inspection planned. |
| cryptography | Insecure cookie transport | PASSIVE_ONLY | `cookie_session` | Passive Secure-attribute review. |
| cryptography | Exposed secrets | PASSIVE_ONLY | `sensitive_data_exposure` | Passive pattern observation in client-side assets; values redacted. |
| cryptography | Weak randomness | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires token sampling and statistical review. |
| cryptography | Nonce reuse indicators | NOT_IMPLEMENTED | (new row) | Requires ciphertext analysis beyond web-scope probing. |
| cryptography | Padding oracle indicators | NOT_IMPLEMENTED | (new row) | Requires large numbers of crafted requests; excluded. |
| cryptography | Timing leakage indicators | NOT_IMPLEMENTED | (new row) | Not reliable over the network without statistical infrastructure. |
| cryptography | Insecure cryptographic configuration | PLANNED | (new row) | Shares the planned TLS inspection. |
| business_logic | Race conditions | MANUAL_VERIFICATION_REQUIRED | `race_condition` | Path-name observation for manual review. |
| business_logic | Payment logic flaws | MANUAL_VERIFICATION_REQUIRED | (new row) | No real payments; requires a designated test environment. |
| business_logic | Price manipulation | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires a designated test environment. |
| business_logic | Coupon abuse | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires a designated test environment. |
| business_logic | Workflow bypass | MANUAL_VERIFICATION_REQUIRED | (new row) | Read-only workflow observations exist; verdicts need a human. |
| business_logic | Quota and limit bypass | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires a designated test environment. |
| business_logic | Inventory manipulation | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires a designated test environment. |
| business_logic | Duplicate transaction risks | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires a designated test environment. |
| api | REST API security | PASSIVE_ONLY | `api_inconsistency` | Passive content-type and status consistency only. |
| api | GraphQL security | PLANNED | (new row) | Read-only introspection and batching checks planned. |
| api | WebSocket security | PASSIVE_ONLY | `websocket_authorization` | Passive stream observation only. |
| api | gRPC security | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires a gRPC client and schema. |
| api | Webhook security | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires an observed webhook registration. |
| api | API authentication weaknesses | MANUAL_VERIFICATION_REQUIRED | `api_authorization` | Unauthenticated-response observation only. |
| api | API authorization weaknesses | MANUAL_VERIFICATION_REQUIRED | `api_authorization` | Surface observation only. |
| api | Excessive data exposure | PASSIVE_ONLY | `sensitive_data_exposure` | Passive pattern observation only. |
| api | Improper input validation | PARTIALLY_IMPLEMENTED | `improper_input_validation` | JSON type-confusion methodology on numeric fields only (explicit consent for state-changing methods). Schema-aware negative testing is not implemented. |
| api | API rate limiting | PASSIVE_ONLY | `rate_limit` | Passive header and status observation. |
| api | API schema and documentation exposure | PASSIVE_ONLY | `public_documentation` | Passive documentation-path observation. |
| information_disclosure | Exposed backup files | PLANNED | (new row) | Read-only GET probes with negative control planned. |
| information_disclosure | Exposed configuration files | PARTIALLY_IMPLEMENTED | `configuration` | Passive observation only; probes planned. |
| information_disclosure | Exposed source maps | PASSIVE_ONLY | `information_disclosure` | sourceMappingURL references are extracted from analyzed JavaScript; map bodies are not fetched. |
| information_disclosure | Exposed admin interfaces | PLANNED | (new row) | Read-only GET probes of known admin paths planned. |
| information_disclosure | Debug endpoints | PASSIVE_ONLY | `debug_exposure` | Passive banner observation. |
| information_disclosure | Stack traces | PASSIVE_ONLY | `information_disclosure` | Passive signature observation. |
| information_disclosure | Sensitive error messages | PASSIVE_ONLY | `error_disclosure` | Passive signature observation. |
| information_disclosure | Directory listings | PASSIVE_ONLY | `information_disclosure` | Passive signature observation. |
| information_disclosure | Security header issues | PASSIVE_ONLY | `security_headers` | Passive header presence observation. |
| information_disclosure | DNS and subdomain exposure | MANUAL_VERIFICATION_REQUIRED | (new row) | Subdomain enumeration is outside single-target scope. |
| information_disclosure | Cloud configuration exposure | MANUAL_VERIFICATION_REQUIRED | (new row) | Third-party cloud assets are outside target scope. |
| information_disclosure | Exposed database services | NOT_IMPLEMENTED | (new row) | Port scanning is outside the web-assessment boundary. |
| information_disclosure | Container and deployment misconfiguration | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires infrastructure access or an authorized host inventory. |
| information_disclosure | Dependency and supply chain risk indicators | MANUAL_VERIFICATION_REQUIRED | (new row) | Requires a versioned advisory database; not bundled. |

## Core registry classes

| Class | Status | Supported | Confirmable | Note |
|---|---|---|---|---|
| `authentication_bypass` | PARTIALLY_IMPLEMENTED | yes | yes |  |
| `authorization_bypass` | MANUAL_VERIFICATION_REQUIRED | no | no | Surface or name heuristic only; automated detection is not implemented and manual verification is required. |
| `privilege_escalation` | MANUAL_VERIFICATION_REQUIRED | no | no | Surface or name heuristic only; automated detection is not implemented and manual verification is required. |
| `cross_tenant_access` | MANUAL_VERIFICATION_REQUIRED | no | no | Surface or name heuristic only; automated detection is not implemented and manual verification is required. |
| `bola` | PARTIALLY_IMPLEMENTED | yes | yes | Configured two-identity, read-only object comparison; the only automated verifier for object authorization. |
| `bfla` | MANUAL_VERIFICATION_REQUIRED | no | no | Surface or name heuristic only; automated detection is not implemented and manual verification is required. |
| `account_takeover` | MANUAL_VERIFICATION_REQUIRED | no | no | Surface or name heuristic only; automated detection is not implemented and manual verification is required. |
| `ssrf` | MANUAL_VERIFICATION_REQUIRED | no | no | Surface or name heuristic only; automated detection is not implemented and manual verification is required. |
| `command_injection` | PASSIVE_ONLY | yes | no |  |
| `critical_file_access` | MANUAL_VERIFICATION_REQUIRED | no | no | Surface or name heuristic only; automated detection is not implemented and manual verification is required. |
| `deserialization` | PASSIVE_ONLY | yes | no |  |
| `critical_business_logic` | MANUAL_VERIFICATION_REQUIRED | no | no | Surface or name heuristic only; automated detection is not implemented and manual verification is required. |
| `critical_upload_execution` | MANUAL_VERIFICATION_REQUIRED | no | no | Surface or name heuristic only; automated detection is not implemented and manual verification is required. |
| `api_authorization` | MANUAL_VERIFICATION_REQUIRED | no | no | Surface or name heuristic only; automated detection is not implemented and manual verification is required. |
| `sqli` | PARTIALLY_IMPLEMENTED | yes | no | SQL error-signature observation on bounded GETs; no boolean, time, union, or second-order technique. |
| `improper_input_validation` | PARTIALLY_IMPLEMENTED | yes | no | JSON type-confusion methodology only: a numeric JSON field receives an array or object, with a same-type control and a repeat probe. Baseline stability is measured when stability_samples is above 1 (explicit opt-in for state-changing fields). Response differences are recorded descriptively and never decide a result. A 5xx is an unhandled-input signal; it never confirms a vulnerability. State-changing fields need explicit consent. |
| `nosqli` | PASSIVE_ONLY | yes | no |  |
| `xss` | PARTIALLY_IMPLEMENTED | yes | no |  |
| `path_traversal` | PARTIALLY_IMPLEMENTED | yes | yes |  |
| `file_upload` | MANUAL_VERIFICATION_REQUIRED | no | no | Surface or name heuristic only; automated detection is not implemented and manual verification is required. |
| `xxe` | PASSIVE_ONLY | yes | no |  |
| `template_injection` | PASSIVE_ONLY | yes | no |  |
| `csrf` | PASSIVE_ONLY | yes | no |  |
| `cors` | PARTIALLY_IMPLEMENTED | yes | no | Origin reflection with credentials is observed on bounded probes; cannot confirm impact. |
| `jwt_oauth` | MANUAL_VERIFICATION_REQUIRED | no | no | Surface or name heuristic only; automated detection is not implemented and manual verification is required. |
| `websocket_authorization` | PASSIVE_ONLY | yes | no |  |
| `mass_assignment` | MANUAL_VERIFICATION_REQUIRED | no | no | Surface or name heuristic only; automated detection is not implemented and manual verification is required. |
| `sensitive_data_exposure` | PASSIVE_ONLY | yes | no |  |
| `race_condition` | MANUAL_VERIFICATION_REQUIRED | no | no | Surface or name heuristic only; automated detection is not implemented and manual verification is required. |
| `open_redirect` | PARTIALLY_IMPLEMENTED | yes | yes | Paired external-marker and same-origin control; redirects not followed. |
| `dom_xss` | PASSIVE_ONLY | yes | no |  |
| `cookie_session` | PASSIVE_ONLY | yes | no |  |
| `rate_limit` | PASSIVE_ONLY | yes | no |  |
| `api_inconsistency` | PASSIVE_ONLY | yes | no |  |
| `method_inconsistency` | PASSIVE_ONLY | yes | no |  |
| `information_disclosure` | PASSIVE_ONLY | yes | no |  |
| `debug_exposure` | PASSIVE_ONLY | yes | no |  |
| `error_disclosure` | PASSIVE_ONLY | yes | no |  |
| `security_headers` | PASSIVE_ONLY | yes | no |  |
| `configuration` | PARTIALLY_IMPLEMENTED | yes | yes |  |
| `websocket_sse` | PASSIVE_ONLY | yes | no |  |
| `version_disclosure` | PASSIVE_ONLY | yes | no |  |
| `technology_disclosure` | PASSIVE_ONLY | yes | no |  |
| `metadata_disclosure` | PASSIVE_ONLY | yes | no |  |
| `minor_cookie` | PASSIVE_ONLY | yes | no |  |
| `minor_header` | PASSIVE_ONLY | yes | no |  |
| `public_documentation` | PASSIVE_ONLY | yes | no |  |
| `non_sensitive_configuration` | PASSIVE_ONLY | yes | no |  |
