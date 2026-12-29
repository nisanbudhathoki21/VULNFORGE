# Web/API evidence redaction

## What is redacted

Before Web/API evidence is written to disk, the current implementation redacts:

- values following sensitive JSON/key-value names such as access tokens, refresh tokens, API keys,
  client secrets, passwords, session identifiers, and CSRF tokens;
- bearer/basic authorization values, cookie and set-cookie headers;
- JWT-shaped values, common AWS access-key identifiers, and PEM private-key blocks;
- configured Requester authorization/cookie/API-key values in XSS evidence;
- active BOLA principal tokens in stored response excerpts.

XSS response bodies are analyzed in memory in their original form. The saved HTML body is a redacted
copy. Its `body_sha256` hashes the saved copy; `response_body_sha256` retains the hash of the original
response for integrity correlation without storing the original body. Request evidence retains the
original body hash only. BOLA stores a redacted excerpt and the original response hash.

## Limitations and operator requirements

This is pattern-based redaction, not a complete data-loss-prevention system. Opaque or application-
specific secrets that do not match recognized patterns or configured credentials may remain in
artifacts. Other evidence types and future modules must be tested before they are considered covered.
Treat assessment evidence as sensitive, restrict filesystem access, use synthetic accounts and canary
secrets during validation, and review exports before sharing them.

## Regression

`vulnforge/tests/test_webapi_evidence_redaction.py` tests common credential patterns, cookies and
authorization headers, explicit credential values, preservation of XSS proof markers, and hashes of
the redacted versus original response body. `test_tokens_never_appear_in_evidence` covers BOLA lab
principal tokens.

These tests do not establish production readiness. SPA discovery, broader framework coverage,
independent validation, performance/failure testing, and an authorized pilot remain open gates.
