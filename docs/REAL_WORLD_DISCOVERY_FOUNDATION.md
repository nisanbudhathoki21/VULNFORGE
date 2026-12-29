> Historical note: this document describes the initial passive discovery increment. The current opt-in live browser and bounded local-source integrations are documented in `GOVERNED_SPA_DISCOVERY.md`.

# Real-world discovery foundation (increment 1)

## What this increment does

- Extracts literal API calls and route templates from JavaScript/TypeScript source or downloaded bundles.
- Imports previously captured HAR entries as passive runtime evidence.
- Restricts HAR route candidates to same-origin, read-only methods (GET, HEAD, OPTIONS).
- Produces conservative route hints for Django, Laravel, Spring, and ASP.NET source files.
- Marks candidates with provenance and confidence. Static strings and HAR traffic are not proof that a route is live or vulnerable.

## What it deliberately does not do

- It does not browse targets, execute application scripts, submit forms, or send HTTP requests.
- It does not infer that an identifier-looking path segment is an authorization flaw.
- It does not test BOLA by substituting arbitrary IDs. A later verifier must use two explicitly configured test principals, known test-owned objects, a governed Requester, and negative controls.
- It does not claim complete framework support. Django URL include resolution, Laravel route groups/prefixes, WordPress dynamic registration, Spring composed annotations, ASP.NET conventions, GraphQL schemas, and WebSockets require additional parsers and fixtures.

## Integration contract

The output is a route candidate with method, normalized path, source provenance, confidence, and optional explicit route parameter. The caller must pass every active request through the existing assessment authorization/scope/budget/rate-limit layer. A HAR is prior capture only; it is not a permission grant.

## Release gate

This increment is not production-ready. Before active use, integrate it with the reconciled request pipeline, test against a vulnerable and patched SPA benchmark, add authenticated route capture using a governed browser transport, validate evidence redaction end-to-end, and obtain written target authorization.
