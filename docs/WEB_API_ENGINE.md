# Web/API investigation engine

Status: working against local synthetic labs only. Not validated against any external target. Local lab
results are not real-world accuracy or readiness claims.

The engine has two specialists that share one investigation graph and one governed `Requester`:

- **BOLA / object-level authorization** (`vulnforge/webapi/engine.py`, `specialist.py`).
- **Reflected XSS** (`vulnforge/webapi/xss.py`, `xss_suite.py`, `html_context.py`, `browser.py`).

Reflected-XSS methodology, measured results, and the label-correction disclosure are in
[`docs/XSS_RESEARCH.md`](XSS_RESEARCH.md).

## BOLA: what it does (tested)

- Discovers routes from an OpenAPI document and lists those with an `{id}` parameter.
- Learns object ownership from bounded seed IDs, per principal.
- Tests a cross-principal (BOLA) hypothesis from a different principal's session.
- Verifies each candidate with a separate verifier: owner baseline, attacker request, a nonexistent-ID control, an unauthenticated control, and a replay. Classifies Confirmed / Rejected / Inconclusive.
- Follows up through two relationship types: same resource kind, and routes that reach the same shared helper in the source.
- Correlates each route with an AST-based source model (`vulnforge/webapi/source_intel.py`). It records a discrepancy when source and runtime disagree, and does not force a conclusion.
- Records negative results: refused hypotheses are kept as evidence.
- Runs through the governed `Requester` and the `lab` scope profile. Tokens are never written to evidence.
- Runs as a campaign objective through `CampaignDirector`. It needs a consumed human approval, and completion requires the independent verifier to re-check the stored evidence from disk.

## Reflected XSS: what it does (tested)

- Canary first: a unique nonce without markup characters. Reflections are located exactly and classified by output context (HTML body, attribute value, attribute name, JavaScript string, URL). Probe-derived reflections are not used as independent contexts.
- Candidate payloads for each context carry an inert marker. A candidate counts as executed only when the Chromium validator (`browser.py`) observes the marker. Plain text reflection is never executable XSS.
- Controls: an HTML-encoded markup control (if it executes, the validator is faulty and the result is Inconclusive) and a plain-text control.
- Policy: the response is replayed with its recorded headers, including Content-Security-Policy. A candidate blocked only by CSP is Mitigated, with a what-if run that ignores CSP.
- Replay of the winning candidate must reproduce before a finding is Confirmed; otherwise it is Probable.
- Classes: Confirmed, Mitigated, Probable, Inconclusive, Rejected. Reflection without executed markup cannot be Confirmed.
- Related endpoints: the shared graph records `same_parameter`, `same_endpoint`, and `shared_render_sink` edges. Each affected route is verified separately with its own `VF-XSS-NNNN.json` evidence and body hash.
- Root causes: instances are grouped by shared unsafe sink (for example `layout` or `renderPage`) and reported separately from the instances they affect.
- Source intelligence: Python AST (`source_intel.py`), Express-style JavaScript/TypeScript lexical analysis (`source_js.py`, with helper-parameter taint), and PHP lexical analysis (`source_php.py`, predictions only; PHP is not installed here).
- Run through the same governed `Requester`. A budget exhaustion or emergency stop ends the run as `aborted`: the route in progress is Inconclusive, no further routes are tested, and nothing is Confirmed.
- The verifier (`verify_summary`) re-checks every positive finding from disk and fails closed when an evidence path is missing.

## Discovery, assessment files, and real-environment controls

- XSS discovery uses the OpenAPI document when it exists. When it does not, `crawl.py` performs a bounded,
  GET-only HTML crawl (same-origin links, query parameters, form fields; forms are never submitted;
  state-changing path names are skipped). Crawl results are recorded in the summary as `discovery`.
- `assessment.py` validates one assessment file for the environment it names (`lab`, `unfamiliar-lab`,
  `authorized-staging`, `authorized-production`). It builds the only scope, profile, and Requester a run
  may use. See [`docs/REAL_WORLD_VALIDATION.md`](REAL_WORLD_VALIDATION.md).
- `scripts/run_assessment.py --config <file>` runs one assessment with isolated evidence and an audit trail.

## BOLA and XSS: not implemented (honest list)

- Only BOLA and reflected XSS are implemented. Discovery of client-rendered (JavaScript-generated) routes is not implemented; see the real-world validation report. SQLi, SSRF, JWT, business logic, stored XSS, DOM XSS, and other classes are not.
- Authentication flow mapping, session analysis, GraphQL, WebSocket, and JavaScript-assisted discovery are not implemented.
- BOLA object IDs come from bounded seed values, not enumeration of the target.
- Probable and Inconclusive paths are exercised by tests with deterministic doubles, not by a naturally occurring lab case in every run.
- Source analysis is lexical or AST-based, not a full type or call-graph analysis. Unsupported patterns (dynamic routing, template engines outside the analyzed set, HTML built across files) are reported as unsupported, not analyzed. Source flags are advisory; the runtime decides the class.
- PHP source analysis has no runtime measurement in this environment (PHP is not installed).
- The XSS ground truth was written by the same author as the labs. Measured precision and recall are agreement with those labels only.
- The approval is per objective, not per request. Within an approved objective, requests are bounded by the request budget.
- The CLI and dashboard are not yet connected to this engine. That integration is the next step after the XSS milestone and must reuse this engine's assessment logic, not duplicate it.

## Reproduce

    python scripts/run_web_acceptance.py --out <directory>      # BOLA, six checks
    python scripts/run_xss_acceptance.py --out <directory>      # reflected XSS, Python and Node labs

Exit code 0 means all acceptance checks passed. The BOLA demo is part of the test suite as
`vulnforge/tests/test_webapi_engine.py::test_reproducible_acceptance_demo_passes`. The XSS demo test is
`test_reproducible_xss_acceptance_demo_passes` in `vulnforge/tests/test_webapi_xss.py` (added in this milestone).

Set `VULNFORGE_REQUIRE_OPTIONAL=1` so a missing Playwright, Chromium, or Node fails the run instead of skipping.
