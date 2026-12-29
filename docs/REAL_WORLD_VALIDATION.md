# Real-world validation programme: status and evidence

**Status: not production ready. No authorized real-world assessment has been performed.**
Everything below is either a local laboratory result or an unfamiliar local application (OWASP Juice
Shop). None of it is evidence about any real organization's systems.

**Evidence-redaction update (2026-12-29):** XSS body files and BOLA excerpts are now redacted before
persistence for recognized secret formats and configured authentication values. This reduces exposure
but does not establish complete secret detection or production readiness. See section 8.1 and the
focused tests in `vulnforge/tests/test_webapi_evidence_redaction.py`.

## 1. Three assessment environments

| Environment | Targets | Profile | Current status |
|---|---|---|---|
| A. Local laboratory | `labs/webapi`, `labs/xss` (developer-written) | `lab` | Regression only. Results are not accuracy claims. |
| B. Unfamiliar application (local, independently maintained) | OWASP Juice Shop v20.5.0, run locally on loopback | `lab` (`unfamiliar-lab` environment, loopback only) | One run, see section 5. |
| C. Authorized real-world (client-owned, staging, production) | none approved | `production-safe` only (`authorized-staging`, `authorized-production`) | Controls implemented and tested; **no target**. |

## 2. Assessment configuration and controls (`vulnforge/webapi/assessment.py`)

One JSON file describes one assessment. Validation is strict: unknown keys are refused, and the file
produces the only `AuthorizationContext`, `Profile`, and `Requester` the run may use.

Implemented and tested in `vulnforge/tests/test_webapi_assessment.py` (36 tests):

- **Scope verification:** base URL host must be in `scope.allowed_hosts`; ports, prefixes, excluded
  hosts, excluded paths and parameters, allowed methods; DNS results that resolve to private
  addresses are refused unless private targets are explicitly allowed.
- **Host and endpoint allowlists:** exact hosts only for authorized environments (wildcards refused).
- **Authorization record:** reference, human approver, approval date in the past, expiry in the
  future, timezone-aware timestamps, and a scope document that must exist. An agent identity
  (`director`, `llm`, `vulnforge`, and similar) is refused as approver. The file records the
  decision; it does not make it. The approval is the human's act.
- **Non-destructive profile:** `production-safe` (GET/HEAD/OPTIONS, no active payload classes,
  2 req/s, 2000 requests). Active XSS probing is refused under it before any request is sent.
  State-changing methods are refused by the existing gate.
- **Request budgets and rate limits:** the file may lower the profile's limits. For authorized
  environments the file may not exceed the ceilings (5 req/s, concurrency 4, 5000 requests, 7200 s).
- **Emergency stop:** `Assessment.emergency_stop()` or Ctrl+C in `scripts/run_assessment.py`. The
  Requester raises `ScanAborted` before the next request. Also `.vulnforge-stop`, as before.
- **Authentication:** the file names environment variables only. Values are read in memory and placed
  only into request headers. Literal secret-looking keys are refused. Missing variables are an error,
  not an anonymous run.
- **Evidence isolation:** each assessment writes to a new directory. A non-empty directory is refused.
  The manifest records the configuration hash, environment, approval record, scope, and profile
  numbers, but no secret values and no environment variable names.
- **Audit logging:** per-request scope decisions and stop events are written to
  `assessment-audit.json` next to the evidence.

## 3. Lab-specific code versus reusable capabilities

Reviewed and classified before this work.

**Lab-specific (must not be used for real targets):**

- `vulnforge/webapi/xss_suite.py`: the `LABS` registry (paths to `labs/xss`), `start_lab()` (spawns
  local lab processes), `_authorization()` (hard-codes `127.0.0.1`), and `investigate_lab()` (scores
  against `expected*.json`). Accuracy against ground truth exists only for labs.
- `vulnforge/webapi/accuracy.py`: scores against labelled ground truth. Real targets have no
  ground truth; this scorer must never be presented as an accuracy measure for them.
- `vulnforge/webapi/specialist.py`: default `profile_name="lab"` and `login_path="/api/v1/login"`
  (lab login convention).
- `vulnforge/webapi/report.py`: hard-coded text "Tested against a local synthetic lab only" in the
  BOLA report.
- `vulnforge/core/profiles.py`, `lab` profile: 30000 requests, 25 req/s, private targets allowed. The
  assessment layer overrides it; no real target may run under it.
- BOLA discovery (`engine.py`): depends on `api/openapi.json` and seed IDs chosen for the lab.

**Reusable (used by every environment):**

- `vulnforge/core/authorization.py` (scope gate, audit, stop), `vulnforge/http/client.py`
  (`Requester`: governed, budgeted, rate-limited, stoppable), `vulnforge/core/ratelimit.py`.
- `vulnforge/governance/` (approval gate with human-only decisions, hash-chained audit).
- `vulnforge/webapi/browser.py` (Chromium execution validator with recorded headers and request
  blocking), `html_context.py` (output-context analysis), `graph.py` (investigation graph).
- `vulnforge/webapi/assessment.py` (new), `vulnforge/webapi/crawl.py` (new, HTML discovery).
- `vulnforge/webapi/source_intel.py`, `source_js.py`, `source_php.py` (source analyzers; see section 6).

## 4. Discovery improvements added in this milestone

`vulnforge/webapi/crawl.py`: a bounded, non-destructive HTML crawler used when no OpenAPI document is
available. It fetches GET pages through the governed Requester, follows same-origin links up to the
profile's page and depth limits, records query parameters and form fields, and never submits a form.
It refuses to request state-changing path names (logout, delete, reset, and similar) and reports
skipped URLs and unsupported patterns.

Tested in `vulnforge/tests/test_webapi_crawl.py` (5 tests), including an XSS investigation that runs
end-to-end on a crawled surface with no OpenAPI document (unsafe parameter Confirmed, escaped
parameter Rejected).

**Not implemented:** execution of JavaScript, extraction of routes from client bundles, path-template
discovery, GraphQL, WebSocket, and Swagger/OpenAPI in YAML.

`scripts/run_assessment.py` runs one assessment file end to end and refuses invalid files with exit
code 2.

## 5. Unfamiliar application run: OWASP Juice Shop v20.5.0

**Source:** `https://github.com/juice-shop/juice-shop`, tag `v20.5.0`, cloned to
`/home/user/unfamiliar/juice-shop` (outside the repository). Built with Node 22.24.0 (SHA-256
verified against nodejs.org). The system Node is 20.20.2, which the application does not support.

**Pre-registration.** Before any scan, the expected outcomes were written to
`labs/unfamiliar/juice-shop-preregistration.json` (timestamp `2026-12-29T08:08:09Z`), from the
application's own challenge catalog (`data/static/challenges.yml`):

| Challenge (catalog) | Category | Engine prediction, written in advance |
|---|---|---|
| Reflected XSS (`reflectedXssChallenge`) | XSS | not found: the reflection is produced by the client-side Angular app |
| View Basket (`basketAccessChallenge`) | Broken Access Control | not evaluated: no machine-readable route table |
| Manipulate Basket (`basketManipulateChallenge`) | Broken Access Control | not found: needs a state-changing JSON request |

**Run.** Assessment file `labs/unfamiliar/juice-shop-assessment.json`, environment `unfamiliar-lab`,
`lab` profile, loopback only, budget 3000 requests at 10 req/s, crawl start `/`:

```
python scripts/run_assessment.py --config labs/unfamiliar/juice-shop-assessment.json --crawl-start /
```

Result (evidence in `labs/unfamiliar/evidence/juice-shop-run1/`):

- Discovery mode: crawl. Pages fetched: 1 (`/`). Same-origin links followed: 0. Skipped URLs: none (so no
  cross-origin links or forms were recorded either).
- Endpoints discovered: **0**. Parameters tested: **0**.
- Classifications: Confirmed 0, Probable 0, Mitigated 0, Rejected 0, Inconclusive 0.
- Unsupported: the page uses scripts; requests generated in JavaScript are not discovered.
- Requests: 4 allowed, 0 denied. Assessment status: completed.
- BOLA: **not run**. `/api/openapi.json` returns HTTP 500, so the BOLA engine has no route table.

**Reading of the result.** Two of the three predictions are met only in the trivial sense: the engine
found nothing to test, so it could not find the challenges. The measurement that matters is
discovery coverage: **0 of the application's relevant routes were discovered**, because the routes
live in client-side JavaScript. The reflected-XSS model itself was not exercised on this application.

**Accuracy against the catalog.** Ground truth for the three in-scope challenges: 3 present.
Found: 0. False negatives: 3 (all caused by discovery, not by the detection model). False positives:
0 (no findings). These numbers are lower bounds on the catalog, not on the application's total
weaknesses. The Juice Shop route `/ftp/` (directory listing) and the JSON API are outside what the
engine checks.

## 6. Framework and language compatibility (what the code actually parses)

Status is per the analyzers in `vulnforge/webapi/` and their tests. "Fingerprinting only" is not
support.

| Technology | Discovery / analysis | Status |
|---|---|---|
| Python route decorators (Flask-style `@app.route`, FastAPI-style `@app.get`, `@router.*`, `@bp.*`) | `source_intel.py` AST | Implemented, tested on fixtures. Blueprint `url_prefix` and `add_url_rule()` are reported as unsupported. |
| Django (`urls.py`, class-based views) | none | Not implemented |
| Express-style Node (`app|router.METHOD(path, handler)`) | `source_js.py` lexical | Implemented, tested. Mounted routers and `app.route()` chains reported as unsupported. |
| Next.js, React SPAs (client-side routing) | none | Not implemented. Client-side routes and requests are not discovered. |
| TypeScript/JSX | `source_js.py` lexical | Same limits as Express; not type-aware |
| PHP, one route per file | `source_php.py` lexical | Predictions only. PHP is not installed in this environment, so nothing was executed. |
| Laravel, WordPress, Drupal | none | Not implemented |
| Java/Spring, .NET, Go | none | Not implemented |
| REST via OpenAPI JSON | `engine.py`, `xss.py` | Implemented. Requires `api/openapi.json`. |
| REST via HTML links and forms | `crawl.py` | Implemented for server-rendered pages. Not for JS-rendered applications. |
| GraphQL, WebSockets | none | Not implemented |

## 7. Readiness gate (from the directive)

| Criterion | Status | Evidence |
|---|---|---|
| Multiple application architectures tested | **Not met** | Labs (Python, Node) and one unfamiliar application (Juice Shop, SPA) |
| Multiple vulnerability families validated | **Not met** | Reflected XSS and BOLA on labs; none validated on an unfamiliar application |
| Secure applications produce appropriate negative results | Partly | Lab controls (encoded, sanitized, non-executable) produce Rejected or Mitigated |
| Findings are independently reproducible | Partly | Replay exists for XSS; no independent operator reproduction yet |
| Authentication-aware assessments work | **Not met on real targets** | Bearer-token BOLA on the lab; credentials from environment variables implemented but not exercised on a real or unfamiliar target |
| Scope enforcement is reliable | Partly | Unit-tested refusals (36 assessment tests); not tested against a real target |
| Evidence and reporting are trustworthy | Partly | Recognized secrets are redacted before XSS/BOLA evidence persistence; application-specific secret detection and all-artifact canary validation remain outstanding (section 8) |
| Performance and failure recovery measured | **Not met** | Only lab timings; Juice Shop run was short |
| No critical governance or security defects remain | **Not met** | See section 8 |

## 8. Known gaps (prioritized)

1. **Evidence redaction is improved but is not a complete DLP guarantee.** XSS response-body artifacts
   are redacted before persistence for common credential formats, sensitive key/value fields, JWT-like
   values, cloud access-key shapes, private-key blocks, and configured Requester authentication values.
   BOLA response excerpts redact the same patterns plus active principal tokens. The original response
   hash is retained separately from the hash of the redacted artifact. Focused regression tests cover
   these cases. Application-specific opaque secrets can still evade pattern-based detection; evidence
   must remain access-controlled and a real-world pilot must include synthetic secret canaries before
   broader use.
2. **Discovery on client-rendered applications.** Juice Shop: 0 endpoints. Requires route extraction
   from JavaScript bundles and client-side request capture, which is not implemented.
3. **BOLA depends on OpenAPI.** No fallback. Unfamiliar applications without `api/openapi.json` cannot
   use BOLA.
4. **Active testing on real systems is blocked by design, but untested.** `production-safe` refuses
   XSS probing; BOLA's cross-account GETs remain allowed under it and have not been tested against a
   real system's rate limits.
5. **Only two frameworks have real analyzers** (Python decorators, Express); see section 6.
6. **Ground truth.** The XSS labels were written by the same author as the labs. The Juice Shop
   pre-registration is the only independently sourced ground truth, and it covers 3 challenges.
7. **Unfamiliar application bind address.** Juice Shop binds to `0.0.0.0` by default. It was run
   locally for this test and stopped afterwards. It is not a model for production hosting.
8. **Crawler scope.** The crawler does not parse JSON, XML, or GraphQL responses, and does not follow
   redirects.
9. **The 840-CWE objectives** from earlier directives were not assessed in this session; no CWE
   mapping was changed.

## 9. Next steps (in order)

1. Extend evidence redaction with target-specific synthetic secret canaries and verify every persisted
   artifact type (JSON, HTML, logs, exports, dashboard) before any real-world pilot.
2. Implement client-side route extraction for SPA bundles, and measure its coverage on Juice Shop
   against the same pre-registration method. Record the result, whichever way it goes.
3. Authorized real-world assessment: requires a written, approved target. See the request below.

## 10. Commands

```
python scripts/run_assessment.py --config <assessment.json> [--crawl-start /]   # exit 0 completed, 2 refused, 3 aborted
python scripts/run_xss_acceptance.py --out <dir>                                # lab regression
python scripts/run_web_acceptance.py --out <dir>                                # lab regression (BOLA)
python -m pytest vulnforge/tests/test_webapi_assessment.py vulnforge/tests/test_webapi_crawl.py -q
```

## 11. Regression record

- Full suite (`pytest vulnforge/tests labs`, Python 3.12, `VULNFORGE_REQUIRE_OPTIONAL=1`):
  **842 passed, EXIT=0**, 29m48s. Log: `/home/user/audit/stage1-results/realworld-regression/pytest.log`.
- The new tests are `test_webapi_assessment.py` (36) and `test_webapi_crawl.py` (5). The previous full
  run (801 passed) predates them.
- Regression of the lab suites is unchanged by this milestone: lab XSS and BOLA acceptance tests are
  in the same run. The XSS investigator now refuses active probing under a profile that disallows
  it (no effect on the `lab` profile used by the labs).
