# VulnForge local real-world readiness gate

Date: 2026-12-29

## Current decision

**Status: advanced local integration candidate; NOT production-qualified and NOT yet approved for general real-world assessments.**

This directory is a local-only working candidate. No GitHub push, commit, PR merge, or remote branch update was performed as part of this integration.

## Source inputs

- Arena AI export `VULNFORGE-reconciliation-v2.zip` (working tree based at `3184055`, 65 modified tracked files and 26 untracked files; the export reports 842 passing tests before the changes below).
- `VulnForge-evidence-redaction-hardening.zip`, explicitly derived from that Arena export.
- The previously prepared investigation-engine candidate was used only for the LLM/specialist layer. Its source-path wiring was deliberately not copied because it expected a different engine `ScanConfig` integration.
- Decepticon was reviewed as an architectural reference only. No Decepticon source was copied into VulnForge.

## Integrated in this local candidate

### 1. Evidence protection

- Added `vulnforge/webapi/evidence.py`.
- Redacts common credential field names, bearer/basic authorization values, cookies, JWT-shaped values, common cloud access-key identifiers, PEM private keys, and configured Requester credentials.
- XSS response bodies are analyzed in memory, but the persisted body is the redacted copy. Original-response and saved-copy hashes are kept separately.
- BOLA evidence excerpts redact recognized patterns and active principal tokens before persistence.
- This is pattern-based redaction, not a complete DLP guarantee. Unknown application-specific secrets may remain.

### 2. Red-team investigation agent

- Eight deterministic specialists inspect the assessment snapshot: endpoint mapping, input surfaces, identity boundaries, API contracts, frontend surfaces, business logic, source-code leads, and related verified findings.
- Optional LLM specialist orchestration supports OpenAI, Anthropic, Gemini, OpenAI-compatible endpoints, and loopback Ollama.
- Eight role-isolated LLM analyst prompts work from a minimized evidence catalogue. The model receives evidence references and bounded metadata, not response bodies, cookies, authorization headers, or query values.
- A separate skeptical reviewer can reject or downgrade proposed leads. LLM output is never a vulnerability verdict.
- Exact evidence references are checked locally. Unsupported classes receive explicit `SKIP` planner decisions rather than silently appearing tested.
- The LLM has no scanner, shell, browser, or target-request tools. Actual verification stays in the existing governed scanner pipeline and its approval/scope gates.
- Provider credentials are read from environment variables and are not accepted in assessment request bodies.

### 3. Browser-based SPA investigation

- Retains the existing opt-in Playwright browser workflow and its integration with the central `Requester`.
- Browser HTTP is brokered through the Requester; same-origin scope, GET/HEAD/OPTIONS method restrictions, request budgets, sensitive-path/query filters, and binary-resource blocking apply.
- It collects hydrated DOM links/routes, forms as metadata only, and runtime resource requests. It does not click arbitrary controls or submit forms.
- Important limitation: workflows are explicitly configured. This is not yet an autonomous, general-purpose SPA explorer. A real Chromium session against an authenticated unfamiliar SPA remains unqualified in this environment.

### 4. Source intelligence

- Retains Arena's existing Python/Express/PHP source-intelligence components and framework hints.
- Source signals remain review leads, not confirmed findings. The LLM source-architecture role receives only minimized parser-backed metadata when such metadata is present.
- This integration does not claim comprehensive multi-language, interprocedural SAST or complete framework coverage.

## Validation performed on this exact candidate

| Check | Result |
|---|---:|
| Python compileall (`vulnforge`, `labs`) | Passed |
| LLM specialist + deterministic specialist tests | 19 passed |
| Browser workflow + browser capture tests | 10 passed |
| Evidence-redaction tests + token-leak regression | 6 passed |
| Total distinct focused tests above | **35 passed** |

Limitations of this validation:

- Full repository regression was not completed on this exact combined candidate.
- The agent assessment/service integration group exceeded the execution window; no pass/fail result is claimed for it.
- A broader Web/API test selection also exceeded the execution window; only the six focused evidence-redaction/token-leak tests above are claimed as passed here.
- The Arena export's 842-pass result predates the redaction and LLM-specialist integrations; it must not be presented as the test result for this candidate.
- Browser workflow tests validate the governed adapter and mocked browser behavior; they do not establish live browser operation against an external or authenticated target.
- No live LLM provider call was made as part of this validation.

## Remaining release blockers

1. Run the complete test suite on this exact candidate in an unrestricted, reproducible environment, including Python version matrix and optional browser dependencies.
2. Validate live Chromium SPA discovery against a controlled unfamiliar application and compare discovered routes/API calls with independently recorded ground truth. Add authenticated multi-step fixtures without allowing state-changing operations by default.
3. Run end-to-end synthetic secret-canary tests across every persistence/output path: SQLite, request history, logs, CLI, dashboard, HTML/PDF/Markdown/JSON exports, HAR and browser captures.
4. Validate BOLA with at least two synthetic principals, owner/non-owner/no-access controls, an explicit nonexistent-object control, and repeatable protected-field comparisons. Do not enumerate arbitrary real identifiers.
5. Benchmark multiple vulnerable and patched applications with evaluator-maintained ground truth. Report TP/FP/TN/FN, precision, recall, coverage, inconclusive and untested cases by vulnerability family.
6. Exercise redirects, DNS changes/rebinding, authentication expiry, rate and request-budget exhaustion, process interruption, partial failures, storage errors and emergency-stop behavior.
7. Complete a written-scope pilot against an owner-authorized staging target. Production-safe read-only mode alone does not validate active vulnerability detection.

## Release rule

Do not call this build production-ready or broadly real-world-ready until the blockers above are closed and independently evidenced. Keep this candidate local until the operator explicitly authorizes any GitHub action.
