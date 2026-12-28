# VULNFORGE Phase 2 engineering report (Batches 1–9; Batch 10 blocked)

Status: **Batches 1–8 implemented for their stated scope, with the limits listed in each section. Batches 9–10 not started.** This report covers only the work that is implemented, tested, and listed below. Nothing is merged or pushed; `main` is at `44baea0`.

## 1. Baseline and environment

- Source inspected: GitHub `main` at `44baea0` (the latest commit on the remote; no newer commits were visible).
- Local Windows working tree: not accessible from this environment. Changes that exist only there (including the reported 200-test baseline and import-error reporting) are not reflected here and must be reconciled before merging.
- Test environment: Linux sandbox, Python 3.13.18. Windows 11 was **not** tested.
- Baseline on `main`: 199 passed. After Batches 1–2: 263 passed (199 existing + 64 new). After Batch 3: 289 passed (199 existing + 90 new). After Batch 4 (complete): **321 passed** (199 existing + 122 new), 0 failed.
- Work branch: `phase2-foundation`, created from `main` in a scratch clone. Nothing was pushed or merged.

## 2. Architecture changes (Batch 1)

| Area | Change | Files |
|---|---|---|
| Plugin loader | Import errors, metadata errors, duplicate IDs, and instantiation errors become `PluginLoadIssue` records. They are logged and never silent. A faulty callback cannot break loading. | `vulnforge/plugins/base.py` |
| Metadata | `validate_plugin_class()` checks ID format, severity, confidence range, CWE format, passive/active rules, and API version. | `vulnforge/plugins/base.py` |
| Mutable defaults | `references` and `prerequisites` are immutable tuples. Lists are accepted and normalized. | `vulnforge/plugins/base.py` |
| Runner | Isolated execution with per-plugin try/except, output type validation, request-violation detection, passive state cap, duplicate suppression, and one `PluginExecution` record per plugin. | `vulnforge/plugins/runner.py` (new) |
| Active gate | `active_plugin_gate()` requires an explicit active request, an active-capable safety profile, a registered and selected class, confirmed authorization, and a scoped Requester. No active plugin is registered yet. | `vulnforge/plugins/runner.py` |
| Orchestrator | `PassiveChecksStage` now delegates to the runner. It records load issues and execution records on the scan context and emits events. | `vulnforge/engine/orchestrator.py` |
| Finding identity | Stable fingerprint over plugin, category, title, normalized endpoint (query kept), method, parameter, and first evidence description. | `vulnforge/core/identity.py` (new), `vulnforge/core/models.py` (`Finding.fingerprint`) |
| Lifecycle | Five states, legacy mapping, and promotion rules enforced in one function. | `vulnforge/core/lifecycle.py` (new) |
| Reports | JSON report gains `plugin_executions` and `plugin_load_issues` (additive). Schema documents both. | `vulnforge/report/json_report.py`, `docs/schemas/vulnforge-report-v1.schema.json` |
| CLI | `vulnforge plugins` prints load issues. | `vulnforge/cli.py` |

## 3. Truth fixes (Batch 1–2)

These were overclaims in the code before this work:

1. **Passive header gaps were reported as CONFIRMED.** The header plugin emitted `REPRODUCED`, the matrix reported `CONFIRMED`, and the class was `can_confirm`. The plugin's own text says a missing header "is not a directly exploitable vulnerability." Now: passive findings cap at `CANDIDATE`, the matrix reports `OBSERVATION_ONLY`, and `can_confirm` is false for header and cookie classes. Verified: `vulnerability_registry.py`, `class_verifiers.py`, `security_headers.py`.
2. **Passive "no indicator" was reported as TESTED_CLEAN, and then KILLED.** Passive analysis never ran an active test. Now: `PASSIVE_NO_INDICATOR`, mapped to UNCONFIRMED (not KILLED, which means a negative control refuted the candidate).
3. **Every class was marked `supported: True`.** 15 of the 47 core classes are name or path heuristics only. These are now `MANUAL_VERIFICATION_REQUIRED` and unsupported. Four are `PARTIALLY_IMPLEMENTED`. The remaining 28 are `PASSIVE_ONLY`.
4. **Import failures were silently skipped.** Now recorded and visible.
5. **Plugins shared a mutable class-level `references` list.** Now immutable.

Existing tests that encoded these overclaims were updated, not deleted. Each change is marked with a "Batch 2 truth fix" comment:
`test_assessment_features.py`, `test_authorization_verification.py`, `test_vulnerability_profiles.py`, `test_security_headers_registry.py`.

## 4. Vulnerability coverage (Batch 2)

Full table: `docs/COVERAGE_MATRIX.md` (generated from code; a test fails if it drifts).

| Status | Registry rows |
|---|---:|
| IMPLEMENTED | 0 |
| PARTIALLY_IMPLEMENTED | 4 (BOLA, SQLi, CORS, open redirect) |
| PASSIVE_ONLY | 28 |
| MANUAL_VERIFICATION_REQUIRED | 52 (15 core + 37 roadmap) |
| PLANNED | 24 |
| NOT_IMPLEMENTED | 16 |

- Roadmap: 121 items from the Phase 2 specification. 45 map to existing classes and inherit their status. 76 are new rows with a declared status (123 registry classes in total).
- **No class is claimed as fully IMPLEMENTED.** Even BOLA and open redirect are narrow verifiers, not full coverage of their families.

## 5. Tests added

| File | Tests | What it covers |
|---|---:|---|
| `test_plugin_framework.py` | 27 | metadata validation, load issues, isolation, request violation, output validation, state cap, duplicates, gate |
| `test_lifecycle_and_identity.py` | 23 | legacy mapping, promotion rules, fingerprints, duplicate splitting |
| `test_coverage_registry.py` | 13 | statuses, roadmap integrity, honest labels, outcome mapping, committed doc sync |
| `test_plugin_pipeline.py` | 1 | end-to-end passive scan records executions and persists them in the report |
| `test_passive_content_plugins.py` | 26 | Batch 3: positive, negative, ambiguous, malformed and redaction cases for the four new passive plugins; real `ScanContext` check |
| `test_reflection_verification.py` | 17 | Batch 4: reflected-input verifier against the real loopback medium lab (unpatched and patched), decision-function edge cases, gating, no-body-storage, matrix states |
| `test_active_file_checks.py` | 15 | Batch 4: path traversal and exposed-file probes against the real high lab; gating by profile and portfolio; signature decision edge cases; no value storage; SQL candidate ranking before the cap |

Modified existing tests: 4 files, 7 assertions (listed in section 3).

## 6. Security considerations

- Passive plugins are prevented from sending requests (runtime exchange-count check). This is a detection, not a sandbox: a plugin written in-process could still make network calls that bypass the Requester. Process-level isolation is not implemented.
- Plugin error messages are redacted and truncated before storage.
- Active plugins cannot run through the passive pipeline. The authorization gate is implemented and tested, but no active plugin exists yet.
- No scanner-self-security review (batch 7) was performed in this work.

## 7. Known limitations

- Batch 4 covers only the scoped probes listed in section 8b and 8c. Other active families (command injection, SSRF, deserialization, XXE, and so on) are not implemented.
- Batches 5–10 are not implemented.
- Batch 3 passive detectors add findings only. They are not mapped to registry rows, so the coverage matrix does not change for them.
- The five-state lifecycle is implemented as rules and a mapping. Stored records still use the legacy vocabulary and no new state is written to the database.
- `KILLED` (legacy) and `NOT_REPRODUCIBLE` are mapped to each other, but the stored value remains `KILLED`.
- Plugin prerequisites are advisory and not enforced.
- Windows 11 has not been tested.
- The local Windows working tree has changes not present on GitHub. These must be reconciled before this branch can be merged.

## 8. Remaining work

## 8a. Batch 3 (passive detectors)

Added `vf2-passive-jwt-structure`, `vf2-passive-html-comments`, `vf2-passive-mixed-content`, `vf2-passive-source-map`, with shared helpers in `plugins/passive/_content.py` (not auto-registered). All findings are CANDIDATE. No request is sent. Secrets, tokens and placeholder values are masked before storage.

Bugs found and fixed while testing: the HTML comment description leaked a bare `password = value` (generic redaction did not catch it), and the missing-`exp` JWT finding carried the signature CWE (now CWE-613).

Source maps: the plugin reports the reference and does not fetch the map.

## 8. Remaining work

In priority order, following the Phase 2 specification: Batch 4 active verifiers with lab fixtures (including backup/config probes that need active GET tests), Batch 5 authentication and API checks, Batch 6 research intelligence, Batch 7 infrastructure and security review, Batch 8 AI integration, Batch 9 dashboard and reporting, Batch 10 final validation.

## 8b. Batch 4 (active verifiers): reflected input (partial)

**Implemented:** `engine/reflection_verification.py`, wired into the existing controlled-test and verification stages, and the `xss` registry class moved to PARTIALLY_IMPLEMENTED with can_confirm False.

- Scope: observed GET query parameters with search-like names (q, query, search, term, s, keyword) that actually appear in the URL query. At most 3 specs. Two GET requests per spec: a plain canary control, then the canary plus an inert `<vf-probe>` token and quote characters. No script is sent.
- Result: LIKELY only when the control reflects, the probe's markup comes back unencoded, and the content type is text/html. Encoded reflection is NOT_REPRODUCED. A failed or incomplete request is INCONCLUSIVE.
- Never VERIFIED. No browser executes the response, so script execution is not proven. The LIKELY result appears in the report's `candidates` section, not `verified_findings`.
- Response bodies are never stored. Evidence keeps status, content type, booleans, and exchange IDs.
- Gating: requires active mode and an active-capable profile. Passive profile and non-active runs produce BLOCKED or SKIPPED with no request.
- Matrix states for `xss`: OBSERVATION_ONLY (LIKELY), TESTED_CLEAN (negative, scoped to the tested parameters and stating that DOM, attribute and script contexts were not tested), INCONCLUSIVE (failed or incomplete), SKIPPED (not active), PLANNED or BLOCKED as applicable. TESTED_CLEAN maps to UNTESTABLE in outcome counts, which is the conservative choice.
- Roadmap item `reflected_xss` now maps to the `xss` class and inherits its partial status. Registry: 123 classes (was 124). Roadmap: 45 mapped, 76 unmapped (was 44 / 77).

**Live evidence (loopback labs, CLI scan, `--mode LAB --profile medium`):**
- Unpatched medium lab: one record, `/search` parameter `q`, EXECUTED, LIKELY. Finding in `candidates` (REPRODUCED, medium, CWE-79). `xss` row: OBSERVATION_ONLY, can_confirm False.
- Patched medium lab: one record, EXECUTED, NOT_REPRODUCED. No finding. `xss` row: TESTED_CLEAN.

**Limitations of this evidence:**
- The labs are simulated. The `/search` route is a fixed in-memory HTML template that reflects a parameter, not a real application. A match here shows the verifier works on that fixture only.
- Bugs found and fixed during live runs: the crawler recorded `q` against the bare URL, which produced a duplicate INCOMPLETE record (now skipped); and the patched-lab `xss` row showed PLANNED after an executed negative result (now TESTED_CLEAN).

**Not done in Batch 4:** path traversal, backup and config probes, command injection (requires a controlled-active approval path; not attempted), SSRF (the lab fetch is simulated; out-of-band is prohibited, so SSRF stays NOT_IMPLEMENTED for blind cases), and other active families from the roadmap.

## 8. Remaining work

In priority order: finish Batch 4 (path traversal with a differential control, backup and config probes behind the safe-active gate), then Batch 5 (authentication and API checks), Batch 6 (research intelligence), Batch 7 (infrastructure and security review, including a scanner self-security pass), Batch 8 (AI integration, optional and deterministic-fallback), Batch 9 (dashboard and reporting), Batch 10 (final validation and FP/FN measurement against the corpus).

## 8c. Batch 4 completion: path traversal and exposed-file probes

- **Path traversal** (`path_traversal`, lab-only fixture `/api/attachment` on the high lab): an observed file-like parameter is probed with a dot-segment escape toward `etc/passwd`. VERIFIED only when the passwd signature is in a 200 response and a nonexistent-name control does not match. Allowed only in `controlled-active` and `lab` modes (via `path_traversal_validation` in the profile allowlist).
- **Exposed files** (`configuration`): fixed paths `/.git/HEAD` and `/.env` on the observed origin, plus a nonexistent-path control. `/.git/HEAD` with its exact signature is VERIFIED. Dotenv-shaped content is LIKELY at most. Only the signature family and a key-line count are stored; no values or bodies.
- The fixtures are synthetic. `/api/attachment` joins the name onto a virtual `files/` root with no containment check; the patched version returns 403 for escapes.
- Matrix: `path_traversal` and `configuration` are PARTIALLY_IMPLEMENTED and can_confirm True, but only through the signature-verified paths above. The `configuration` class is broader than the probe, and this is stated in the registry reason text.

**Defects found and fixed in this stage (real, not test-only):**
1. `active_check_classes` existed on every profile but was never enforced. The new checks and the reflection check now enforce it.
2. Exposed-file probes ran even when the `configuration` class was outside the selected portfolio, so the matrix (NOT_SELECTED) and the findings (VERIFIED) disagreed. All three active checks now require portfolio selection.
3. A VERIFIED test record needs `status == VERIFIED` for finalization to keep the linked finding. The first version set only `reproduction_status`, and the traversal and git findings would have been demoted. Caught by test.
4. SQL candidates were collected in alphabetical URL order and capped at 3 during collection. The new `/api/attachment` and `/api/file` routes sorted ahead of `/api/search`, which dropped the search lead that produces the reproduced parser error. Ranking now runs before the cap (`SQL_PRIORITY_PARAMETERS`). Caught by the existing high-lab end-to-end test.

**Live evidence (CLI, LAB mode, loopback):**
- High lab, `--profile high`: traversal on `/api/attachment` VERIFIED, matrix `path_traversal` CONFIRMED. Patched: TESTED_CLEAN.
- High lab, `--profile full`: traversal VERIFIED; `/.git/HEAD` VERIFIED; `/.env` LIKELY; matrix `path_traversal` and `configuration` CONFIRMED. Patched: none.

**Limitations:** the fixtures are synthetic. The traversal check reads only the passwd signature. Windows path forms are not tested. Exposed-file probing covers two fixed paths only.

## 9. Self-security audit (Batch 7, first slice)

Checked against the live tool, not only the unit tests.

- **Canary leakage:** an authenticated full-profile scan of the high lab (port 9016) used two canary credentials (`Authorization` bearer and `Cookie`). A search of the SQLite store (`scans`, `exchanges`, `evidence`, and every other table) and of `report.json`, `report.html`, `report.md`, `report.pdf`, and the CLI log found **zero** canary occurrences. Positive control: the search detects a canary placed in a plain file. The DB holds 117 `[REDACTED]` markers, and the 54 stored exchanges show `authorization` and `cookie` as `[REDACTED]`, which confirms the headers were sent and captured.
- **Bind address:** the dashboard defaults to `HOST=127.0.0.1`.
- **Redirects:** followed manually with each hop re-validated against scope.

Not yet covered in Batch 7: rate-limit and crash-safety checks, PDF content beyond the canary search, and the dashboard's auth model.

## 10. Batch 5: authentication (identity-override probe)

- **Check:** `authentication_bypass` (PARTIALLY_IMPLEMENTED, can_confirm). It sends `X-Lab-User` naming `admin` to the observed `/dashboard`, with an anonymous baseline and a request naming a nonexistent principal as the control. VERIFIED needs the rendered principal marker for the claimed name. A difference without the marker is LIKELY at most.
- **Gate:** `auth_identity_probe`, allowed only in lab and controlled-active.
- **Fixture correction (found by a live patched-control check):** the lab honored `X-Lab-User` on the patched build too, so the patched control would have been a false positive. The override is now unpatched-only.
- **Not done in Batch 5:** JWT/OAuth verification, session fixation and cookie-replay checks, mass assignment, target-side rate-limit testing, and the password-reset token issue. The reset API issues a predictable token on the unpatched lab. That is an account-takeover path. A check would have to consume the token, which changes account state, so it stays manual and waits for the approval gate.

## 11. Batch 6: endpoint correlation

- `vulnforge/engine/endpoint_correlation.py` links observed in-scope 2xx endpoints by shared path template, shared query parameter name, and shared identifier value. It issues no requests and creates no findings.
- Every correlation carries `authorization_result: NOT_DETERMINED`. A correlation is a lead, not evidence that one endpoint can reach another's data.
- The attack-path module (`attack_paths.py`) was reviewed and left unchanged. It still models hypothesis paths and single verified components only. Multi-step chaining is not implemented.

## 12. Batch 7: scanner self-security

- **Canary leakage (earlier):** no canary credential appeared in the database or any report format.
- **Dashboard (finding, verified live):** the dashboard has no user authentication. A foreign `Host` header was accepted on every route, so DNS rebinding could reach the scan-start and repeater APIs. Cross-site forgery was **not** confirmed: a `text/plain` body is rejected with 422, and browsers cannot send a cross-origin JSON body without a preflight this app never answers.
- **Fix:** a Host allowlist (loopback names by default, plus `VULNFORGE_DASHBOARD_ALLOWED_HOSTS`) returns 421 for other hosts, verified live on a running dashboard. An optional `VULNFORGE_DASHBOARD_TOKEN` is required on every `/api/` route. A non-loopback bind refuses to start without the token.
- **Limitation:** the bundled UI does not send the token yet. A token-protected deployment is API-only until the UI is updated. The dashboard still has no per-user accounts or audit log.
- **Scanner rate and budget:** the token-bucket pacing and the request ceiling are tested. The ceiling stops the whole scope.
- **Crash safety:** a hostile local server (oversized chunked body, invalid bytes, redirect loop, mid-body connection reset, malformed Content-Length, and a crawl over those pages) produces an exchange or a completed crawl, never an unhandled exception. Oversized bodies are capped at `max_response_bytes` with an explicit truncation marker.
- **Not done in Batch 7:** target-side rate-limit testing (`rate_limit` stays PASSIVE_ONLY), PDF content checks beyond the canary search, and a dashboard accounts or audit-log model.

## 13. Batch 8: assessment agent

**What it is:** `vulnforge/agent/` runs an observe-plan-verify loop over the existing pipeline. It is deterministic. **No language model is connected anywhere in this package.** The result records `reasoning: "deterministic-rules (no language model connected)"`. Anything describing this as AI-driven reasoning would be inaccurate.

Components:

- `evidence.py`: a read-only snapshot of a completed scan (endpoints, parameters, origin, dashboard presence, correlations, matrix statuses).
- `hypotheses.py`: deterministic rules (R-TRAV-1, R-EXP-1, R-IDENT-1, R-REFL-1, R-SQLI-1, R-REDIR-1, R-CORS-1, R-BOLA-1). Each hypothesis cites the observed evidence and records a heuristic prior. Hypotheses are stored in their own table and are never added to findings.
- `planner.py`: one decision per class, each with a reason: RUN, SKIP, or NEEDS_APPROVAL. Checks evidence, the safety mode, the portfolio, scope, and the approval gate. Only classes with an existing deterministic verifier can be scheduled.
- `loop.py`: round 1 observes passively. Each later round runs only the scheduled classes, through the normal pipeline and its own gates. The planner does not repeat a class without new evidence. A sensitive class stops the loop and is recorded as pending. The loop is bounded by `max_rounds`.
- `memory.py`: SQLite research memory (assessments, rounds, hypotheses, decisions, approvals). It reopens and returns the history.

**Demonstrated (live, loopback):**

| Target | Round 1 scheduled | Result |
|---|---|---|
| High lab, unpatched | path_traversal, configuration, authentication_bypass, xss, sqli, cors | traversal, `/.git/HEAD`, and identity bypass verified; hypotheses `CONFIRMED_BY_SCANNER` |
| High lab, patched | same | same hypotheses `REFUTED_IN_TESTED_SCOPE`; no verified findings |
| Medium lab, unpatched | configuration, authentication_bypass, xss, sqli, cors | path_traversal skipped: no file-like parameter observed; no verified findings |

The high and medium labs get different schedules because their observed evidence differs. The high lab gets path-traversal and file checks because it has a file-like parameter. The medium lab gets fewer checks because it has no such parameter.

**Limits to read with the table:**

- Resolution is class-level. A hypothesis for one endpoint is marked by the scanner's status for its whole class, so it is an approximation.
- The agent runs at most two verifying rounds in the tests. A third round runs only when new evidence adds a class.
- The Batch 8 limits below are superseded by Section 16 (Batch 9): the agent is now reachable through the dashboard, and `authentication_bypass` is a real gated class.
- AI or LLM-driven reasoning is not implemented. Adding a provider would require a new interface and its own tests. The LLM provider layer was not built in this stage.
- `check_classes` narrowing is a new optional field on `ScanConfig`. Its behavior is unchanged when it is unset (the regression suite passed before and after).

## 14. Test totals and state

- Baseline on `main`: 199. After Batch 9: **384 passed, 0 failed** (full run of `vulnforge/tests` and `labs`).
- Batch 9 adds `test_agent_service.py` (11 tests) and one identity-gate test in `test_agent_assessment.py` (now 19). Batch 8 counted 18 in that file.
- `docs/COVERAGE_MATRIX.md` was checked against the generator (`render_coverage_markdown`) and is in sync. The matrix tracks vulnerability classes, and Batch 9 adds no class, so the matrix did not change.

- Baseline on `main`: 199. After Batch 8: **372 passed, 0 failed**. New tests since the baseline: 173.
- New test files in this stage: `test_auth_session_checks.py` (13), `test_endpoint_correlation.py` (5), `test_dashboard_guard.py` (7), `test_scanner_resilience.py` (8), `test_agent_assessment.py` (18).
- Registry: 123 classes (corrected; earlier sections said 124). `authentication_bypass` moved from MANUAL to PARTIALLY_IMPLEMENTED. PARTIALLY_IMPLEMENTED count is 8. Confirmable set is {bola, open_redirect, path_traversal, configuration, authentication_bypass}. `docs/COVERAGE_MATRIX.md` is regenerated, and `/home/user/COVERAGE_MATRIX.md` matches it.

## 16. Batch 9: assessment lifecycle, approval gate, dashboard view

**Demonstrated live (loopback, dashboard on 127.0.0.1 with a separate agent memory directory, unpatched high lab):**

1. Create without authorization: 400. Create with authorization: assessment starts.
2. Observation round, then the first verifying round runs path_traversal, configuration, xss, sqli, cors. `authentication_bypass` is held as `AWAITING_APPROVAL`. The other permitted classes still run; they are not blocked by the pending class.
3. Approve with a wrong phrase: 400. Approve a class that is not pending: 409. Resume while awaiting approval: 409.
4. Approve with the exact phrase `APPROVE authentication_bypass`: 200. The run resumes, round 4 runs the identity probe, and the scanner confirms it. The status ends `COMPLETED`, and the memory integrity check returns ok.
5. Each round's scanner result is stored under its scan id (`<assessment>-r<n>`). The existing scan endpoints and the findings endpoint return them.
6. A search of the API output for `bearer`, `authorization`, `cookie`, and `password` returned no matches. A request with a foreign Host header returned 421.

**Changes:**

- `service.py`: lifecycle (create, pause, resume, stop, approve), persisted status (`CREATED`, `RUNNING`, `PAUSED`, `AWAITING_APPROVAL`, `COMPLETED`, `STOPPED`, `FAILED`, `INTERRUPTED`), and restart recovery. Assessments left running are marked `INTERRUPTED` when the process starts again. Identifiers are checked against a strict pattern, so path-like input is never resolved to a file.
- `api.py` and `dashboard.py`: `/api/vf/agent/...` routes for create, list, get, hypotheses, history, pause, resume, stop, and approve. Errors map to 400, 404, or 409. Stored configuration keeps only the origin, host, port, mode, profile, and round limit. Credentials and headers are never accepted or stored.
- `loop.py`: a checkpoint runs before each round, so pause and stop take effect at a round boundary. Resume loads prior state from memory: round numbering continues, classes already executed are not repeated, and hypothesis status is kept. Round scans are saved through the scan store.
- `planner.py`: `SENSITIVE_CLASSES = {authentication_bypass}`. Each sensitive class needs a human approval per assessment.
- `memory.py`: status, error, config, and update columns. `executed_classes`, `max_round`, and `load_hypotheses` support resume. An upsert never overwrites a hypothesis that scanner evidence has already resolved.
- `agent.js` and `index.html`: an "Assessment agent" view. It builds the DOM with `textContent` only. It shows the status, approval prompts, reasoning summary, round list, and hypotheses. Hypotheses are labeled as proposals.

**Defects found and fixed during this batch:**

- A pending approval used to stop the whole round, so the other permitted classes never ran. Only the sensitive class now waits.
- Resume re-proposed hypotheses and could reset resolved ones. Resolved hypotheses are now preserved.
- The reasoning summary listed classes as "not run" when a later round had skipped them as already executed. The summary now lists executed classes from the round records.
- Round scans were not persisted, so the operator could not reach their evidence. Persistence was added, with a test.
- Two test assertions were vacuous (`or True`, and an iteration over an empty list). They were replaced with real checks.

**Limits:**

- Pause and stop are verified by unit tests of the controller and by the refused-state checks. They were not exercised in a live run, because a live pause depends on timing.
- `INTERRUPTED` recovery is tested by writing a `RUNNING` record directly. It has not been tested by killing a live process mid-round.
- Approval is recorded per class for one assessment. The approver name is fixed to `dashboard-operator`. There is no user identity.
- The reasoning summary is deterministic text built from the round records. It is not generated by a model.

## 17. Batch 10: Windows reconciliation (BLOCKED)

No copy of the Windows repository exists in this environment. The search covered `/home/user`, `/mnt`, `/media`, and the root filesystem to depth 6. The only repository is `/home/user/audit/VULNFORGE`, with `origin` pointing to the public GitHub repository. The Windows changes cannot be compared, merged, or verified. The stage must be done on the machine that holds the Windows checkout, with a copy of `phase2-foundation` at `d1f6918` or later.

## 18. CWE catalogue (intelligence Part 1)

**Scope of this stage:** import, validate, and store the supplied CWE v4.15 file, with classification and the first curated detector mappings. CVE, CPE, CAPEC, KEV, CVSS, dashboard integration, and new detectors are **not built** in this stage.

**Source:** `vulnforge/intel/data/cwe_software_weaknesses_v4.15.csv` (byte-identical to the upload; SHA-256 `4d89bd6a…c055f`). The version `4.15` comes from the file name only. The file does not state a version.

**Real counts from the intelligence database (`/tmp/intel2.db`, built by the importer):**

| Measure | Count |
|---|---|
| CWE entries supplied | 840 |
| CWE entries imported | 840 (0 rejected; 3 whitespace warnings, stored as supplied) |
| Levels | Base 429, Variant 290, Class 104, Pillar 10, Compound 7 |
| Relationships (parent/child) | 0. The file has no hierarchy column. The relationship API rejects cycles and unknown IDs, but no edges were imported. |
| Curated detector mappings | 38 (DIRECT 3, PARTIAL 35). Every mapped CWE exists in the file, and every detector exists in the registry. |
| Entries with curated applicability | 38. Applicability: BLACK_BOX_DETECTABLE 31, PASSIVE_DETECTABLE 6, SOURCE_CODE_ANALYSIS 1. |
| Entries with the unreviewed placeholder | 802 (MANUAL_REVIEW, basis `unreviewed-default`). This means "no evidence yet", not a detection claim. |
| Domain (rule-derived, heuristic) | Other/cross-domain 438; Authentication and authorization 112; Web application 56; Memory safety 51; Cryptography 43; Input validation 42; Injection 35; OS 12; Configuration 11; Network 10; API 8; Supply chain 7; Container 4; Mobile 4; AI/ML 3; Hardware/firmware 3; Cloud 1 |

**Not verified by this stage:** domain accuracy. A sample of 12 entries showed two wrong assignments before the symlink and upload rules were fixed. The known error is CWE-5 (J2EE misconfiguration), which is labeled Cryptography because its text mentions encryption. Half the catalogue falls into "Other", because the keyword rules cannot place it.

**Registry status (measured from code, not earlier notes):** 123 classes, not the 124 stated in earlier sections. Status: MANUAL_VERIFICATION_REQUIRED 51, PASSIVE_ONLY 25, PLANNED 23, NOT_IMPLEMENTED 16, PARTIALLY_IMPLEMENTED 8. Zero are "fully implemented" under the registry's definitions. Supported 33. Confirmable: authentication_bypass, bola, configuration, open_redirect, path_traversal.

**Tests:** `vulnforge/tests/test_cwe_catalogue.py` (15). Full suite: **399 passed, 0 failed** (384 previous + 15).

**Limits:** no hierarchy data; keyword classification is unreviewed; applicability is curated for only 38 entries; the dashboard and CLI do not yet expose the catalogue (use `python -m vulnforge.intel.cwe_import <csv> <db>`).

## 19. Payload research engine: first slice (mission parts 2, 8 partial)

**Built and tested:**

- `vulnforge/research/corpus.py`: two payload families that have execution logic: `reflected-markup` (one payload, five deterministic variants: identity, percent-encoded, double-percent-encoded, uppercase tag, fullwidth brackets) and `json-type-confusion` (two payloads, identity only). Each payload records provenance, safety class, purpose, and expected observable.
- `vulnforge/research/selection.py`: context-aware selection. Every family not selected has a recorded reason.
- `vulnforge/research/runner.py`: executes through an **injected** sender. The engine does no network I/O, so scope and rate control stay with the caller. Request budget is enforced and reported. Response bodies are never stored. Decisions are pure functions and cap at LIKELY (reflection) or LIKELY_UNHANDLED_INPUT (type confusion). Nothing produces VERIFIED.
- `labs/research_fixture.py`: loopback fixtures in vulnerable, patched, and always-500 modes.
- `vulnforge/tests/test_payload_research.py`: 19 tests with positive, negative, and ambiguous cases, plus a budget test and evidence-hygiene tests.

**Mutation checks:** accepting any probe failed 3 tests. Removing the control requirement failed the decision test. The original file was restored, and the suite passed again.

**Defects found and fixed in this stage:**

- The query-parameter writer re-encoded variant values, so percent-encoded probes arrived as double-encoded. Fixed; existing `%XX` sequences are now kept as designed.
- Probes appended the quote characters a second time. Fixed.
- `approve()` left the stored status at AWAITING_APPROVAL while the worker was starting. This was a real race, visible in the Batch 9 live run. Fixed: status is set to RUNNING before the worker starts. This was committed separately as `dce5f4a`.

**Not built in this stage (mission parts still open):**

| Part | State |
|---|---|
| 1 Methodology breadth (differential, state, fuzz, taint, dependency, and others) | Only reflection and type-confusion decisions exist. The rest are not built. |
| 2 Payload families | 2 families with execution logic. Other listed families are not in the corpus, because they have no decision logic yet. |
| 3 Researcher workflow (hypothesis to root cause) | Not built |
| 4 Security-control and trust-boundary analysis | Not built |
| 5 Red and blue team correlation | Not built |
| 6 Infrastructure (DNS, TLS, SSH, SMB, and others) | Not built |
| 7 Business logic and state-aware fixtures | Not built |
| 8 Fuzzing, minimization, deduplication | Not built. Variant deduplication only. |
| 9 Intelligence linkage (CWE/CVE/CAPEC to tests) | Not connected |
| 10 Full evidence lifecycle | Partly: records carry the request, observation, and result fields. Redaction and finding promotion are not done. |
| 11 Autonomous coordination | Not connected. The batch 8 agent does not run these tests. |
| 12 Live pipeline integration | Not wired to the scoped requester or the dashboard |

**Registry:** unchanged. The new families do not map to registry class IDs.

**Test totals:** full suite **418 passed, 0 failed** (399 + 19).

## 19a. Batch 11 follow-up: awaitable sender and live JSON adapter

**Built and tested (commit `61cf488`):**

- `vulnforge/research/runner.py`: the run functions are now async. They accept a sender that returns either a dict or an awaitable dict. The sender is still injected, so the engine still does no network I/O.
- `vulnforge/research/live.py`: `requester_sender(requester, module)` adapts the scope-checked `Requester` (`vulnforge/http/client.py`) to the runner's sender contract. Scope, rate, budget, and redirect controls stay in `Requester` and `AuthorizationContext`.
- `vulnforge/tests/test_research_live.py`: 4 tests run `json-type-confusion` (JT-01) through the real `Requester` against the loopback fixture in vulnerable, patched, and always-500 modes, plus a scope refusal. Vulnerable gives LIKELY_UNHANDLED_INPUT with 3 requests (200, 200, 500). Patched and always-500 do not. The scope refusal is recorded as errors in every observation, not as a result.

**Correction to the earlier batch 11 text:** section 19 reported 418 tests. The current total is 422 (see below).

**Not done:**

- The live adapter is not wired into `orchestrator.py`, the class verifiers, or the dashboard. The JSON family has no registry class (`improper_input_validation` is MANUAL_VERIFICATION_REQUIRED with no verifier, so it is not mapped). Reflection already runs live through `reflection_verification.py`, so it is not duplicated.
- The crawler captures JSON body fields only from forms whose `enctype` contains "json". It does not infer JSON fields from scripts, so JSON endpoints without such forms are not discovered.
- Nothing produces VERIFIED. Evidence stores status codes and boolean observations, not response bodies.

**Test totals:** full suite `vulnforge/tests labs`: **422 passed, 0 failed, 1 warning** (136 s). This includes 19 payload research tests and 4 live adapter tests.

**Process check:** no listeners on ports 9000–9049 after Batch 9. The processes stopped earlier are confirmed not running.

## 19b. JSON type-confusion integrated into the normal scan

**Status: implemented and tested through the normal scan path, for one narrow methodology.** It is a partial implementation of the registry class `improper_input_validation`. It is not a general input-validation capability.

**Taxonomy decision.** The project already had an input-validation item: `improper_input_validation` in the coverage roadmap (API category, status MANUAL_VERIFICATION_REQUIRED, no test). JSON type confusion was added as a **methodology under that class**, not as a new class. The roadmap item was promoted to a core registry row (PARTIALLY_IMPLEMENTED, supported, `can_confirm` False). No duplicate class was created.

**Files changed (commits `a0f70e3`, `ddb6e5a`, `aca6a46`):**

| File | Change |
|---|---|
| `vulnforge/engine/json_type_confusion.py` (new) | Execute stage (gates, scope, budget, candidate cap, per-candidate records) and verify stage (findings for POTENTIAL and REPRODUCIBLE only); matrix summary |
| `vulnforge/research/json_candidates.py` (new) | Discovery without network I/O: explicit `json_tests`, JSON-encoded forms, recorded JSON bodies; consent rule; skip reasons |
| `vulnforge/research/runner.py` | Budget counts real sends; optional repeat probe; REPRODUCIBLE result; JSON key escaped |
| `vulnforge/research/live.py` | Adapter returns exchange IDs for evidence linkage |
| `vulnforge/core/models.py`, `vulnforge/engine/inventory.py` | `Parameter.request_url`: concrete URL for JSON form fields (`endpoint_url` is a shape key and is not sent) |
| `vulnforge/engine/orchestrator.py` | Execute call in ControlledTestingStage, verify call in VerificationStage (reflection calls untouched) |
| `vulnforge/core/profiles.py` | Gate `json_type_confusion` added to the same profiles that allow reflection checks |
| `vulnforge/engine/vulnerability_registry.py`, `coverage_roadmap.py`, `methodology.py` | Core row, roadmap mapping, method card `VF-METHOD-JSON-TYPE-1` |
| `labs/research_fixture.py` | `/` page with one JSON-encoded form; `flaky-once` mode |
| `docs/COVERAGE_MATRIX.md` | Regenerated from the renderer (not hand-edited) |
| `vulnforge/tests/test_coverage_registry.py`, `test_vulnerability_profiles.py` | Pinned counts updated (core 47 to 48, supported 33 to 34, PARTIALLY_IMPLEMENTED 8 to 9), with the reason in a comment |
| `vulnforge/tests/test_json_type_confusion_integration.py` (new) | 21 tests, all through `run_scan`, the store, the dashboard route, or the CLI, plus unit tests for discovery and decision rules |

**Gates, in order:** registry selection (class not in the test portfolio means no records and no requests) → active flag → profile allows active → profile gate → scope check per candidate → budget check (8 requests needed; a partial run is never started) → candidate cap (3 per scan). Every skip is recorded with a reason.

**Consent rule (safety decision).** The baseline and control requests are POST, PUT, or PATCH and can change server state. A discovered candidate with a state-changing method is therefore probed **only** when the operator's `--auth` file has a `json_tests` entry for the same method, URL, and field. Without it the candidate is recorded as MANUAL_VERIFICATION_REQUIRED. Discovery alone therefore never sends a state-changing request.

**Result states (named as requested):**

| State | When it is produced | Finding |
|---|---|---|
| NOT_TESTED | Candidate exists but no probe ran (scope, budget, cap, or no surface) | none |
| MANUAL_VERIFICATION_REQUIRED | State-changing candidate without consent; manual workflow in the method card | none |
| PLANNED / BLOCKED | Plan created; gated by active flag, profile, or gate | none |
| EXECUTED | Probes completed and were handled (no 5xx). Not proof of absence | none |
| INCONCLUSIVE | Baseline or control not 2xx, errors, or unstable | none |
| POTENTIAL | One 5xx on an unexpected type that did not repeat | CANDIDATE, low |
| REPRODUCIBLE | The 5xx repeated within the run | LIKELY (REPRODUCED), medium |
| CONFIRMED | Never produced. `can_confirm` is False | none |
| NOT_VULNERABLE | Not emitted. A handled probe cannot prove absence; the matrix uses TESTED_CLEAN with a scoped reason | none |

**End-to-end evidence (CLI, loopback vulnerable fixture).** Command: `python -m vulnforge scan http://127.0.0.1:9101/ --lab --yes --scope <policy allowing POST> --auth <json_tests> --json`. Result: test record `EXECUTED`, `REPRODUCIBLE` for JT-01 and JT-02; 8 POSTs with module `json-type-confusion` in the exchange log (statuses 200, 200, 500, 500, 200, 200, 500, 500); finding `VF-dc37ff3a46eb` (REPRODUCED, medium) stored in the findings table; matrix row OBSERVATION_ONLY; 22 requests total; 0 scope denials.

**Test results.** Full suite `vulnforge/tests labs`: **443 passed, 0 failed, 1 warning** (179 s). Before this stage: 422. New tests: 21 (the integration file). Coverage-registry and profile tests updated as described above.

**Mutation checks (targeted tests).** Removing the consent check failed 1 test; removing the budget check failed 1 test; treating a single 5xx as reproducible failed 1 test. Each file was restored and verified byte-identical.

**Failures and how they were resolved:**

1. **POTENTIAL was unreachable.** The first runner change treated a 5xx that did not repeat as INCONCLUSIVE, and the executor always requests the repeat. Fixed in the runner: a non-repeating 5xx stays a single unhandled-input result (POTENTIAL). A new `flaky-once` fixture mode tests this path.
2. **Test selection errors.** Two tests read the first JSON record. That record was the discovered form on `/`, which is correctly MANUAL. Fixed by selecting records by endpoint. The assertions did not change.
3. **CLI POST refused by default.** The CLI's default scope policy allows only GET, HEAD, and OPTIONS. The POST was refused and recorded as a scope denial. This is the intended control. The CLI test supplies a scope policy that explicitly allows POST for the loopback host.
4. **Pinned counts.** Two test files pinned the core count (47) and the supported count (33). Both were updated to 48 and 34 with the reason in a comment. The status count 8 became 9.
5. **Shell error.** A `pkill -f` pattern matched the shell's own command line and killed it (exit -1). Nothing was changed by that command. Ports were rechecked afterwards.

**Limitations (remaining work):**

- Only top-level numeric JSON fields are tested. Nested fields, arrays, strings, enums, and boolean fields are not.
- Discovery does not read JSON field names from scripts. The crawler captures JSON fields only from forms with a JSON `enctype`.
- OpenAPI request-body schemas are not parsed into fields. The parser records content types only (`api_schema.py`).
- Because of the consent rule, automatic discovery alone produces MANUAL candidates for POST fields. Active probing needs a `json_tests` entry written by the operator.
- A 5xx is an unhandled-input signal only. Impact (data exposure, denial of service) is not tested, and the finding text says so.
- The verifier sends the observed value as baseline and the number 2 as the same-type control. The control value is fixed.
- Candidate cap is 3 per scan, at 8 requests each. Concurrency is sequential within the check; rate and concurrency come from the Requester.
- Matrix status vocabulary was not extended. POTENTIAL and REPRODUCIBLE are carried in `result_states` on the row, and the row status is OBSERVATION_ONLY.
- The dashboard is covered through the findings API route (`/api/vf/findings`). A browser rendering test was not run.
- Response bodies are not stored. Evidence holds status codes, exchange IDs, and the payload IDs.
- The check is available on the profiles that already allow reflection checks (standard, deep, lab, safe-active, controlled-active). The quick profile has no active checks.

**Registry counts (measured from code after this stage):** 123 classes (unchanged); core 48 (was 47); supported 34 (was 33); status MANUAL_VERIFICATION_REQUIRED 50 (was 51), PARTIALLY_IMPLEMENTED 9 (was 8), PASSIVE_ONLY 25, PLANNED 23, NOT_IMPLEMENTED 16. `can_confirm` true for: authentication_bypass, bola, configuration, open_redirect, path_traversal. `improper_input_validation` is not among them.

**Reflection behaviour.** `reflection_verification.py` is unchanged. The existing reflection tests pass without modification.

## 19c. Differential comparison and integration corrections

**Status: differential fingerprinting implemented and tested; it is descriptive only. It does not decide any result.** It is a partial feature of the differential methodology. The mission's other parts (state, auth-context, taint, fuzzing, and so on) are not implemented by this section.

**Corrections to the session record (verified this session):**

- The two integration failures recorded earlier (`test_out_of_scope_target_is_refused_before_any_request` and `test_requester_failure_is_inconclusive_not_success`) **do not reproduce**. The integration file ran 21 passed on two consecutive runs at `54ce236`. The root cause of the earlier run is **not identified**; it is not claimed to be fixed by any particular change.
- Gate order confirmed in `vulnforge/engine/json_type_confusion.py`: inside the candidate loop, the scope check (`ctx.authorization.check`) runs before the budget check. Consent is decided when candidates are built (`json_candidates.py`), so an out-of-scope target reports the scope reason.
- The JSON integration was already committed (`ddb6e5a`, `a0f70e3`, `aca6a46`, `8b56587`, `54ce236`). The earlier session note that it was uncommitted was out of date.

**Built (commits listed in the final engineering report for this session):**

- `vulnforge/research/differential.py`: `fingerprint()` reduces a response to status, content type, a digest of the normalized body, body length, a JSON shape (paths and value types, no values), and security headers. Dynamic tokens (UUIDs, timestamps, long hex, token-like values) are normalized before digesting. `compare()` describes differences only. Header values are kept only for a fixed list of security headers; other headers are stored as a SHA-256 digest, so a change is visible but the value is not.
- `vulnforge/tests/test_differential.py`: 8 pure-function tests (normalization, shape, header handling, control-stability helper, timing).
- `vulnforge/research/runner.py`: each JSON observation carries a `fingerprint`; the run record carries a `differential` block with `baseline_vs_control` and `probe_vs_control`.
- `vulnforge/engine/json_type_confusion.py`: each `payload_runs` entry carries that `differential` block into the scan record.
- `vulnforge/research/live.py`: the adapter passes response headers to the runner.
- `vulnforge/tests/test_json_type_confusion_integration.py`: the vulnerable-fixture test now asserts the differential block: baseline and same-type control both 200; probe 500 against control 200; probe body differs after normalization.

**Mistake found and corrected in this session:** I first wrote a `control_stable_with_baseline` field and a test asserting it. It was wrong: the control is a same-type request with a different value (`2` against baseline `7`), so its body is expected to differ. A stability claim needs the same request sent twice, which the runner does not do for the baseline. The field was removed, the comparison was renamed to `baseline_vs_control`, and the test asserts that the field is absent. No stability claim is made.

**Rules kept:**

- A response difference never produces CONFIRMED. The differential block is recorded for description; the existing status-code rule still decides REPRODUCIBLE, POTENTIAL, or INCONCLUSIVE. The status-code rule is unchanged.
- Response bodies are not stored. Only digests, JSON paths and types, and status codes are kept.
- Timing is recorded as information only (`timing_summary`, `decision_use: none`). It is not wired into the scanner record.

**Limitations:**

- The differential block is not used by any verdict, finding, or dashboard view. It appears in the scan record only.
- Only one baseline/control/probe triple is compared per payload. There is no repeated baseline, so run-to-run noise on the baseline is not measured.
- The JSON shape comparison covers the first 200 paths and at most 5 array items per array.
- No differential analysis exists for reflection checks or any other methodology.

**Test totals:** full suite `vulnforge/tests labs`: **451 passed, 0 failed, 1 warning** (about 3 minutes). This is 422 at `4ebdf11`, plus 21 integration tests, plus 8 differential tests.

## 19d. Differential testing stage: stability, comparisons, layers, scanner integration

**Status (honest labels):**

| Area | Status |
|---|---|
| Keyed fingerprints and typed differences | implemented, tested (unit and scanner) |
| Baseline stability (repeated identical requests) | implemented for the JSON type-confusion scanner path, opt-in for state-changing fields |
| Evidence layers and invariants | implemented, tested; enforced on every scanner record |
| Timing differences | **not implemented** (duration is recorded; no timing category is produced) |
| Reflection research family | **not migrated** (kept unchanged on purpose) |
| Dashboard presentation | existing object route and CLI pages only; **no new visual panel** |
| Overall differential methodology | partial |

**Audit (before implementation).** Reused: `Requester` (scope, budget, redirects, timeouts, exchange log), `json_candidates` (discovery and consent), the runner decision functions, the existing `differential` keys the dashboard and CLI collect, the research fixture server. Gaps found: the baseline and control were sent once per payload (duplicate state-changing sends); a single baseline sample could not show intermittent failures; fingerprints had no per-field digests, no raw-versus-normalized split (so token changes could be hidden), and no redirect or timing data; nothing separated the evidence layers.

**New capabilities.**

1. **Keyed fingerprints** (`vulnforge/research/differential.py`). HMAC-SHA256 with a per-process random key that is never stored; digests are comparable only within one run. Raw and normalized body digests are separate. Token-like values have their own digest, so a changed token is reported as `TOKEN_LIKE_VALUE_CHANGED` (security-relevant) and is never normalized away. Header values, cookie values, redirect destinations and response bodies are not stored.
2. **Typed differences.** `compare()` returns categories: `STATUS_CHANGED`, `CONTENT_TYPE_CHANGED`, `REDIRECT_CHANGED`, `TOKEN_LIKE_VALUE_CHANGED`, `JSON_PATH_ADDED`, `JSON_PATH_REMOVED`, `JSON_TYPE_CHANGED`, `JSON_VALUE_CHANGED`, `DYNAMIC_FIELD_VALUE`, `DYNAMIC_PATTERN_ONLY`, `SECURITY_HEADER_CHANGED`, `SET_COOKIE_PRESENCE_CHANGED`, `SIZE_CHANGED`, `BODY_CHANGED`. Each carries `security_relevant`. That flag asks a reviewer to look. It is not a verdict.
3. **Baseline stability** (`vulnforge/research/stability.py`). `collect()` sends `n` identical requests (1 to 4). Retries are allowed only for idempotent methods after a transport error; never after a 5xx; never for state-changing methods. `assess()` labels a request `DETERMINISTIC`, `DYNAMIC_FIELDS` (with the named JSON paths), `DYNAMIC_PATTERN_ONLY`, `STATUS_UNSTABLE`, `CONTENT_TYPE_UNSTABLE`, `REDIRECT_UNSTABLE`, `HEADER_UNSTABLE`, `SHAPE_UNSTABLE`, `TOKEN_LIKE_VALUE_UNSTABLE`, `BODY_UNSTABLE`, `INSUFFICIENT_SAMPLES` or `NOT_MEASURED`. Confidence is `MODERATE` (3 or more usable samples agreeing), `LOW` (2) or `NONE`. `HIGH` is never produced.
4. **Shared baseline and control** (`run_json_candidate`). The baseline and control are sent once per candidate and shared by every payload. Requests per candidate: `2 x samples + 2 x payloads` (probe and repeat). Default: 6 for two payloads (was 8). Probes are **not sent** when the baseline or control is unstable, errored, or not 2xx; each payload is then INCONCLUSIVE with the reason recorded.
5. **Evidence layers** (`vulnforge/research/layers.py`). Every scanner record carries `raw_observation`, `fingerprint`, `differential` (decision_use: none), `hypothesis`, `reproduction`, `validated_finding` and `verdict`. `check_layers()` enforces: no CONFIRMED; every unhandled result is backed by a 5xx observation; no stored response body; differentials never set a verdict. The record's `layer_violations` must be empty, and every E2E test asserts that.
6. **Scanner option.** `json_tests` entries accept `stability_samples` (1 to 4; default 1). A value above 1 is an explicit opt-in to repeat a state-changing request. Invalid values are refused with a reason and no request.
7. **Live adapter** (`vulnforge/research/live.py`). Passes headers, duration and redirect hops, and reads Content-Type case-insensitively.

**Behaviour changes (intentional; disclosed).**

- Per-candidate request count at the default is 6 (was 8). The integration tests pinned the old number; the constant moved to 6 and the expected status sequence to `[200, 200, 500, 500, 500, 500]` (vulnerable) and `[200, 200, 400, 400]` (patched). The assertions were changed to the new, verified request sequence. No assertion was weakened.
- A probe whose baseline or control is not 2xx is no longer sent (it could not be decided). Requests saved; verdicts unchanged.
- The verdict rule is unchanged: 5xx on a 2xx control, repeated within the run, decides REPRODUCIBLE; a single 5xx decides POTENTIAL. No threshold was changed.

**Files changed (this stage).**

| File | Change |
|---|---|
| `vulnforge/research/differential.py` | keyed digests, typed differences, token and redirect handling, dynamic-path exclusion |
| `vulnforge/research/stability.py` (new) | sampling, retry policy, assessment labels, confidence |
| `vulnforge/research/layers.py` (new) | evidence layers and invariant checks |
| `vulnforge/research/runner.py` | `run_json_candidate`; `run_json_type_confusion` is now a wrapper over it; reflection code untouched |
| `vulnforge/research/json_candidates.py` | `stability_samples` parsing and `Candidate.stability_samples` |
| `vulnforge/research/live.py` | headers, duration, redirect hops |
| `vulnforge/engine/json_type_confusion.py` | shared candidate path, cost by sample count, summary and layers on every record |
| `vulnforge/engine/vulnerability_registry.py` | method description mentions stability (text only; matrix regenerated) |
| `labs/research_fixture.py` | eight deterministic modes: dynamic, intermittent-baseline, drift-shape, redirect-on-error, partial-shape, auth-gated, slow, header-drift |
| `vulnforge/tests/test_differential_classification.py` (new) | 18 tests |
| `vulnforge/tests/test_stability.py` (new) | 24 tests |
| `vulnforge/tests/test_research_stage.py` (new) | 17 tests |
| `vulnforge/tests/test_differential_scan_e2e.py` (new) | 19 tests (scanner, store, dashboard route, CLI) |
| `vulnforge/tests/test_json_type_confusion_integration.py` | request-count constants and expected status sequences (see above) |
| `docs/COVERAGE_MATRIX.md` | regenerated from `render_coverage_markdown()` (one line changed) |

**Commits (this stage, on `phase2-foundation`).**

- `c675328` research: keyed differential fingerprints with typed, security-flagged differences
- `8d9a231` research: baseline stability sampling and assessment
- `c75549c` research: shared baseline and control, stability-gated probes, evidence layers
- `296075a` scanner: stability option, layers and summary through the normal scan
- this report commit (see final message)

**Scanner execution evidence.** Live CLI run (not a test): `python -m vulnforge scan http://127.0.0.1:9120/ --lab --yes --scope scope.json --auth auth.json --db cli.db --out out --json` against the fixture in `dynamic` mode, with `stability_samples: 3`. Exit code 0. Files in `/home/user/evidence/differential/` (outside the repository): `cli_scan.json`, `cli.db`, `auth.json`, `scope.json`, `out/`.

- Requests recorded: 10 POSTs: baseline 200 x3, control 200 x3, probe 500, repeat 500 (JT-01), probe 500, repeat 500 (JT-02).
- Baseline stability: `DYNAMIC_FIELDS`, confidence `MODERATE`; named dynamic path `$.seq`.
- Result: `REPRODUCIBLE` (status EXECUTED). Matrix row: `OBSERVATION_ONLY`.
- Stored finding: `Repeatable server error for an unexpected JSON type`, medium, `REPRODUCED` (LIKELY). Never VERIFIED.
- Layer violations: none. Scope denied: 0.

**Dashboard verification (live HTTP).** `uvicorn vulnforge.dashboard:app` on 0.0.0.0:9060 against `cli.db` (process stopped afterwards). `GET /api/vf/scans/vf-2314738f1400/objects/differentials` returned 200 with 3 items (`layers.differential`, `payload_runs[0].differential`, `payload_runs[1].differential`). `GET .../objects/tests` returned 200, with `baseline_stability` = `DYNAMIC_FIELDS` on the JSON record. Saved as `dash_differentials.json`, `dash_tests.json` in the evidence folder. The check for `lab-token` and `Set-Cookie` in those files returned 0 matches.

**Test totals.** Full suite `vulnforge/tests labs` at `296075a`+: **529 passed, 0 failed, 1 warning** (244 s). Previous stage: 451. The 78 new tests: classification 18, stability 24, stage 17, E2E 19. Targeted runs before the full run: 52, 59 and 142 passed, with the one failure in the stage file fixed.

**Failures found and resolved in this stage.**

- A probe error crashed the differential step (`None.get`). Fixed: no comparison is made for a probe without a usable response.
- The runner did not populate the top-level `observations` list used by the layer checks. Fixed.
- A shadowed duplicate `decide_type_confusion` (the old definition survived the edit). Found by pyflakes, removed.
- A probe was sent after a failed baseline. Fixed: blocked with a reason.
- The stability reason said "non-2xx" when the stability label was the more specific cause. Reordered.
- A weak `or` assertion in the dynamic-field test. Replaced with exact assertions.
- An early draft labelled a control "stable" against a different-value baseline. Removed; no stability claim is made from it.
- Earlier-state claim corrected: the integration file's old "2 failures" do not reproduce (see 19c).

**Process note.** Once, `git reset -q` (index only, no `--hard`) was used to unstage my own paths after a failed commit attempt. It did not change any file content. I will not use reset again in this repository.

**Known limitations.**

1. Stability is measured only on the JSON scanner path, and only when the operator opts in. The default of one sample reports `NOT_MEASURED`, because repeating a state-changing request needs consent.
2. The repeat probe re-sends the same state-changing payload. It is a deliberate reproducibility step, not a duplicate by accident, but it is still a second state-changing request.
3. `collect()` supports retries for idempotent methods, but no production caller uses it. It is covered only by unit tests.
4. Differences never produce a finding or a verdict. They are recorded only.
5. Confidence labels are rules over sample counts, not statistics. No `HIGH`.
6. Digests use a per-process key. They cannot be verified after the process exits.
7. JSON shape is bounded to 200 paths and 5 array items per array; truncation is flagged.
8. "Randomized responses" are modelled with deterministic counters, not random values.
9. Large arrays and nested structures are covered by unit tests only, not by a fixture.
10. Authentication-dependent responses are covered only as a header-gated response. Session refresh is not modelled.
11. The probe is compared with the control and the baseline. Repeated control observations are assessed for stability, but no pairwise difference record is produced for them. Repeated probe observations are recorded, not compared.
12. The dashboard shows the records through the existing objects route and CLI pages (JSON). There is no new visual panel.
13. The reflection research family does not use stability or differential analysis. Its behaviour is unchanged.

**Remaining unimplemented requirements (from this brief).**

- Timing-difference classification where measurement quality permits.
- Pairwise differences for repeated control and probe observations.
- A dashboard presentation panel for stability, confidence and inconclusive comparisons.
- Migration of the reflection family onto the shared sampling and layer model.
- A random-value fixture (the deterministic counter modes are used instead).

This is not a production-ready claim. The differential methodology remains partial, and no further methodology has been started.

## 20. Commits on `phase2-foundation` (not merged, not pushed)

`e01178b` reflected input (batch 4 part 1) · `7016840` path traversal and exposed files (batch 4) · `73d0091` canary audit · `edfa469` plugin API docs · `3bec08e` auth identity probe (batch 5) · `2eabe35` endpoint correlation (batch 6) · `be85332` dashboard hardening and scanner resilience (batch 7) · `2923a7d` central class selection (batch 8 prep) · `b22cf49` assessment agent (batch 8) · `d1f6918` assessment lifecycle, approval gate, dashboard view (batch 9) · `da9840b` report for batch 9 · `a716d0f` CWE catalogue import (intelligence part 1) · `e6a21b0` report for the CWE stage · `dce5f4a` approval race fix · `1bed0cb` payload research engine slice · `6d34c43` report for the slice · `61cf488` awaitable sender and live JSON adapter (batch 11 follow-up) · `4ebdf11` report for batch 11 follow-up · `a0f70e3` JSON discovery, repeat probe, request URL · `ddb6e5a` JSON check integrated under improper_input_validation · `aca6a46` integration tests.
