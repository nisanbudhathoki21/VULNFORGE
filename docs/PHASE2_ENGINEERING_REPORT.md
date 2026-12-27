# VULNFORGE Phase 2 engineering report (Batches 1–4)

Status: **Batches 1–4 complete for their scoped checks. Batches 5–10 not started.** This report covers only the work that is implemented, tested, and listed below.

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
