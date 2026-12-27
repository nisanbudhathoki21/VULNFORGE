# VULNFORGE Phase 2 engineering report (Batches 1–3)

Status: **Batches 1–3 complete. Batches 4–10 not started.** This report covers only the work that is implemented, tested, and listed below.

## 1. Baseline and environment

- Source inspected: GitHub `main` at `44baea0` (the latest commit on the remote; no newer commits were visible).
- Local Windows working tree: not accessible from this environment. Changes that exist only there (including the reported 200-test baseline and import-error reporting) are not reflected here and must be reconciled before merging.
- Test environment: Linux sandbox, Python 3.13.18. Windows 11 was **not** tested.
- Baseline on `main`: 199 passed. After Batches 1–2: 263 passed (199 existing + 64 new). After Batch 3: **289 passed** (199 existing + 90 new), 0 failed.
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

- Roadmap: 121 items from the Phase 2 specification. 44 map to existing classes and inherit their status. 77 are new rows with a declared status.
- **No class is claimed as fully IMPLEMENTED.** Even BOLA and open redirect are narrow verifiers, not full coverage of their families.

## 5. Tests added

| File | Tests | What it covers |
|---|---:|---|
| `test_plugin_framework.py` | 27 | metadata validation, load issues, isolation, request violation, output validation, state cap, duplicates, gate |
| `test_lifecycle_and_identity.py` | 23 | legacy mapping, promotion rules, fingerprints, duplicate splitting |
| `test_coverage_registry.py` | 13 | statuses, roadmap integrity, honest labels, outcome mapping, committed doc sync |
| `test_plugin_pipeline.py` | 1 | end-to-end passive scan records executions and persists them in the report |
| `test_passive_content_plugins.py` | 26 | Batch 3: positive, negative, ambiguous, malformed and redaction cases for the four new passive plugins; real `ScanContext` check |

Modified existing tests: 4 files, 7 assertions (listed in section 3).

## 6. Security considerations

- Passive plugins are prevented from sending requests (runtime exchange-count check). This is a detection, not a sandbox: a plugin written in-process could still make network calls that bypass the Requester. Process-level isolation is not implemented.
- Plugin error messages are redacted and truncated before storage.
- Active plugins cannot run through the passive pipeline. The authorization gate is implemented and tested, but no active plugin exists yet.
- No scanner-self-security review (batch 7) was performed in this work.

## 7. Known limitations

- Batches 4–10 are not implemented: no new active verifiers, no new labs, no AI integration, no dashboard changes, no new report formats.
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
