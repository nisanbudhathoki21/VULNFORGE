# Testing model

## Current regression coverage

The pytest suite covers target normalization, centralized request/scope/budget behavior, crawler cancellation/error outcomes, emergency stop, passive intelligence/report persistence, loopback BOLA, CORS, and open-redirect verification, CORS allowlist and fixed-redirect negative controls, methodology cards, no-follow redirect behavior, redaction, canonical phases, schema versioning, guarded Repeater scope/consent/host-change checks, history/view/JSON-and-text diff, JSON OpenAPI/Swagger parsing, scope refusal for linked external schemas, unsupported YAML skip behavior, response-backed live-state classification, severity-profile registry selection, unsupported-class truthfulness, and legacy-status demotion.

Run:

```bash
python -m compileall -q vulnforge
python -m pytest -q
```

## Not yet covered

There is no per-class vulnerable/secure/adversarial fixture suite for XSS, SQLi, SSRF, traversal, file upload, CSRF, JWT/OAuth, WebSocket, business logic, or race conditions. CORS and open-redirect suites are intentionally narrow and do not validate downstream browser/user impact. There is no detection benchmark reporting true/false positives/negatives, precision, recall, or evidence completeness. Browser, dashboard, API, external adapter, real resume, retest, and performance suites do not exist yet.

## Gate for a new detector

Before enabling a vulnerability class, add a harmless loopback positive fixture, secure negative fixture, scanner-adversarial fixture, scope/budget/stop cases, redaction case, test/evidence linkage, independent verifier, and coverage label. Do not infer detector quality from one positive fixture or from alert count.

## Skip policy (Stage 1)

- **Optional components fail in CI, they do not skip.** With `VULNFORGE_REQUIRE_OPTIONAL=1` (set in CI), a missing
  Playwright, Chromium, Node.js, or FastAPI is a test failure. Implemented in `vulnforge/tests/_optional.py`.
- **Platform limitations may skip, with an allowlist entry.** `scripts/check_skips.py` reads the JUnit report and fails
  on any skip whose reason is not allowlisted for that platform. Current Windows allowlist:
  - `POSIX mode bits:` the tests check POSIX file mode bits. Windows uses NTFS ACLs. The keyring ACL is reported as
    `NOT_VERIFIED_ON_WINDOWS` and covered by `test_windows_reports_that_the_owner_only_acl_was_not_verified`.
  - `POSIX SIGINT delivery:` the interruption test sends SIGINT to a child process. This harness has no Windows
    equivalent, so Windows interruption behaviour is NOT tested. It is an open item.
- The Linux allowlist is empty. Any Linux skip fails CI.


## Timing e2e request budget (revised in Stage 1)

`test_timing_policy_e2e.py::test_authorized_timing_is_classified_through_the_scan_path` uses `timing_samples=7`
(previously 5). The reason is in the test docstring: with exactly `min_samples` (5) control observations, one trimmed
load spike made the control group insufficient. Thresholds, the minimum, and every label rule are unchanged.

Budget, from `research/json_candidates.sampling_plan` (`max_requests = 2n + payloads x (probes + repeat)`, where
`n = max(stability_samples, timing_samples)`, `probes = max(1, timing_samples)`, `repeat = 1`):

| timing_samples | baseline + control | probes + repeat per payload (2 payloads) | max requests |
| --- | --- | --- | --- |
| 5 (previous) | 10 | 12 | 22 |
| 7 (current) | 14 | 16 | 30 |

Safety: the sample count is still bounded by `MAX_TIMING_SAMPLES` (12), the plan is reserved against the scan's request
budget before the first POST, and a budget of 29 refuses the candidate with no request sent (test
`test_timing_sampling_at_seven_samples_is_refused_before_any_probe_when_budget_is_29`). The e2e test asserts that exactly
30 requests reached the server. The 5-sample budget test is kept unchanged.
