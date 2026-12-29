# Reflected XSS investigation: research notes and measured results

Scope: the Web/API engine's reflected-XSS specialist (`vulnforge/webapi/xss.py`, `xss_suite.py`,
`html_context.py`, `browser.py`, `source_intel.py` and its language analyzers). All evidence below comes from
local, intentionally vulnerable labs (`labs/xss/app.py`, `labs/xss/node_app.js`). Nothing here is a
real-world accuracy or readiness claim.

## 1. What the engine does for one parameter

1. **Canary.** A unique nonce (no markup characters) is sent alone. Every reflection of the nonce is located
   exactly, and its output context is determined by the HTML-context analyzer. Probe-derived reflections are
   not used as independent contexts (an earlier attempt that did this produced spurious `attr_name`
   contexts and was removed).
2. **Candidates.** Context-specific payloads carry the nonce and an inert-marker check. Each candidate is
   sent through the governed Requester and rendered in the Chromium execution validator. A candidate
   counts as *executed* only when the marker is observed by the browser (`hits`), not because the text
   appears in the body.
3. **Controls.**
   - Encoded-markup negative control: the same markup, HTML-encoded. If this executes, the validator is
     faulty and the result is Inconclusive, never trusted.
   - Plain-text control: a non-markup value, to confirm the request path works.
4. **Policy.** The response is replayed under the recorded headers, including Content-Security-Policy. A
   candidate that is blocked only when the CSP is in force is classified Mitigated, with a what-if run
   that ignores the CSP to show the execution path.
5. **Replay.** A Confirmed result must reproduce on replay of the winning candidate. If it does not, it is
   downgraded to Probable.

Classes: Confirmed, Mitigated, Probable, Inconclusive, Rejected. **Reflection without executed
markup is never Confirmed.** Ordinary text reflection is Rejected.

## 2. Investigation expansion

- Related endpoints are found through the shared `InvestigationGraph`: `same_parameter`,
  `same_endpoint`, and `shared_render_sink` edges.
- Each affected route is verified separately with its own evidence file (`VF-XSS-NNNN.json`) and
  body hash.
- Root causes are grouped by the shared unsafe sink (for example `layout`, `renderPage`) and reported
  separately from the instances they affect. Instances are not reported as unrelated vulnerabilities.
- Follow-ups are capped (`max_follow_ups`) and are recorded as graph edges.

## 3. Source intelligence

- Python: AST analysis (`source_intel.py`) of route tables and helper functions.
- Node/Express: lexical analysis (`source_js.py`) with helper-parameter taint, newline-terminated string
  handling, and named inline handlers (`<inline GET /path>`).
- PHP: lexical analysis (`source_php.py`) with helper-parameter taint. **PHP is not installed in this
  environment; PHP results are predictions and are not executed or measured.**
- Unsupported patterns (dynamic routing, template engines outside the analyzed set, string-built HTML
  across files) are not analyzed. Source flags are advisory; the runtime validator decides the class.

## 4. Label correction (disclosure)

The first scored run of the Python suite reported root-cause exactness of **15/17**. The two mismatches were:

- `/api/v1/csp-unsafe`: the ground-truth label said `cspu_v1`, but the route actually calls `layout()`.
  The label was wrong, not the engine.
- `layout`: 6 instances were measured against 5 expected. The expected count was 5 only because the
  mislabelled `csp-unsafe` route had been left out of the `layout` group. Fixing that label brings the
  expected count to 6.

The label in `labs/xss/expected.json` was corrected to `layout` **after** that run, and the correction is
recorded in the file's `notes` field. The corrected label was then scored in later runs. The 15/17 figure
must therefore be read as "scored against the original label, which was wrong for one route", not as an
independent measurement. The corrected result (16/16 exact) is a consequence of fixing a label, not of a
change to the engine.

## 5. Measured results (local labs only)

Acceptance run: `scripts/run_xss_acceptance.py --out /home/user/audit/xss-acceptance-run3`. All 12
checks pass; exit 0. Earlier runs (run1 and run2) also passed after the label correction.

| Lab | Entries | Confirmed | Mitigated | Probable | Inconclusive | Rejected | TP | FP | FN | TN | Precision | Recall | Reproduction | Root causes exact | Source precision / recall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Python (`labs/xss/app.py`) | 27 | 20 | 1 | 0 | 0 | 6 | 21 | 0 | 0 | 6 | 1.0 | 1.0 | 1.0 | 16/16 | 0.875 / 1.0 |
| Node (`labs/xss/node_app.js`) | 7 | 5 | 1 | 0 | 0 | 1 | 6 | 0 | 0 | 1 | 1.0 | 1.0 | 1.0 | 4/4 | 1.0 / 1.0 |

Source flags on the Python lab: 24 endpoints flagged, 21 runtime-true, 3 not runtime-confirmed. Those 3
are source-level false alarms (the sink is present but the runtime does not execute it).

Interpretation limits:

- The ground truth was written by the same author as the labs, before the investigation ran. These
  numbers measure agreement with those labels, not independent accuracy.
- **False positives = 0 and false negatives = 0 are measured on this lab set only.** They are not a
  guarantee for other applications, frameworks, or browsers.
- The lab set is small (27 + 7 entries) and was built around the patterns the engine handles.

## 6. Repeatability

- Earlier 19-route Python set (before the 8 extra routes): `xss-run1` and `xss-run2` gave identical
  counts (13 Confirmed, 1 Mitigated, 5 Rejected; 91 requests each). `xss-run3` used the clean-canary
  approach and gave 13/1/5 with 108 requests.
- 27-route Python set: acceptance runs 2 and 3 both gave 20 Confirmed, 1 Mitigated, 6 Rejected (same
  classification and root-cause results).
- Node set: suite run and acceptance run 3 agree (5 Confirmed, 1 Mitigated, 1 Rejected).
- Repeated runs are not yet a statistical accuracy study. The run count is small and the labs are
  deterministic, so these runs mainly confirm stability, not accuracy.

## 7. Known issues and changes

- **Budget and emergency-stop behavior changed in this milestone.** Previously, `ScanAborted` escaped
  `investigate()` as an exception. Now the run returns a summary with `aborted` set. The route in progress
  is recorded as Inconclusive ("scan aborted before a verdict"), no further routes are tested, and the
  specialist returns `inconclusive`. A Director run cannot treat an aborted run as completed or
  confirmed.
- The verifier (`verify_summary`) now fails closed: a positive finding without an `evidence_file` path
  is rejected.
- Playwright is used through `vulnforge/webapi/browser.py`. The environment used Chromium 161.0.8219.4.
  Playwright is not yet declared in `requirements/dev.in` (see the milestone report).
- The Python suite's 27-entry ground truth includes harder variants (entries 20–27); the core set is the first 19.

## 8. Commands

```
python scripts/run_xss_acceptance.py --out <dir> [--labs python,node] [--budget 3000]
python scripts/run_web_acceptance.py --out <dir>        # BOLA acceptance (unchanged)
python -m pytest vulnforge/tests/test_webapi_xss.py vulnforge/tests/test_webapi_browser.py -q
```

Set `VULNFORGE_REQUIRE_OPTIONAL=1` to make missing Playwright, Chromium, or Node fail the run rather than skip.

## 9. Regression record

- Full suite (`pytest vulnforge/tests labs`, Python 3.12, Chromium 161.0.8219.4, `VULNFORGE_REQUIRE_OPTIONAL=1`):
  **801 passed, EXIT=0**, 29m11s. Log: `/home/user/audit/stage1-results/xss-regression/pytest.log`,
  JUnit: `.../junit.xml`.
- The run before the last two test edits (3 tests changed) recorded 798 passed and 1 failed. The failure
  was an outdated assertion (`.js` must be refused), not a product defect. It was replaced with
  `test_source_intel_refuses_unsupported_source_types` and `test_source_intel_analyses_javascript_and_php_files`.
  The XSS acceptance demo test (`test_reproducible_xss_acceptance_demo_passes`) was added at the same time.
