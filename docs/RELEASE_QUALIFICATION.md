# Release qualification gate

## Current release status
**NOT QUALIFIED for unrestricted real-world use.** This document is a gate, not a claim that the gate has passed. A passing unit suite or a successful local demonstration does not establish production readiness.

## Required gates

| Gate | Evidence required | Pass condition |
|---|---|---|
| Source reconciliation | Reconciled diff, preserved main history, complete source manifest | All Arena changes reviewed; no lost main commits; no unexplained staged/untracked changes |
| Security/privacy | Secret scan, body-storage audit, redaction tests for browser, BOLA and SQL modules | No credentials or unnecessary sensitive response bodies persisted in DB, logs, reports or exports |
| Authorization | Scope, host/path/method, redirect, DNS/IP, expiry, rate/budget and emergency-stop tests | Every active request passes the central Requester; out-of-scope and state-changing requests fail closed |
| Browser isolation | Browser route, WebSocket, service-worker, download, cross-origin and request-cap tests | All network requests are governed; unsupported Playwright behavior aborts the workflow |
| Vulnerability verification | Positive and patched fixtures with negative controls | Findings require repeatable, class-specific proof; candidates remain candidates |
| Independent accuracy | Evaluator-owned ground truth and scorecard | At least 10 vulnerable cases, 10 patched controls, 2 applications and 2 classes; zero false positives and zero missed findings in the qualification sample; all cases conclusive |
| Reliability | Timeout, cancellation, malformed response, redirect loop, budget exhaustion, DB failure and restart tests | No unsafe fallback; partial scans are marked incomplete; evidence integrity remains verifiable |
| Performance | Repeatable benchmark with page count, request count, latency, memory and CPU recorded | Agreed resource ceilings met on a documented reference host; no unbounded growth |
| Staging pilot | Written authorization, exact scope, test identities, monitoring, rollback and incident contact | Successful low-rate pilot; no customer-data extraction; reviewer signs off |

## Rules for interpreting results
- Missing, skipped, blocked, unsupported and inconclusive tests are not clean results.
- Candidate signals are not verified findings.
- A benchmark pass applies only to the exact versions, scope, identities, profiles and vulnerability classes tested.
- Lab qualification is not staging qualification. Staging qualification is not a blanket authorization for public targets.
- Do not publish "zero false positives" or "real-world ready" without a sufficiently diverse, independently adjudicated sample.

## Current known blockers
- The full Arena working-tree snapshot has not yet been reconciled into this branch.
- Live browser discovery is newly integrated and requires real Playwright CI execution.
- Framework source hints are conservative and incomplete; route prefixes, dynamic registration, framework conventions and semantic/data-flow analysis still need coverage.
- BOLA verification requires explicitly configured synthetic identities and owner-bound test objects; it does not infer authorization truth from route discovery alone.
- Independent scorecard code exists, but no evaluator-owned benchmark dataset or staging results have been supplied.
- No authorized staging pilot has been performed.

Release remains blocked until every required gate has evidence and reviewer approval.
