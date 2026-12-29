# Independent validation protocol

## Purpose
The scorecard compares reports to ground truth maintained by an evaluator who is independent of the scanner run. It measures only the exact benchmark cases and target versions supplied.

## Manifest
Use schema `vulnforge-independent-ground-truth/v1`. Each case records a unique case ID, target ID, vulnerability class, expected state (`VULNERABLE` or `PATCHED`), a ground-truth evidence reference, and evaluator identity. Keep this manifest outside the scanner and do not send expected labels to the scanner during a run.

## Scoring rules
- Only a VERIFIED finding for the matching class is a detection.
- A VERIFIED finding on a PATCHED case is a false positive.
- A VULNERABLE case counts as a false negative only when the relevant check executed and the matrix says TESTED_CLEAN.
- A PATCHED case counts as a true negative only when the relevant check executed and the matrix says TESTED_CLEAN.
- Blocked, unsupported, missing, observation-only and inconclusive cases are never counted as clean; they remain untested or inconclusive.
- Candidate signals on patched controls are separately reported and force `REVIEW_CANDIDATE_SIGNALS` until an evaluator adjudicates them.
- The scorecard reports TP/FP/TN/FN, precision, recall, false-positive rate and case coverage.

## Qualification
Default minimum sample gates require at least 10 vulnerable cases, 10 patched controls, 2 target applications and 2 vulnerability classes. A PASS is labelled `PASS_FOR_TESTED_CASES_ONLY`; it is not a claim of zero false positives or universal accuracy. Isolated-lab results do not qualify staging or production. Any external pilot requires written authorization and a separately prepared evaluator-owned truth set.

## Reproduction
Run `python -m vulnforge.validation.scorecard --ground-truth ground-truth.json --reports reports/*.json --output scorecard.json`.
