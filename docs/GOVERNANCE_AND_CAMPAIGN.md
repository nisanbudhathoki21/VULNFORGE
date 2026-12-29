# Governance and campaign foundation

Status: implemented and tested offline. Not connected to the existing assessment
runtime or the dashboard yet. No specialist agent for web, API, or exploitation
work exists in this foundation.

## Modules (new)

| Module | Purpose |
|---|---|
| `vulnforge/governance/audit_chain.py` | Append-only, SHA-256 hash-chained JSONL audit log per engagement. Redacts secret-looking keys. `verify()` detects edits, deletions, reordering, insertions, and foreign-engagement records. |
| `vulnforge/governance/approvals.py` | Human approval gate. Only `kind=human` can decide. An approver cannot decide their own request. Approvals bind to one action class and one target, and are consumed once. Every step is audited. |
| `vulnforge/campaign/opplan.py` | Versioned objective DAG. Stable IDs, dependencies, stale-revision rejection, frozen active/completed/cancelled objectives, evidence-required and independently verified completion. `validate_proposal()` validates model-generated plans. |
| `vulnforge/campaign/director.py` | Campaign Director. Runs the ready frontier through explicitly registered specialists. Enforces budget, pause/resume, emergency stop, approvals, failure containment, and independent verification. |
| `vulnforge/campaign/knowledge.py` | Provenance-aware graph. Observation → hypothesis → verification → finding. Findings only come from reproduced verifications by a different actor. Refuted hypotheses cannot be promoted. Engagement-scoped. |

## Rules enforced in code (tests in `vulnforge/tests/test_governance_campaign.py` and `test_knowledge_graph.py`)

- An agent or model cannot approve an action (`test_agent_cannot_approve_its_own_action`).
- An approval covers one action and one target, and is single-use (`test_approval_is_bound_to_target_and_single_use`).
- Consequential action classes wait for a consumed human approval (`test_consequential_action_runs_only_with_consumed_human_approval`).
- Stale plans are rejected (`test_stale_revision_is_rejected`).
- Invalid or model-proposed plans are rejected (`test_invalid_model_proposals_are_rejected`).
- Completion needs evidence and an independent verifier (`test_completion_requires_evidence_and_independent_verifier`).
- A specialist crash blocks only its own objective (`test_specialist_failure_is_contained_and_run_recovers`).
- Budget exhaustion stops the run cleanly (`test_budget_exhaustion_stops_run_cleanly`).
- Emergency stop is final for a run (`test_emergency_stop_halts_before_next_step`, `test_stopped_run_cannot_be_resumed`).
- Pause and resume continue from the same point (`test_pause_then_resume_continues_from_same_point`).
- An unverified or self-verified result never completes an objective (`test_unverified_or_self_verified_result_does_not_complete`).
- Unverified hypotheses never become findings (`test_hypothesis_cannot_become_finding_without_verification`).

## Known limits

- The audit chain is tamper-evident, not tamper-proof. Whoever can write the file can rebuild the chain. Anchoring the head hash outside the file is an operator task, not done here.
- Scope enforcement for the director depends on the caller. Network scope is still enforced by the existing `Requester` and `AuthorizationContext`; the director does not open connections.
- Approval identities are asserted by the caller. There is no authentication layer for approvers yet.
- No LLM is connected. The model-proposal path is validated, but no model produces proposals.
- Not yet connected to the existing `agent/` runtime, the SQLite store, or the dashboard.
