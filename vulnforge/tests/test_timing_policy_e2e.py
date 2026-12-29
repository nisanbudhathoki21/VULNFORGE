"""P1 timing sample policy through the normal scan path (run_scan, requester, store).

Timing needs an explicit operator policy (timing_samples 5 to 12) and repeated state-changing requests
(repeat_state_changing). Without them, timing is NOT_MEASURED. Timing labels never change a result or create a finding.
"""
from __future__ import annotations

from vulnforge.core.models import STATUS_LIKELY, STATUS_VERIFIED
from vulnforge.tests.test_differential_scan_e2e import _findings, _scan, _posts, lab  # noqa: F401  (lab is a fixture)

TYPE = "json-type-confusion"


def _spec(port, **extra):
    spec = {"url": f"http://127.0.0.1:{port}/api/item", "method": "POST", "field": "id", "baseline": 7,
            "content_type": "application/json"}
    spec.update(extra)
    return spec


def _runs(ctx):
    return [r for t in ctx.tests if t.get("type") == TYPE for r in t.get("payload_runs", [])]


def _json_finding_statuses(ctx):
    return [f.status for f in _findings(ctx) if "unexpected JSON type" in f.title]


def test_authorized_timing_is_classified_through_the_scan_path(lab):  # noqa: F811 (pytest fixture parameter)
    """timing-leak: the unexpected-type probe is a slow 500 (about 250 ms); the same-type control is fast (about 3 ms).

    timing_samples is 7 (was 5). Control and baseline get 7 samples, so one or two load-spike outliers can be trimmed
    and the group still meets min_samples=5. The minimum and all thresholds are unchanged.
    """
    port = lab("timing-leak")
    result = _scan(port, auth_data={"json_tests": [_spec(port, timing_samples=7, repeat_state_changing=True)]},
                   request_timeout=5.0)
    ctx = result.context
    runs = _runs(ctx)
    assert len(runs) == 2
    for run in runs:
        assert run["timing"]["label"] == "TIMING_SHIFT_CANDIDATE", run["timing"]["label"]
        assert run["timing"]["decision_use"] == "none"
        assert run["timing"]["counts"]["control_usable"] == 7 and run["timing"]["counts"]["probe_usable"] == 8
        assert run["result"] == "REPRODUCIBLE_UNHANDLED_INPUT"       # the status rule decided, not the timing
    # Accounting: 2*7 shared + 2 payloads x (7 probes + 1 repeat) = 30 reserved, and exactly 30 reached the server.
    t = [x for x in ctx.tests if x.get("type") == TYPE][0]
    assert t["budget_limit"] == 30 and t["sent"] == 30
    assert len(_posts(ctx)) == 30
    assert _json_finding_statuses(ctx) == [STATUS_LIKELY]           # never VERIFIED; timing adds nothing


def test_timing_is_not_measured_unless_the_operator_asks(lab):  # noqa: F811 (pytest fixture parameter)
    port = lab("timing-leak")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port)]}, request_timeout=5.0).context
    runs = _runs(ctx)
    assert runs and all(r["timing"]["label"] == "NOT_MEASURED" for r in runs)
    assert len(_posts(ctx)) == 4                                    # no timing samples, no repeats


def test_timing_samples_below_the_minimum_are_refused_with_the_reason(lab):  # noqa: F811 (pytest fixture parameter)
    port = lab("timing-leak")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port, timing_samples=4, repeat_state_changing=True)]}).context
    refused = [t for t in ctx.tests if "timing_samples" in (t.get("reason") or "")]
    assert len(refused) == 1 and refused[0]["status"] == "NOT_RUN"
    assert "from 5 to 12" in refused[0]["reason"]
    assert _posts(ctx) == []


def test_timing_sampling_respects_the_request_budget_before_any_probe(lab):  # noqa: F811 (pytest fixture parameter)
    """The plan needs 22 requests. With 20 available, the candidate is skipped before the first POST."""
    port = lab("timing-leak")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port, timing_samples=5, repeat_state_changing=True)]},
                budget=20).context
    t = [x for x in ctx.tests if x.get("type") == TYPE][0]
    assert t["status"] == "NOT_RUN" and "request budget: 22 needed" in t["reason"]
    assert _posts(ctx) == []


def test_timing_sampling_at_seven_samples_is_refused_before_any_probe_when_budget_is_29(lab):  # noqa: F811
    """The 7-sample plan needs 30 requests (2*7 + 2 payloads x (7 probes + 1 repeat)). With 29, nothing is sent."""
    port = lab("timing-leak")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port, timing_samples=7, repeat_state_changing=True)]},
                budget=29).context
    t = [x for x in ctx.tests if x.get("type") == TYPE][0]
    assert t["status"] == "NOT_RUN" and "request budget: 30 needed" in t["reason"]
    assert _posts(ctx) == []


def test_timing_shift_on_a_handled_status_never_creates_a_finding(lab):  # noqa: F811 (pytest fixture parameter)
    """timing-only: the unexpected-type probe is slow but handled (400). Timing may show a shift; it must not be a finding."""
    port = lab("timing-only")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port, timing_samples=5, repeat_state_changing=True)]},
                request_timeout=5.0).context
    runs = _runs(ctx)
    assert runs and all(r["result"] == "NOT_REPRODUCED" for r in runs)
    # Measurement can be noisy on a real network, so either outcome is accepted here; the claim under test is "no finding".
    labels = [r["timing"]["label"] for r in runs]
    assert all(l in {"TIMING_SHIFT_CANDIDATE", "MEASUREMENT_UNRELIABLE"} for l in labels), f"actual timing labels: {labels}"
    assert all(r["timing"]["decision_use"] == "none" for r in runs)
    assert _json_finding_statuses(ctx) == []


def test_one_slow_observation_is_trimmed_and_is_not_a_timing_candidate(lab):  # noqa: F811 (pytest fixture parameter)
    """timing-spike: the first unexpected-type probe takes about 400 ms, the rest are fast. Six samples leave five."""
    port = lab("timing-spike")
    ctx = _scan(port, auth_data={"json_tests": [_spec(port, timing_samples=6, repeat_state_changing=True)]},
                request_timeout=5.0).context
    runs = _runs(ctx)
    assert runs
    for run in runs:
        assert run["timing"]["label"] == "NO_SHIFT_DETECTED", run["timing"]["label"]
    assert _json_finding_statuses(ctx) == [STATUS_LIKELY]
    assert STATUS_VERIFIED not in _json_finding_statuses(ctx)
