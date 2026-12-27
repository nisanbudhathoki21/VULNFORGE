"""Timing analysis: noise controls, outliers, sample minimums, and the rule that timing never confirms anything."""
import pytest

from vulnforge.research.timing import TimingPolicy, analyse, group_stats, trim_outliers


def _obs(values, prefix="ex"):
    return [(float(v), f"{prefix}-{i}") for i, v in enumerate(values)]


FAST = [5.0, 5.2, 4.9, 5.1, 5.0, 5.3, 4.8, 5.1]
SLOW = [300.0, 305.0, 298.0, 302.0, 301.0, 299.0, 303.0, 300.5]


def test_clear_shift_with_clean_groups_is_a_candidate_and_is_not_decision_use():
    r = analyse(_obs(FAST, "c"), _obs(SLOW, "p"), baseline=_obs(FAST, "b"))
    assert r["label"] == "TIMING_SHIFT_CANDIDATE"
    assert r["direction"] == "LONGER" and r["effect_ms"] > 250
    assert r["decision_use"] == "none"
    assert "never a vulnerability confirmation" in r["note"]


def test_single_slow_response_in_probe_does_not_create_a_shift():
    probe = _obs(FAST[:7] + [900.0], "p")
    r = analyse(_obs(FAST, "c"), probe)
    assert r["label"] == "NO_SHIFT_DETECTED"
    assert [o["exchange_id"] for o in r["probe"]["outliers"]] == ["p-7"]


def test_single_slow_response_in_control_does_not_mask_a_real_shift():
    control = _obs(FAST[:7] + [900.0], "c")
    r = analyse(control, _obs(SLOW, "p"))
    assert r["label"] == "TIMING_SHIFT_CANDIDATE"
    assert [o["exchange_id"] for o in r["control"]["outliers"]] == ["c-7"]


def test_too_few_samples_is_insufficient_not_a_result():
    r = analyse(_obs(FAST[:4]), _obs(SLOW[:4]))
    assert r["label"] == "INSUFFICIENT_SAMPLES"


def test_minimum_samples_is_configurable():
    policy = TimingPolicy(min_samples=3)
    r = analyse(_obs(FAST[:3]), _obs(SLOW[:3]), policy=policy)
    assert r["label"] == "TIMING_SHIFT_CANDIDATE"


def test_jitter_dominated_groups_are_unreliable_not_a_shift():
    noisy_control = _obs([10, 60, 25, 70, 15, 55, 30, 65], "c")
    noisy_probe = _obs([20, 75, 35, 80, 25, 62, 40, 72], "p")
    r = analyse(noisy_control, noisy_probe)
    assert r["label"] == "MEASUREMENT_UNRELIABLE"          # both groups NOISY (IQR/median above 0.5)
    assert r["control"]["quality"] == "NOISY" and r["probe"]["quality"] == "NOISY"


def test_small_absolute_effect_is_never_a_candidate_even_with_clean_groups():
    control = _obs([10.0, 10.1, 9.9, 10.0, 10.2, 9.8], "c")
    probe = _obs([30.0, 30.1, 29.9, 30.0, 30.2, 29.8], "p")     # 20 ms, ratio 3: below the 50 ms floor
    assert analyse(control, probe)["label"] == "NO_SHIFT_DETECTED"


def test_small_ratio_is_never_a_candidate_even_with_large_absolute_effect():
    control = _obs([1000.0 + d for d in (0, 1, -1, 2, -2, 0.5)], "c")
    probe = _obs([1100.0 + d for d in (0, 1, -1, 2, -2, 0.5)], "p")    # 100 ms but ratio 1.1
    assert analyse(control, probe)["label"] == "NO_SHIFT_DETECTED"


def test_unstable_control_blocks_a_candidate():
    r = analyse(_obs(FAST, "c"), _obs(SLOW, "p"), baseline=_obs(SLOW, "b"))
    assert r["label"] == "MEASUREMENT_UNRELIABLE"


def test_resolution_floor_blocks_a_candidate():
    r = analyse(_obs([0.1] * 6, "c"), _obs([0.4] * 6, "p"))
    assert r["control"]["quality"] == "LOW_RESOLUTION"
    assert r["label"] == "MEASUREMENT_UNRELIABLE"


def test_mad_zero_group_keeps_every_value_and_says_so():
    kept, removed, mad_zero = trim_outliers(_obs([5.0] * 6))
    assert mad_zero is True and len(kept) == 6 and removed == []


def test_outlier_cutoff_is_applied_by_modified_z_score():
    kept, removed, _ = trim_outliers(_obs(FAST + [900.0]))
    assert [e for _, e in removed] == ["ex-8"] and len(kept) == 8


def test_intermittent_slow_responses_do_not_move_the_median():
    probe = _obs([5.0, 300.0, 5.1, 4.9, 300.0, 5.0, 5.2, 4.8, 5.1, 5.0], "p")
    stats = group_stats(probe)
    assert stats["median_ms"] < 10 and stats["quality"] == "GOOD"


def test_timing_result_carries_no_verdict_fields():
    r = analyse(_obs(FAST, "c"), _obs(SLOW, "p"))
    for forbidden in ("result", "finding", "verdict", "status", "confirmed"):
        assert forbidden not in r


def test_reported_effect_range_is_the_interquartile_gap():
    r = analyse(_obs(FAST, "c"), _obs(SLOW, "p"))
    assert r["effect_range_ms"][0] > 0          # ranges do not cross zero for a candidate
    assert r["effect_range_ms"][0] <= r["effect_ms"] <= r["effect_range_ms"][1]


def test_ordinary_jitter_on_a_fast_group_is_not_trimmed():
    # Real measurements from the lab: 3 ms responses with about 0.3 ms spread. Nothing here is an outlier.
    fast = [2.78, 2.66, 2.71, 2.92, 2.97]
    kept, removed, _ = trim_outliers(_obs(fast), 3.5, 1.0)
    assert removed == [] and len(kept) == 5


def test_a_large_spike_is_still_trimmed_with_the_resolution_floor():
    kept, removed, _ = trim_outliers(_obs([3.0, 3.1, 2.9, 3.2, 3.0, 405.0]), 3.5, 1.0)
    assert [v for v, _ in removed] == [405.0] and len(kept) == 5


def test_a_single_timing_observation_never_confirms_even_when_it_is_the_only_slow_one():
    # Six probe samples, one of them a 405 ms spike: the spike is trimmed and no shift remains.
    r = analyse(_obs([3.0, 3.1, 2.9, 3.2, 3.0]), _obs([405.0, 3.0, 3.1, 2.9, 3.2, 3.0]))
    assert r["label"] == "NO_SHIFT_DETECTED" and r["decision_use"] == "none"


def test_a_spike_that_leaves_fewer_than_the_minimum_is_explained_as_insufficient():
    # Five samples with one trimmed leaves four: the minimum (5) is not met, so the label says so.
    r = analyse(_obs([3.0, 3.1, 2.9, 3.2, 3.0]), _obs([405.0, 3.0, 3.1, 2.9, 3.2]))
    assert r["label"] == "INSUFFICIENT_SAMPLES" and r["probe"]["n_kept"] == 4

