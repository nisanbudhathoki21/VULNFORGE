"""Conservative timing analysis. Pure functions: no network I/O, and a timing result never decides a finding.

Method (all thresholds are in `TimingPolicy` and can be changed per call; the defaults are deliberately strict):

1. Each group (baseline, control, probe) is a list of (duration_ms, exchange_id) observations.
2. Outliers are removed with the modified z-score (Iglewicz and Hoaglin, cutoff 3.5). A single slow response
   cannot move the median, and every removed value is listed with its exchange ID. When the MAD is zero, nothing
   is removed (the rule cannot tell an outlier apart), and the group is marked NOISY if its spread is large.
3. Each group needs at least `min_samples` values after trimming (default 5).
4. Measurement quality per group:
     INSUFFICIENT     fewer than min_samples after trimming
     LOW_RESOLUTION   median below the clock/measurement resolution floor (default 1 ms)
     NOISY            IQR / median above 0.5
     GOOD             otherwise
5. A TIMING_SHIFT_CANDIDATE needs ALL of:
     * both control and probe GOOD;
     * the control is stable: the baseline and the control do not differ by the same criteria;
     * the interquartile ranges do not overlap (probe p25 above control p75, or the reverse);
     * the absolute median difference is at least 50 ms (the floor is deliberately large);
     * the median ratio is at least 1.5 (or at most 1/1.5).
   Anything else with enough good samples is NO_SHIFT_DETECTED. Groups that are too small or too noisy are
   INSUFFICIENT_SAMPLES or MEASUREMENT_UNRELIABLE.

Timing never confirms a vulnerability. A TIMING_SHIFT_CANDIDATE is an observation that a reviewer may follow up
with a controlled experiment. `decision_use` is always "none".
"""
from __future__ import annotations

import statistics
from dataclasses import dataclass, asdict, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

Obs = Tuple[float, str]     # (duration_ms, exchange_id)


@dataclass(frozen=True)
class TimingPolicy:
    min_samples: int = 5
    outlier_cutoff: float = 3.5
    resolution_ms: float = 1.0
    noisy_iqr_ratio: float = 0.5
    min_abs_effect_ms: float = 50.0
    min_ratio: float = 1.5


DEFAULT_POLICY = TimingPolicy()


def _quartiles(values: Sequence[float]) -> Tuple[float, float]:
    s = sorted(values)
    n = len(s)
    if n == 1:
        return s[0], s[0]

    def q(p: float) -> float:
        pos = (n - 1) * p
        lo, hi = int(pos), min(int(pos) + 1, n - 1)
        return s[lo] + (s[hi] - s[lo]) * (pos - lo)
    return q(0.25), q(0.75)


RELATIVE_MAD_FLOOR = 0.02   # fraction of the median; keeps ordinary scheduler jitter from looking like an outlier


def trim_outliers(obs: Sequence[Obs], cutoff: float = 3.5, floor_ms: float = 0.0) -> Tuple[List[Obs], List[Obs], bool]:
    """Return (kept, removed, mad_zero). Removes values whose modified z-score exceeds the cutoff.

    The scale (MAD) is floored at `floor_ms` (the measurement resolution) and at RELATIVE_MAD_FLOOR of the median.
    Without a floor, a group of 3 ms responses with 0.1 ms spread treats 0.5 ms of ordinary jitter as an outlier and
    discards samples that are real. A large spike (hundreds of ms against a few ms) is still removed.
    `mad_zero` reports only whether the raw MAD was zero."""
    if not obs:
        return [], [], False
    values = [v for v, _ in obs]
    med = statistics.median(values)
    mad_raw = statistics.median([abs(v - med) for v in values])
    mad = max(mad_raw, floor_ms, RELATIVE_MAD_FLOOR * abs(med))
    if mad == 0:
        return list(obs), [], True
    kept, removed = [], []
    for v, eid in obs:
        z = 0.6745 * (v - med) / mad
        (removed if abs(z) > cutoff else kept).append((v, eid))
    return kept, removed, mad_raw == 0


def group_stats(obs: Sequence[Obs], policy: TimingPolicy = DEFAULT_POLICY) -> Dict[str, Any]:
    kept, removed, mad_zero = trim_outliers(obs, policy.outlier_cutoff, policy.resolution_ms)
    values = [v for v, _ in kept]
    out: Dict[str, Any] = {
        "n_raw": len(obs), "n_kept": len(kept),
        "outliers": [{"exchange_id": eid, "duration_ms": round(v, 2)} for v, eid in removed],
        "mad_zero": mad_zero, "exchange_ids": [eid for _, eid in kept],
    }
    if not values:
        return {**out, "quality": "INSUFFICIENT", "median_ms": None, "p25_ms": None, "p75_ms": None, "iqr_ms": None}
    med = statistics.median(values)
    p25, p75 = _quartiles(values)
    iqr = p75 - p25
    if len(values) < policy.min_samples:
        quality = "INSUFFICIENT"
    elif med < policy.resolution_ms:
        quality = "LOW_RESOLUTION"
    elif iqr / med > policy.noisy_iqr_ratio:
        quality = "NOISY"
    else:
        quality = "GOOD"
    return {**out, "quality": quality, "median_ms": round(med, 2), "p25_ms": round(p25, 2),
            "p75_ms": round(p75, 2), "iqr_ms": round(iqr, 2)}


def _shift(control: Dict[str, Any], probe: Dict[str, Any], policy: TimingPolicy) -> bool:
    """True when the probe distribution sits clearly outside the control distribution."""
    if control["median_ms"] is None or probe["median_ms"] is None:
        return False
    no_overlap = probe["p25_ms"] > control["p75_ms"] or probe["p75_ms"] < control["p25_ms"]
    effect = probe["median_ms"] - control["median_ms"]
    ratio = probe["median_ms"] / control["median_ms"] if control["median_ms"] > 0 else float("inf")
    big_ratio = ratio >= policy.min_ratio or ratio <= 1.0 / policy.min_ratio
    return no_overlap and abs(effect) >= policy.min_abs_effect_ms and big_ratio


def analyse(control: Sequence[Obs], probe: Sequence[Obs], *, baseline: Optional[Sequence[Obs]] = None,
            policy: TimingPolicy = DEFAULT_POLICY) -> Dict[str, Any]:
    """Compare probe timing with control timing. Baseline timing, when supplied, checks the control's stability."""
    c = group_stats(control, policy)
    p = group_stats(probe, policy)
    b = group_stats(baseline, policy) if baseline else None
    result: Dict[str, Any] = {
        "control": c, "probe": p, "baseline": b, "decision_use": "none",
        "policy": asdict(policy),
        "effect_ms": None, "effect_range_ms": None, "ratio": None, "direction": None,
    }
    if c["median_ms"] is not None and p["median_ms"] is not None:
        result["effect_ms"] = round(p["median_ms"] - c["median_ms"], 2)
        result["effect_range_ms"] = [round(p["p25_ms"] - c["p75_ms"], 2), round(p["p75_ms"] - c["p25_ms"], 2)]
        result["ratio"] = round(p["median_ms"] / c["median_ms"], 3) if c["median_ms"] > 0 else None
        result["direction"] = "LONGER" if result["effect_ms"] > 0 else ("SHORTER" if result["effect_ms"] < 0 else "NONE")

    if c["quality"] == "INSUFFICIENT" or p["quality"] == "INSUFFICIENT" or (b and b["quality"] == "INSUFFICIENT"):
        label = "INSUFFICIENT_SAMPLES"
        note = f"Needs at least {policy.min_samples} usable samples per group after outlier removal."
    elif c["quality"] != "GOOD" or p["quality"] != "GOOD" or (b and b["quality"] != "GOOD"):
        label = "MEASUREMENT_UNRELIABLE"
        note = "A group is noisy or below the resolution floor, so a shift cannot be separated from jitter."
    elif b and _shift(b, c, policy):
        label = "MEASUREMENT_UNRELIABLE"
        note = "The baseline and control differ by the same criteria as a shift: the control is not stable."
    elif _shift(c, p, policy):
        label = "TIMING_SHIFT_CANDIDATE"
        note = ("The probe distribution sits outside the control distribution. Timing alone is never a "
                "vulnerability confirmation; a controlled follow-up is needed.")
    else:
        label = "NO_SHIFT_DETECTED"
        note = "No shift met every criterion. This does not show that timing is unaffected."
    result["label"] = label
    result["note"] = note
    return result
