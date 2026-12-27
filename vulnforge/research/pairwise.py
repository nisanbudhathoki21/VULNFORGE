"""Pairwise analysis of repeated control and probe observations. Pure functions; no network I/O.

Every pair is (control sample i, probe sample j). For each pair the typed differences from differential.compare()
are collected, and each difference is classified over all pairs:
  CONSISTENT    present in every pair
  INTERMITTENT  present in some pairs only
Other outputs:
  status:  CONTROL_STATUS_UNSTABLE / PROBE_STATUS_UNSTABLE when statuses vary within a group
  drift:   RESPONSE_DRIFT when a group's body length moves strictly in one direction across at least 4 samples
           (in sample order). A drift means the baseline is not stationary, so differences are less reliable.
  dynamic: DYNAMIC_VALUES for dynamic-only categories that are present in every pair
  input-specific: a consistent difference that appears for some payloads and not others (across payloads)

Attribution: each pair entry names the exact exchange IDs and sample indices, and the context (method, endpoint,
parameter, payload, and the NAMES of supplied auth headers, never their values).
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from .differential import compare

DRIFT_MIN_SAMPLES = 4
PAIR_INDEX_LIMIT = 64
DYNAMIC_CATEGORIES = {"DYNAMIC_PATTERN_ONLY", "DYNAMIC_FIELD_VALUE"}


def _usable(obs: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [o for o in obs if o.get("fingerprint") is not None]


def _drift(obs: Sequence[Dict[str, Any]]) -> Optional[str]:
    seq = sorted(_usable(obs), key=lambda o: o.get("sample_index", 0))
    if len(seq) < DRIFT_MIN_SAMPLES:
        return None
    lengths = [o["fingerprint"]["body_length"] for o in seq]
    if all(a < b for a, b in zip(lengths, lengths[1:])):
        return "RESPONSE_DRIFT_INCREASING"
    if all(a > b for a, b in zip(lengths, lengths[1:])):
        return "RESPONSE_DRIFT_DECREASING"
    return None


def _status_label(obs: Sequence[Dict[str, Any]], name: str) -> Optional[str]:
    statuses = {o.get("status") for o in _usable(obs)}
    return f"{name}_STATUS_UNSTABLE" if len(statuses) > 1 else None


def pairwise(controls: Sequence[Dict[str, Any]], probes: Sequence[Dict[str, Any]], *,
             dynamic_paths: Sequence[str] = (), context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    c_obs, p_obs = _usable(controls), _usable(probes)
    dyn = set(dynamic_paths)
    pair_counts: Dict[tuple, int] = {}
    category_security: Dict[str, bool] = {}
    pair_index: List[Dict[str, Any]] = []
    total = 0
    for c in c_obs:
        for p in p_obs:
            total += 1
            diffs = compare(c["fingerprint"], p["fingerprint"], dyn)["differences"]
            for d in diffs:
                key = (d["category"], d["detail"])
                pair_counts[key] = pair_counts.get(key, 0) + 1
                category_security[d["category"]] = category_security.get(d["category"], False) or d["security_relevant"]
            if len(pair_index) < PAIR_INDEX_LIMIT:
                pair_index.append({
                    "control_exchange_id": c.get("exchange_id"), "control_sample_index": c.get("sample_index"),
                    "probe_exchange_id": p.get("exchange_id"), "probe_sample_index": p.get("sample_index"),
                    "control_status": c.get("status"), "probe_status": p.get("status"),
                    "differences": sorted({d["category"] for d in diffs}),
                })

    differences: List[Dict[str, Any]] = []
    for (category, detail), count in sorted(pair_counts.items()):
        if total == 0:
            continue
        cls = "CONSISTENT" if count == total else "INTERMITTENT"
        differences.append({"category": category, "detail": detail, "pairs_with": count, "pairs_total": total,
                            "classification": cls, "security_relevant": category_security[category]})

    dynamic_only = [d for d in differences if d["category"] in DYNAMIC_CATEGORIES and d["classification"] == "CONSISTENT"]
    status_flags = [f for f in (_status_label(controls, "CONTROL"), _status_label(probes, "PROBE")) if f]
    drift = {"control": _drift(controls), "probe": _drift(probes)}
    return {
        "pairs_total": total, "control_samples": len(c_obs), "probe_samples": len(p_obs),
        "context": dict(context or {}),
        "differences": differences,
        "status_flags": status_flags,
        "drift": {k: v for k, v in drift.items() if v},
        "dynamic_values": bool(dynamic_only),
        "pair_index": pair_index,
        "pair_index_truncated": total > PAIR_INDEX_LIMIT,
        "decision_use": "none",
    }


def input_specific(by_payload: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Consistent differences that appear for some payloads but not others (same endpoint and context)."""
    if len(by_payload) < 2:
        return []
    consistent_by_payload = {
        pid: {(d["category"], d["detail"]) for d in res["differences"] if d["classification"] == "CONSISTENT"}
        for pid, res in by_payload.items()
    }
    union = set().union(*consistent_by_payload.values())
    out = []
    for category, detail in sorted(union):
        present = [pid for pid, keys in consistent_by_payload.items() if (category, detail) in keys]
        if 0 < len(present) < len(by_payload):
            out.append({"category": category, "detail": detail, "payloads_with": sorted(present),
                        "payloads_total": len(by_payload)})
    return out
