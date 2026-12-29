"""Measure an XSS investigation against a labelled ground truth.

Definitions (all counts are per (method, endpoint, parameter) pair):

* Truth positive: expected Confirmed or Mitigated (unsafe reflection exists).
* Predicted positive: measured Confirmed, Probable, or Mitigated.
* TP / FP / FN / TN follow from those two definitions. Inconclusive is neither
  a positive nor a negative, and is reported separately.
* Strict confirmed precision: of the measured Confirmed, the share expected Confirmed.
* Reproduction rate: of the measured Confirmed, the share whose replay reproduced.
* Root-cause accuracy: a measured root cause is exact when its set of positive
  instances equals the expected set for the same sink.
* Source checks: how often the static sink analysis flagged an endpoint, and whether
  the flag was right, measured against the same ground truth.

Results are only as strong as the labels. The labels were written before the
investigation ran.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional


def _ratio(n: int, d: int) -> Optional[float]:
    return round(n / d, 4) if d else None


def score(summary: Dict[str, Any], truth: Dict[str, Any]) -> Dict[str, Any]:
    measured: Dict[tuple, Dict[str, Any]] = {}
    for r in summary.get("results", []):
        measured[(r["method"], r["endpoint"], r["parameter"])] = r
    entries = truth["entries"]
    tp = fp = fn = tn = inconclusive = not_tested = 0
    class_mismatch: List[Dict[str, Any]] = []
    missed: List[Dict[str, Any]] = []
    false_alarms: List[Dict[str, Any]] = []
    expected_pos_keys = set()
    for e in entries:
        key = (e["method"], e["endpoint"], e["parameter"])
        m = measured.get(key)
        if m is None:
            not_tested += 1
            missed.append({"key": list(key), "reason": "not tested"})
            continue
        cls = m["classification"]
        truth_pos = e["expected"] in ("Confirmed", "Mitigated")
        if truth_pos:
            expected_pos_keys.add(key)
        if cls == "Inconclusive":
            inconclusive += 1
            continue
        pred_pos = cls in ("Confirmed", "Probable", "Mitigated")
        if truth_pos and pred_pos:
            tp += 1
        elif truth_pos and not pred_pos:
            fn += 1
            missed.append({"key": list(key), "expected": e["expected"], "measured": cls, "reason": m["reason"]})
        elif not truth_pos and pred_pos:
            fp += 1
            false_alarms.append({"key": list(key), "expected": e["expected"], "measured": cls})
        else:
            tn += 1
        if cls != e["expected"] and truth_pos and pred_pos:
            class_mismatch.append({"key": list(key), "expected": e["expected"], "measured": cls})

    confirmed = [r for r in summary.get("findings", []) if r["classification"] == "Confirmed"]
    confirmed_expected = 0
    replayed = 0
    for r in confirmed:
        key = (r["method"], r["endpoint"], r["parameter"])
        if any(x["expected"] == "Confirmed" and (x["method"], x["endpoint"], x["parameter"]) == key for x in entries):
            confirmed_expected += 1
        if (r.get("replay") or {}).get("reproduced"):
            replayed += 1

    expected_roots: Dict[str, set] = {}
    for e in entries:
        if e.get("root") and e["expected"] in ("Confirmed", "Mitigated"):
            expected_roots.setdefault(e["root"], set()).add((e["method"], e["endpoint"], e["parameter"]))
    measured_roots = []
    for rc in summary.get("root_causes", []):
        if rc["sink"] is None:
            continue
        inst = {(i["method"], i["endpoint"], i["parameter"]) for i in rc["instances"]
                if i["classification"] in ("Confirmed", "Mitigated", "Probable")}
        measured_roots.append((rc["sink"], inst))
    root_exact = 0
    root_detail = []
    for sink, want in sorted(expected_roots.items()):
        got = next((inst for s, inst in measured_roots if s == sink), set())
        ok = got == want
        root_exact += int(ok)
        root_detail.append({"root": sink, "expected_instances": len(want), "measured_instances": len(got), "exact": ok})

    flagged = [e for e in entries if measured.get((e["method"], e["endpoint"], e["parameter"]), {}).get("source_sinks")]
    src_true = [e for e in flagged if e["expected"] in ("Confirmed", "Mitigated")]
    src_fp = [e for e in flagged if e["expected"] == "Rejected"]
    src_missed = [e for e in entries if e["expected"] in ("Confirmed", "Mitigated")
                  and not measured.get((e["method"], e["endpoint"], e["parameter"]), {}).get("source_sinks")]

    return {
        "entries": len(entries),
        "tested": len(entries) - not_tested,
        "truth_positive": len(expected_pos_keys),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "inconclusive": inconclusive,
        "not_tested": not_tested,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "confirmed_strict_precision": _ratio(confirmed_expected, len(confirmed)),
        "reproduction_rate": _ratio(replayed, len(confirmed)),
        "class_mismatches": class_mismatch,
        "missed": missed,
        "false_alarms": false_alarms,
        "root_causes": {"expected": len(expected_roots), "measured": len(measured_roots),
                        "exact": root_exact, "detail": root_detail},
        "source": {"flagged_endpoints": len(flagged), "flagged_true_unsafe": len(src_true),
                   "flagged_false": len(src_fp), "unsafe_not_flagged": len(src_missed),
                   "precision": _ratio(len(src_true), len(flagged)),
                   "recall": _ratio(len(src_true), len(src_true) + len(src_missed))},
    }
