"""Reproducible reflected-XSS acceptance run against the Python and Node labs.

Starts each lab on loopback, investigates it through the governed Requester and the
Chromium execution validator, scores the result against labs/xss/expected*.json, and
writes summary, accuracy, report, and acceptance files.

Exit code 0 only if every acceptance check passes. Missing optional components
(Playwright, Chromium, Node.js) fail the run when VULNFORGE_REQUIRE_OPTIONAL=1.

Usage: python scripts/run_xss_acceptance.py --out <directory> [--labs python,node]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vulnforge.webapi.browser import BrowserUnavailable  # noqa: E402
from vulnforge.webapi.report import render_xss_markdown  # noqa: E402
from vulnforge.webapi.xss_suite import investigate_lab  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--labs", default="python,node")
    ap.add_argument("--budget", type=int, default=3000)
    args = ap.parse_args()
    out = Path(args.out).resolve()
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    required = os.environ.get("VULNFORGE_REQUIRE_OPTIONAL", "") == "1"
    checks: dict = {}
    per_lab: dict = {}
    for kind in [k.strip() for k in args.labs.split(",") if k.strip()]:
        try:
            result = investigate_lab(kind, out / kind, budget=args.budget)
        except BrowserUnavailable as exc:
            checks[f"{kind}_browser_available"] = False
            print(f"SKIP {kind}: {exc}")
            if required:
                print(f"FAIL {kind}: optional component unavailable in required mode")
            continue
        except FileNotFoundError as exc:  # node not installed
            checks[f"{kind}_runtime_available"] = False
            print(f"SKIP {kind}: {exc}")
            continue
        s, a = result["summary"], result["accuracy"]
        per_lab[kind] = {"counts": s["counts"], "requests": s["requests"], "accuracy": a}
        (out / kind / "report.md").write_text(render_xss_markdown(s, a, title=f"Reflected XSS investigation ({kind} lab)"),
                                              encoding="utf-8")
        checks[f"{kind}_all_positives_confirmed"] = a["fn"] == 0 and a["recall"] == 1.0
        checks[f"{kind}_no_false_positives"] = a["fp"] == 0 and a["precision"] == 1.0
        checks[f"{kind}_no_inconclusive"] = a["inconclusive"] == 0
        checks[f"{kind}_reproduction_all_confirmed"] = a["reproduction_rate"] in (1.0, None)
        checks[f"{kind}_root_causes_exact"] = a["root_causes"]["exact"] == a["root_causes"]["expected"]
        checks[f"{kind}_validator_selfcheck"] = bool(s["validator"].get("ok"))
    if not per_lab:
        checks["any_lab_ran"] = False
    (out / "acceptance.json").write_text(json.dumps({"checks": checks, "labs": per_lab}, indent=2, sort_keys=True),
                                         encoding="utf-8")
    for name, ok in checks.items():
        print(f"{'PASS' if ok is True else 'FAIL'} {name}")
    if required and any(v is False for v in checks.values()):
        return 1
    return 0 if checks and all(v is True for v in checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
