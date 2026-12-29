"""Run one assessment from an assessment file (lab, unfamiliar-lab, or authorized environment).

Every run goes through the same steps: strict validation of the file, the scope gate, the budget and
rate limits, an isolated evidence directory, and a per-request audit. Ctrl+C is an emergency stop: no
further request is sent, and the partial results and audit are still written.

Usage:
    python scripts/run_assessment.py --config <assessment.json> [--engine xss] [--crawl-start /]

Exit codes: 0 = run completed; 2 = assessment file refused; 3 = run aborted (budget, stop, or error).
The XSS engine needs a Chromium execution validator (Playwright). Set VULNFORGE_REQUIRE_OPTIONAL=1 to
make a missing browser an error rather than a skip.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vulnforge.http.client import Requester, ScanAborted  # noqa: E402
from vulnforge.webapi import assessment as asm  # noqa: E402
from vulnforge.webapi.browser import BrowserUnavailable, ExecutionValidator  # noqa: E402
from vulnforge.webapi.engine import InvestigationError  # noqa: E402
from vulnforge.webapi.xss import LoopThread, XssInvestigator  # noqa: E402


def run_xss(a: asm.Assessment, crawl_start: list) -> dict:
    loop = LoopThread()
    req = None
    try:
        req = Requester(a.authorization, a.profile)
        inv = XssInvestigator(base_url=a.base_url, requester=req, evidence_dir=a.evidence_dir / "evidence",
                              source_path=None, loop=loop, crawl_start=crawl_start)
        with ExecutionValidator() as validator:
            summary = inv.investigate(validator)
        return summary
    finally:
        if req is not None:
            loop.run(req.close())
        loop.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--engine", default="xss", choices=["xss"])
    ap.add_argument("--crawl-start", action="append", default=[], help="start path for HTML discovery (repeatable)")
    args = ap.parse_args()

    try:
        a = asm.load_assessment(args.config)
        asm.prepare_evidence_dir(a)
    except (asm.AssessmentConfigError, ValueError, OSError) as exc:
        print(f"REFUSED: {exc}")
        return 2

    print(f"assessment: {a.name} | environment: {a.environment} | profile: {a.profile.name} | "
          f"budget: {a.profile.max_requests} requests at {a.profile.requests_per_second}/s")
    status, code = "completed", 0
    try:
        summary = run_xss(a, args.crawl_start or ["/"])
        (a.evidence_dir / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True, default=str),
                                                     encoding="utf-8")
        counts = summary.get("counts", {})
        if summary.get("aborted"):
            status, code = f"aborted: {summary['aborted']}", 3
        print(f"discovery: {summary.get('discovery', {}).get('mode')} | counts: {json.dumps(counts, sort_keys=True)}")
    except KeyboardInterrupt:
        a.emergency_stop("operator emergency stop (interrupt)")
        status, code = "stopped by operator", 3
    except ScanAborted as exc:
        status, code = f"aborted: {exc}", 3
    except (InvestigationError, BrowserUnavailable) as exc:
        status, code = f"not run: {exc}", 3
    finally:
        a.write_audit()
        (a.evidence_dir / "run-status.json").write_text(json.dumps({"status": status}, indent=2), encoding="utf-8")
    print(f"status: {status}")
    print(f"evidence: {a.evidence_dir}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
