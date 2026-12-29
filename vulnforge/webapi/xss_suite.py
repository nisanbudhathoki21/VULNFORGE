"""Run the reflected-XSS investigation against the local labs, score it, and expose it to the Director.

The labs run as separate loopback processes. The investigation sends every request
through the governed Requester (lab profile, allowlisted host and port, budget).

``make_xss_specialist`` returns a (specialist, verifier) pair for the Campaign Director.
The verifier re-checks the stored evidence from disk and does not trust the engine's
in-memory state. A verifier failure means the objective is blocked.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..campaign.director import SpecialistResult
from ..core.profiles import get_profile
from ..http.client import Requester, ScanAborted
from .accuracy import score
from .browser import BrowserUnavailable, ExecutionValidator
from .engine import InvestigationError
from .xss import LoopThread, XssInvestigator

REPO_ROOT = Path(__file__).resolve().parents[2]
VERIFIER_NAME = "independent-verifier"
LABS = {
    "python": {"script": REPO_ROOT / "labs" / "xss" / "app.py", "source": REPO_ROOT / "labs" / "xss" / "app.py",
               "expected": REPO_ROOT / "labs" / "xss" / "expected.json", "command": [sys.executable]},
    "node": {"script": REPO_ROOT / "labs" / "xss" / "node_app.js", "source": REPO_ROOT / "labs" / "xss" / "node_app.js",
             "expected": REPO_ROOT / "labs" / "xss" / "expected_node.json", "command": ["node"]},
}


def _display_path(path: str) -> str:
    try:
        return str(Path(path).resolve().relative_to(REPO_ROOT)).replace("\\", "/")
    except ValueError:
        return Path(path).name


def start_lab(kind: str, timeout: float = 15.0) -> Tuple[subprocess.Popen, str]:
    cfg = LABS[kind]
    proc = subprocess.Popen(cfg["command"] + [str(cfg["script"]), "0"], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, cwd=str(REPO_ROOT))
    line = ""
    import select
    import time
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise InvestigationError(f"lab {kind} exited early: {proc.stderr.read()[:300]}")
        ready, _, _ = select.select([proc.stdout], [], [], 0.2) if hasattr(select, "select") and sys.platform != "win32" else ([proc.stdout], [], [])
        if ready:
            line = proc.stdout.readline()
            if "listening on" in line:
                port = re.search(r":(\d+)", line).group(1)
                return proc, f"http://127.0.0.1:{port}"
    proc.kill()
    raise InvestigationError(f"lab {kind} did not start within {timeout}s")


def _authorization(port: int):
    from ..core.authorization import AuthorizationContext
    return AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port],
                                allowed_methods=["GET", "POST"], profile_name="lab", confirmed=True)


async def _requester(auth, budget: int) -> Requester:
    return Requester(auth, dataclasses.replace(get_profile("lab"), max_requests=budget))


def investigate_lab(kind: str, out_dir: Path, budget: int = 3000, start: Optional[List[Tuple[str, str, str]]] = None) -> Dict[str, Any]:
    cfg = LABS[kind]
    proc, base = start_lab(kind)
    port = int(base.rsplit(":", 1)[1])
    loop = LoopThread()
    req = None
    try:
        req = loop.run(_requester(_authorization(port), budget))
        inv = XssInvestigator(base_url=base, requester=req, evidence_dir=Path(out_dir) / "evidence",
                              source_path=cfg["source"], loop=loop)
        with ExecutionValidator() as v:
            summary = inv.investigate(v, start=start)
        truth = json.loads(cfg["expected"].read_text(encoding="utf-8"))
        acc = score(summary, truth)
        summary["lab"] = {"kind": kind, "base_url": base, "source": str(cfg["source"].relative_to(REPO_ROOT)).replace("\\", "/")}
        for rc in summary.get("root_causes", []):
            if rc.get("source_file"):
                rc["source_file"] = _display_path(rc["source_file"])
        Path(out_dir).mkdir(parents=True, exist_ok=True)
        (Path(out_dir) / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True, default=str), encoding="utf-8")
        (Path(out_dir) / "accuracy.json").write_text(json.dumps(acc, indent=2, sort_keys=True), encoding="utf-8")
        return {"summary": summary, "accuracy": acc}
    finally:
        if req is not None:
            loop.run(req.close())
        loop.close()
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()


# ----------------------------------------------------------- director integration
def verify_summary(summary_path: Path) -> Optional[str]:
    """Re-check every positive finding from the evidence on disk. Returns the verifier name only if all hold."""
    try:
        summary = json.loads(Path(summary_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not summary.get("validator", {}).get("ok"):
        return None
    for f in summary.get("findings", []):
        if f.get("classification") not in ("Confirmed", "Mitigated"):
            continue
        ef = f.get("evidence_file")
        if not ef:
            return None  # a positive finding without its evidence file cannot be verified
        try:
            rec = json.loads(Path(ef).read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return None
        if rec.get("controls", {}).get("encoded_markup_executed") is not False or not rec.get("validator", {}).get("ok"):
            return None
        winner = rec.get("winner") or {}
        cands = [c for c in rec.get("candidates", []) if c.get("nonce") == winner.get("nonce")]
        if f["classification"] == "Confirmed":
            if not cands or cands[0].get("outcome") != "executed":
                return None
            if winner.get("nonce") not in (cands[0].get("browser") or {}).get("hits", []):
                return None
            if (rec.get("replay") or {}).get("reproduced") is not True:
                return None
            body_file = rec.get("body_file")
            if not body_file or not Path(body_file).exists():
                return None
            data = Path(body_file).read_text(encoding="utf-8")
            if hashlib.sha256(data.encode("utf-8")).hexdigest() != rec.get("body_sha256"):
                return None
            if winner.get("nonce") not in data:
                return None
        else:
            blocked = [c for c in rec.get("candidates", []) if c.get("outcome") == "blocked-by-csp"]
            if not blocked or not any(c.get("what_if") and c["what_if"].get("hits") for c in blocked):
                return None
            if any((c.get("browser") or {}).get("hits") for c in blocked):
                return None
    return VERIFIER_NAME


def make_xss_specialist(*, base_url: str, authorization, evidence_dir: Path, source_path: Optional[Path],
                        budget: int, start: Optional[List[Tuple[str, str, str]]] = None):
    def specialist(obj, ctx) -> SpecialistResult:
        loop = LoopThread()
        req = None
        try:
            req = loop.run(_requester(authorization, budget))
            inv = XssInvestigator(base_url=base_url, requester=req, evidence_dir=Path(evidence_dir) / "evidence",
                                  source_path=source_path, loop=loop)
            with ExecutionValidator() as v:
                summary = inv.investigate(v, start=start)
        except ScanAborted as exc:
            return SpecialistResult(outcome="inconclusive", evidence=[], summary=f"scan aborted: {exc}")
        except (InvestigationError, BrowserUnavailable) as exc:
            return SpecialistResult(outcome="inconclusive", evidence=[], summary=str(exc))
        finally:
            if req is not None:
                loop.run(req.close())
            loop.close()
        summary_path = Path(evidence_dir) / "xss-summary.json"
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True, default=str), encoding="utf-8")
        if summary.get("aborted"):
            return SpecialistResult(outcome="inconclusive", evidence=[str(summary_path)],
                                    summary=f"scan aborted: {summary['aborted']}")
        files = [str(summary_path)] + [f["evidence_file"] for f in summary["findings"]
                                       if f.get("evidence_file")]
        positives = summary["counts"].get("Confirmed", 0) + summary["counts"].get("Mitigated", 0)
        return SpecialistResult(outcome="finding" if positives else "no-finding", evidence=files,
                                summary=json.dumps(summary["counts"], sort_keys=True))

    def verifier(obj, result: SpecialistResult) -> Optional[str]:
        if not result.evidence:
            return None
        return verify_summary(Path(result.evidence[0]))

    return specialist, verifier
