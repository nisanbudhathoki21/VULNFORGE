"""Director integration for the Web/API investigation engine.

``make_web_specialist`` returns a ``(specialist, verifier)`` pair for the
campaign director's ``web_probe`` action class:

* The specialist runs one bounded investigation through the governed Requester.
  It returns evidence file paths, never a verdict on its own.
* The verifier is a separate check. It re-reads the evidence files from disk and
  re-validates the required checks for every finding. It does not use the
  engine's in-memory state. Only a verifier that passes lets the director
  complete the objective.
"""
from __future__ import annotations

import asyncio
import json
import dataclasses
from pathlib import Path
from typing import Dict, List, Optional

from ..campaign.director import SpecialistResult
from ..core.profiles import get_profile
from ..http.client import Requester, ScanAborted
from .engine import InvestigationError, Principal, WebApiEngine

VERIFIER_NAME = "independent-verifier"
REQUIRED_CONFIRMED_CHECKS = (
    "baseline_owner_200_owned", "attacker_200", "attacker_sees_owner_object",
    "attacker_body_equals_owner_copy", "control_nonexistent_404",
    "control_unauthenticated_rejected", "replay_reproduces",
)


def _login_principals(req: Requester, base_url: str, creds: Dict[str, Dict[str, str]], login_path: str):
    async def run():
        import json as _json
        out: Dict[str, Principal] = {}
        for name, c in creds.items():
            ex = await req.send("POST", base_url.rstrip("/") + login_path,
                                headers={"Content-Type": "application/json"},
                                body=_json.dumps({"username": c["username"], "password": c["password"]}),
                                module="webapi-login")
            if ex.status != 200:
                raise InvestigationError(f"login failed for {name} (status {ex.status})")
            token = _json.loads(ex.response_body)["token"]
            out[name] = Principal(name=name, user_id=int(c["user_id"]), token=token)
        return out
    return run()


def make_web_specialist(*, base_url: str, authorization, creds: Dict[str, Dict[str, str]],
                        seed_ids: List[int], evidence_dir: Path, source_path: Optional[Path],
                        start_paths: Optional[List[str]], request_budget: int,
                        profile_name: str = "lab", login_path: str = "/api/v1/login"):
    def specialist(obj, ctx) -> SpecialistResult:
        profile = dataclasses.replace(get_profile(profile_name), max_requests=request_budget)

        async def run():
            req = Requester(authorization, profile)
            try:
                principals = await _login_principals(req, base_url, creds, login_path)
                eng = WebApiEngine(base_url=base_url, requester=req, principals=principals,
                                   seed_ids=seed_ids, evidence_dir=evidence_dir, source_path=source_path)
                summary = await eng.investigate(start_paths=start_paths)
                summary_path = Path(evidence_dir) / "investigation-summary.json"
                summary_path.parent.mkdir(parents=True, exist_ok=True)
                summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
                return summary, summary_path
            finally:
                await req.close()

        try:
            summary, summary_path = asyncio.run(run())
        except ScanAborted as exc:
            return SpecialistResult(outcome="inconclusive", evidence=[], summary=f"scan aborted: {exc}")
        except InvestigationError as exc:
            return SpecialistResult(outcome="inconclusive", evidence=[], summary=str(exc))
        files = [str(summary_path)] + [f["evidence_file"] for f in summary["findings"] if f["evidence_file"]]
        outcome = "finding" if summary["counts"].get("Confirmed", 0) else "no-finding"
        return SpecialistResult(outcome=outcome, evidence=files,
                                summary=json.dumps(summary["counts"], sort_keys=True))

    def verifier(obj, result: SpecialistResult) -> Optional[str]:
        """Re-validate the stored evidence from disk. Returns the verifier name only if every check holds."""
        if not result.evidence:
            return None
        try:
            summary = json.loads(Path(result.evidence[0]).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        for f in summary.get("findings", []):
            if f["classification"] != "Confirmed":
                continue
            try:
                record = json.loads(Path(f["evidence_file"]).read_text(encoding="utf-8"))
            except (OSError, ValueError, TypeError):
                return None
            checks = record.get("checks", {})
            if record.get("classification") != "Confirmed":
                return None
            if not all(checks.get(k) is True for k in REQUIRED_CONFIRMED_CHECKS):
                return None
        return VERIFIER_NAME

    return specialist, verifier
