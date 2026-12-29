"""Reproducible Web/API acceptance demonstration against the local synthetic lab.

Runs the full chain: lab start, scope, human approval, campaign director,
investigation, independent verification, audit-chain check, report.
Exit code 0 only if every acceptance check passes.

Usage: python scripts/run_web_acceptance.py --out <directory>
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from labs.webapi import app as lab  # noqa: E402
from vulnforge.campaign.director import CampaignDirector, Control, RequestBudget  # noqa: E402
from vulnforge.campaign.opplan import Opplan  # noqa: E402
from vulnforge.core.authorization import AuthorizationContext  # noqa: E402
from vulnforge.governance.approvals import ApprovalGate  # noqa: E402
from vulnforge.governance.audit_chain import AuditChain  # noqa: E402
from vulnforge.webapi.report import render_markdown  # noqa: E402
from vulnforge.webapi.specialist import make_web_specialist  # noqa: E402

CREDS = {
    "alice": {"username": "alice", "password": "alice-lab-pw", "user_id": 1},
    "bob": {"username": "bob", "password": "bob-lab-pw", "user_id": 2},
}
SEEDS = [1, 2, 3, 101, 102, 201, 202]
V1_USERS = "/api/v1/users/{id}/profile"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, help="output directory (created if missing)")
    ap.add_argument("--budget", type=int, default=400)
    args = ap.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    srv = lab.start("127.0.0.1", 0)
    port = srv.server_port
    base = f"http://127.0.0.1:{port}"
    try:
        auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port],
                                    allowed_methods=["GET", "POST"], profile_name="lab", confirmed=True)
        chain = AuditChain(out / "audit.jsonl", "demo-webapi-1")
        gate = ApprovalGate(chain)
        plan = Opplan("demo-webapi-1")
        plan.commit([{"id": "web-bola-1", "title": "BOLA investigation starting at the v1 user profile route",
                      "action_class": "web_probe", "depends_on": []}], expected_revision=0)
        spec, verifier = make_web_specialist(
            base_url=base, authorization=auth, creds=CREDS, seed_ids=SEEDS,
            evidence_dir=out / "evidence", source_path=ROOT / "labs" / "webapi" / "app.py",
            start_paths=[V1_USERS], request_budget=args.budget)
        director = CampaignDirector(plan=plan, chain=chain, gate=gate, control=Control(chain),
                                    budget=RequestBudget(5), target=base)
        director.register("web_probe", "web-specialist", spec, verifier)
        req = gate.request("web_probe", base, requested_by="director", requested_kind="system")
        gate.decide(req.request_id, decided_by="demo-operator", decided_kind="human", approve=True)
        report = director.run(approvals={"web-bola-1": req.request_id})

        summary_path = out / "evidence" / "investigation-summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {}
        verdict = chain.verify()
        (out / "report.md").write_text(render_markdown(summary), encoding="utf-8")
        (out / "run.json").write_text(json.dumps({
            "director_status": report.status, "steps": report.steps,
            "objective_state": plan.get("web-bola-1").state,
            "verified_by": plan.get("web-bola-1").verified_by,
            "audit_records": verdict.records, "audit_chain_ok": verdict.ok,
            "counts": summary.get("counts"), "requests": summary.get("requests"),
        }, indent=2, sort_keys=True), encoding="utf-8")

        checks = {
            "approval_consumed": gate.status(req.request_id) == "consumed",
            "objective_completed_by_verifier": plan.get("web-bola-1").state == "completed"
                and plan.get("web-bola-1").verified_by == "independent-verifier",
            "v1_user_bola_confirmed_both_ways": {
                (f["owner"], f["attacker"]) for f in summary.get("findings", [])
                if f["endpoint"] == V1_USERS and f["classification"] == "Confirmed"
            } == {("alice", "bob"), ("bob", "alice")},
            "orders_found_via_shared_helper": any(
                f["endpoint"] == "/api/v1/orders/{id}" and f["classification"] == "Confirmed"
                for f in summary.get("findings", [])),
            "secure_v2_routes_refused": all(
                r["probe_status"] == 403 for r in summary.get("rejected_hypotheses", [])
                if r["endpoint"].startswith("/api/v2/")) and any(
                r["endpoint"].startswith("/api/v2/") for r in summary.get("rejected_hypotheses", [])),
            "audit_chain_verifies": verdict.ok,
        }
        (out / "acceptance.json").write_text(json.dumps(checks, indent=2, sort_keys=True), encoding="utf-8")
        for name, ok in checks.items():
            print(f"{'PASS' if ok is True else 'FAIL'} {name}")
        return 0 if all(v is True for v in checks.values()) else 1
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    sys.exit(main())
