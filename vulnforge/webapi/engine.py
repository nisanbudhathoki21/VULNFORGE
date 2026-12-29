"""Web/API investigation engine: authorization (BOLA) investigation with independent verification.

Flow (each step is recorded as evidence):

1. Discover: read the OpenAPI document and list routes that take an ``{id}`` parameter.
2. Learn ownership: for each route, request bounded seed identifiers as each
   principal and keep the objects whose ``owner_id`` matches that principal.
3. Hypothesize: a principal other than the owner requests an owned object.
   This is a BOLA hypothesis; it is not a finding.
4. Verify (separate verifier, its own requests): baseline as owner, attacker
   request, a nonexistent-id control, an unauthenticated control, and a replay.
5. Follow up: confirmed results generate follow-ups for routes of the same
   resource kind and for routes that reach the same shared helper in source.
6. Correlate with source: the AST model says whether each route's code path
   checks ownership. A disagreement with runtime is recorded, not forced.

The engine sends every request through the governed ``Requester``. Tokens are
held in memory and never written to evidence.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

from ..http.client import Requester
from . import source_intel
from .graph import InvestigationGraph
from .evidence import redact_sensitive_text

CLASSIFICATIONS = ("Confirmed", "Probable", "Potential", "Inconclusive", "Rejected", "Not tested")
_PARAM = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


@dataclass
class Principal:
    name: str
    user_id: int
    token: str = field(repr=False)          # never serialized


@dataclass
class Endpoint:
    method: str
    path: str                               # OpenAPI template, e.g. /api/v1/orders/{id}
    param: str
    kind: Optional[str] = None
    handler: Optional[str] = None
    source_guard: Optional[str] = None      # guarded | unguarded | unknown


@dataclass
class Finding:
    finding_id: str
    classification: str
    endpoint: str
    kind: Optional[str]
    object_id: int
    owner: str
    attacker: str
    checks: Dict[str, Any]
    evidence_file: Optional[str]
    notes: List[str] = field(default_factory=list)


@dataclass
class EvidenceRecord:
    seq: int
    label: str
    principal: str
    method: str
    path: str
    status: int
    owner_id: Optional[int]
    body_sha256: str
    body_excerpt: str
    error: Optional[str]
    ts: float


class InvestigationError(RuntimeError):
    pass


def _owner_of(body_text: str) -> Optional[int]:
    try:
        data = json.loads(body_text)
    except (ValueError, TypeError):
        return None
    if isinstance(data, dict) and isinstance(data.get("owner_id"), int):
        return data["owner_id"]
    return None


class WebApiEngine:
    def __init__(self, *, base_url: str, requester: Requester, principals: Dict[str, Principal],
                 seed_ids: List[int], evidence_dir: Path, source_path: Optional[Path] = None,
                 max_follow_ups: int = 20):
        if not base_url.startswith(("http://", "https://")):
            raise InvestigationError("base_url must be http(s)")
        if len(principals) < 2:
            raise InvestigationError("BOLA investigation needs at least two principals")
        self.base_url = base_url.rstrip("/") + "/"
        self.req = requester
        self.principals = principals
        self.seed_ids = list(dict.fromkeys(int(s) for s in seed_ids))
        self.evidence_dir = Path(evidence_dir)
        self.source = source_intel.analyse(source_path) if source_path else None
        self.max_follow_ups = max_follow_ups
        self.evidence: List[EvidenceRecord] = []
        self._full_bodies: Dict[int, str] = {}
        self._endpoints_cache: List[Endpoint] = []
        self.findings: List[Finding] = []
        self.graph = InvestigationGraph()
        self.relationships: List[Dict[str, Any]] = self.graph.edges
        self.rejected_hypotheses: List[Dict[str, Any]] = []
        self.reached_via: Dict[str, Dict[str, str]] = {}
        self.discrepancies: List[Dict[str, Any]] = []
        self._finding_counter = 0
        self._seq = 0

    # ------------------------------------------------------------ primitives
    async def _get(self, label: str, path: str, principal: Optional[Principal]) -> EvidenceRecord:
        headers = {"Authorization": f"Bearer {principal.token}"} if principal else {}
        ex = await self.req.send("GET", urljoin(self.base_url, path.lstrip("/")), headers=headers,
                                 module="webapi", follow_redirects=False)
        body = ex.response_body or ""
        self._seq += 1
        credential_values = [p.token for p in self.principals.values() if p.token]
        safe_excerpt, _ = redact_sensitive_text(body[:400], secrets=credential_values)
        rec = EvidenceRecord(
            seq=self._seq, label=label, principal=principal.name if principal else "anonymous",
            method="GET", path=path, status=ex.status, owner_id=_owner_of(body),
            body_sha256=hashlib.sha256(body.encode("utf-8")).hexdigest(),
            body_excerpt=safe_excerpt, error=ex.error, ts=round(time.time(), 3),
        )
        self.evidence.append(rec)
        self._full_bodies[rec.seq] = body
        return rec

    def _relate(self, rel: Dict[str, Any]) -> None:
        self.graph.add(rel)

    def _write(self, name: str, payload: Any) -> str:
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        path = self.evidence_dir / f"{name}.json"
        path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        return str(path)

    # ------------------------------------------------------------- discovery
    async def discover(self) -> List[Endpoint]:
        rec = await self._get("discover.openapi", "/api/openapi.json", None)
        if rec.status != 200:
            raise InvestigationError(f"OpenAPI document unavailable (status {rec.status})")
        doc = json.loads(self._body_of(rec))
        endpoints: List[Endpoint] = []
        for template, ops in doc.get("paths", {}).items():
            params = _PARAM.findall(template)
            if "get" not in ops or not params:
                continue
            ep = Endpoint(method="GET", path=template, param=params[0])
            if self.source:
                for r in self.source.routes:
                    if r.path == template:
                        ep.kind, ep.handler = r.kind, r.handler
                        ep.source_guard = self.source.guard_status(r.handler)
            endpoints.append(ep)
        return sorted(endpoints, key=lambda e: e.path)

    def _body_of(self, rec: EvidenceRecord) -> str:
        # Evidence keeps only an excerpt; discovery needs the full body.
        return self._full_bodies[rec.seq]

    # ------------------------------------------------------------ learning
    async def learn_owned(self, ep: Endpoint) -> Dict[str, Dict[int, str]]:
        """Return {principal name: {object id: owner principal}} for objects each principal can read."""
        owned: Dict[str, Dict[int, str]] = {}
        for p in self.principals.values():
            owned[p.name] = {}
            for oid in self.seed_ids:
                path = ep.path.replace("{" + ep.param + "}", str(oid))
                rec = await self._get(f"learn.{ep.path}", path, p)
                if rec.status == 200 and rec.owner_id == p.user_id:
                    owned[p.name][oid] = p.name
        return owned

    # --------------------------------------------------------------- verify
    async def verify_bola(self, ep: Endpoint, object_id: int, owner: Principal, attacker: Principal) -> Finding:
        """Independent verifier. Its requests are separate from the hypothesis test."""
        path = ep.path.replace("{" + ep.param + "}", str(object_id))
        checks: Dict[str, Any] = {}
        notes: List[str] = []
        baseline = await self._get("verify.baseline_owner", path, owner)
        checks["baseline_owner_200_owned"] = baseline.status == 200 and baseline.owner_id == owner.user_id
        attack1 = await self._get("verify.attacker", path, attacker)
        checks["attacker_200"] = attack1.status == 200
        checks["attacker_sees_owner_object"] = attack1.owner_id == owner.user_id
        checks["attacker_body_equals_owner_copy"] = attack1.body_sha256 == baseline.body_sha256
        missing = await self._get("verify.control_nonexistent_id", ep.path.replace("{" + ep.param + "}", "999999"), attacker)
        checks["control_nonexistent_404"] = missing.status == 404
        anon = await self._get("verify.control_unauthenticated", path, None)
        checks["control_unauthenticated_rejected"] = anon.status in (401, 403)
        attack2 = await self._get("verify.attacker_replay", path, attacker)
        checks["replay_reproduces"] = attack2.status == attack1.status and attack2.owner_id == attack1.owner_id

        if not checks["baseline_owner_200_owned"]:
            cls = "Inconclusive"
            notes.append("owner could not read its own object; cannot compare")
        elif attack1.status in (403, 404) or (attack1.status == 200 and attack1.owner_id != owner.user_id):
            cls = "Rejected"
            notes.append("attacker request was refused or returned a different owner")
        elif attack1.status >= 500 or attack1.status == 0:
            cls = "Inconclusive"
            notes.append(f"attacker request failed (status {attack1.status}, error {attack1.error})")
        elif all(checks[k] for k in ("attacker_200", "attacker_sees_owner_object",
                                     "attacker_body_equals_owner_copy", "control_nonexistent_404",
                                     "control_unauthenticated_rejected", "replay_reproduces")):
            cls = "Confirmed"
        elif checks["attacker_200"] and checks["attacker_sees_owner_object"]:
            cls = "Probable"
            notes.append("cross-principal read reproduced but a control or replay did not hold")
        else:
            cls = "Inconclusive"
        self._finding_counter += 1
        fid = f"VF-WEB-{self._finding_counter:04d}"
        evidence_file = self._write(fid, {
            "finding_id": fid, "classification": cls, "endpoint": ep.path, "kind": ep.kind,
            "object_id": object_id, "owner": owner.name, "attacker": attacker.name,
            "checks": checks, "notes": notes,
            "evidence": [e.__dict__ for e in self.evidence[-7:]],
        })
        f = Finding(fid, cls, ep.path, ep.kind, object_id, owner.name, attacker.name, checks, evidence_file, notes)
        self.findings.append(f)
        return f

    # ----------------------------------------------------------- investigate
    async def investigate(self, start_paths: Optional[List[str]] = None) -> Dict[str, Any]:
        """Investigate from ``start_paths`` (default: all routes). Other routes are reached only through follow-ups."""
        endpoints = await self.discover()
        self._endpoints_cache = endpoints
        by_path = {e.path: e for e in endpoints}
        if start_paths is None:
            queue = [e.path for e in endpoints]
        else:
            unknown = [p for p in start_paths if p not in by_path]
            if unknown:
                raise InvestigationError(f"start paths not in the discovered surface: {unknown}")
            queue = list(start_paths)
        done: set = set()
        follow_ups = 0
        tested_pairs: set = set()
        while queue:
            path = queue.pop(0)
            if path in done:
                continue
            done.add(path)
            ep = by_path[path]
            owned = await self.learn_owned(ep)
            for owner_name, objects in owned.items():
                owner = self.principals[owner_name]
                for oid in objects:
                    for attacker in self.principals.values():
                        if attacker.name == owner.name:
                            continue
                        key = (ep.path, oid, attacker.name)
                        if key in tested_pairs:
                            continue
                        tested_pairs.add(key)
                        path_t = ep.path.replace("{" + ep.param + "}", str(oid))
                        probe = await self._get("hypothesis.cross_principal", path_t, attacker)
                        if probe.status != 200 or probe.owner_id != owner.user_id:
                            self.rejected_hypotheses.append({
                                "endpoint": ep.path, "object_id": oid, "owner": owner.name,
                                "attacker": attacker.name, "probe_status": probe.status,
                                "reason": "attacker request refused" if probe.status in (401, 403, 404)
                                else "no owner match at probe", "evidence_seq": probe.seq})
                            continue
                        finding = await self.verify_bola(ep, oid, owner, attacker)
                        if finding.classification == "Confirmed" and follow_ups < self.max_follow_ups:
                            for nxt in self._follow_ups(ep, finding):
                                if nxt not in done and nxt not in queue:
                                    queue.append(nxt)
                                    follow_ups += 1
                                    self.reached_via.setdefault(nxt, {"from": ep.path, "finding": finding.finding_id})
        return self._summary(endpoints)

    def _follow_ups(self, ep: Endpoint, finding: Finding) -> List[str]:
        out: List[str] = []
        # 1. Same resource kind on other routes (includes controls that should be rejected).
        if ep.kind:
            for other in self._endpoints_cache:
                if other.path != ep.path and other.kind == ep.kind:
                    out.append(other.path)
                    self._relate({
                        "from": ep.path, "to": other.path, "relation": "same_resource_kind",
                        "kind": ep.kind, "finding": finding.finding_id})
        # 2. Routes whose handlers reach the same unguarded shared helper in source.
        if self.source and ep.handler:
            for helper, handlers in self.source.shared_helpers().items():
                if helper not in self.source.reachable(ep.handler):
                    continue
                for h in handlers:
                    route = next((r for r in self.source.routes if r.handler == h), None)
                    if route is None or route.path == ep.path:
                        continue
                    status = self.source.guard_status(h)
                    self._relate({
                        "from": ep.path, "to": route.path, "relation": "shared_helper",
                        "helper": helper, "helper_guard": self.source.guard_status(helper)
                        if helper in self.source.functions else "unknown",
                        "handler_guard": status, "finding": finding.finding_id,
                        "source_file": self.source.file})
                    out.append(route.path)
        return out

    def _summary(self, endpoints: List[Endpoint]) -> Dict[str, Any]:
        for ep in endpoints:
            if self.source and ep.source_guard == "guarded":
                confirmed = [f for f in self.findings if f.endpoint == ep.path and f.classification == "Confirmed"]
                if confirmed:
                    self.discrepancies.append({"endpoint": ep.path, "source_guard": "guarded",
                                               "runtime": "Confirmed BOLA", "finding": confirmed[0].finding_id})
        counts = {c: 0 for c in CLASSIFICATIONS}
        for f in self.findings:
            counts[f.classification] = counts.get(f.classification, 0) + 1
        return {
            "endpoints": [ep.__dict__ for ep in endpoints],
            "findings": [f.__dict__ for f in self.findings],
            "relationships": self.relationships,
            "discrepancies": self.discrepancies,
            "counts": counts,
            "rejected_hypotheses": self.rejected_hypotheses,
            "reached_via": self.reached_via,
            "requests": len(self.evidence),
        }
