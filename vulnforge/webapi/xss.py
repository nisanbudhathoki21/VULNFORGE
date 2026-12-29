"""Reflected cross-site scripting investigation with independent execution validation.

Per (endpoint, parameter):

1. Probe: send a unique alphanumeric nonce with each special character placed next to it.
   This shows whether the input is reflected, which special characters survive
   verbatim, and the parser context of every reflection.
2. Candidates: for each context, send the context-appropriate payloads. Each payload
   calls only ``window.__vf_hit('<nonce>')``.
3. Validate: the exact response is rendered in the controlled browser with the same
   headers, and every other request is aborted. The result is Confirmed only if the
   nonce's marker ran.
4. Controls: an encoded-markup control and a plain-text control are sent to the same
   parameter. Encoded markup must never execute. If it does, the harness is faulty and
   the parameter is Inconclusive.
5. Replay: a Confirmed candidate is sent again in a fresh browser context. If it does not
   reproduce, the result is Probable.
6. CSP what-if: if a candidate is inert only because of Content-Security-Policy, it is
   Mitigated. The same response is rendered again with the policy removed to check
   whether the injection would execute.

Classes: Confirmed, Mitigated, Probable, Inconclusive, Rejected. Only an executed marker
gives Confirmed. A reflection by itself is always Rejected.

Requests go through the governed Requester. The browser never sends a request for the
target. The Requester runs on a private event loop thread, so this investigator is
synchronous and can drive the synchronous browser API.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode, urljoin

from . import html_context as hc
from . import source_intel
from .evidence import redact_headers, redact_sensitive_text, requester_secrets
from .browser import ExecutionValidator
from ..http.client import ScanAborted
from .engine import InvestigationError
from .graph import InvestigationGraph

MARKER = "window.__vf_hit('{nonce}')"
CLASSES = ("Confirmed", "Mitigated", "Probable", "Inconclusive", "Rejected")
POSITIVE = ("Confirmed", "Mitigated", "Probable")
MAX_CONTEXTS = 4


class LoopThread:
    """Runs coroutines on a private event loop so the sync browser API can run on the caller's thread."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()

    def run(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result()

    def close(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)
        self.loop.close()


@dataclass
class XParam:
    name: str
    location: str        # path | query | header | body


@dataclass
class XEndpoint:
    method: str
    path: str
    params: List[XParam]
    handler: Optional[str] = None


def _hdr(headers: Dict[str, str], name: str) -> str:
    for k, v in (headers or {}).items():
        if k.lower() == name.lower():
            return v
    return ""


class XssInvestigator:
    def __init__(self, *, base_url: str, requester, evidence_dir: Path,
                 source_path: Optional[Path] = None, loop: LoopThread,
                 max_follow_ups: int = 40, crawl_start: Optional[List[str]] = None) -> None:
        if not base_url.startswith(("http://", "https://")):
            raise InvestigationError("base_url must be http(s)")
        self.base_url = base_url.rstrip("/") + "/"
        self.req = requester
        self._redaction_secrets = requester_secrets(requester)
        self.loop = loop
        self.evidence_dir = Path(evidence_dir)
        self.source = source_intel.analyse(source_path) if source_path else None
        self.max_follow_ups = max_follow_ups
        self.graph = InvestigationGraph()
        self.evidence: List[Dict[str, Any]] = []
        self._bodies: Dict[int, Tuple[str, Dict[str, str]]] = {}
        self.results: List[Dict[str, Any]] = []
        self.crawl_start = list(crawl_start or [])
        self.discovery: Dict[str, Any] = {"mode": None}
        self.browser: Optional[ExecutionValidator] = None
        self.selfcheck: Dict[str, Any] = {}
        self._seq = 0
        self._seq_log: List[int] = []
        self._finding_counter = 0

    # ----------------------------------------------------------- transport
    def _build(self, ep: XEndpoint, tested: XParam, value: str) -> Tuple[str, str, Dict[str, str], Optional[str]]:
        path = ep.path
        query: Dict[str, str] = {}
        headers: Dict[str, str] = {}
        form: Dict[str, str] = {}
        for p in ep.params:
            v = value if p is tested else "1"
            if p.location == "path":
                path = path.replace("{" + p.name + "}", quote(v, safe=""))
            elif p.location == "query":
                query[p.name] = v
            elif p.location == "header":
                headers[p.name] = v
            elif p.location == "body":
                form[p.name] = v
        url = urljoin(self.base_url, path.lstrip("/"))
        if query:
            url += "?" + urlencode(query, quote_via=quote)
        body = None
        if form:
            body = urlencode(form, quote_via=quote)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        return ep.method, url, headers, body

    def _send(self, ep: XEndpoint, tested: XParam, value: str, label: str):
        method, url, headers, body = self._build(ep, tested, value)
        ex = self.loop.run(self.req.send(method, url, headers=headers or None, body=body,
                                         module="webapi-xss", follow_redirects=False))
        self._seq += 1
        resp_body = ex.response_body or ""
        ct = _hdr(ex.response_headers, "content-type")
        _safe_headers, headers_redacted = redact_headers(ex.response_headers, secrets=self._redaction_secrets)
        safe_csp, csp_redacted = redact_sensitive_text(_hdr(ex.response_headers, "content-security-policy"),
                                                        secrets=self._redaction_secrets)
        rec = {"seq": self._seq, "label": label, "method": method, "url": url, "status": ex.status,
               "error": ex.error, "content_type": ct,
               "csp": safe_csp,
               "body_sha256": hashlib.sha256(resp_body.encode("utf-8")).hexdigest(),
               "body_bytes": len(resp_body.encode("utf-8")),
               "response_headers_redacted": bool(headers_redacted),
               "csp_redacted": bool(csp_redacted)}
        self.evidence.append(rec)
        self._seq_log.append(self._seq)
        self._bodies[self._seq] = (resp_body, dict(ex.response_headers or {}))
        return ex, rec

    def _nonce(self, ep: XEndpoint, param: XParam, label: str) -> str:
        digest = hashlib.sha256(f"{self.base_url}|{ep.method}|{ep.path}|{param.name}|{label}".encode()).hexdigest()
        return "vf" + digest[:12]

    # ----------------------------------------------------------- discovery
    def discover(self) -> List[XEndpoint]:
        ex = self.loop.run(self.req.send("GET", urljoin(self.base_url, "api/openapi.json"), module="webapi-xss",
                                         follow_redirects=False))
        if ex.status != 200:
            if not self.crawl_start:
                raise InvestigationError(f"OpenAPI document unavailable (status {ex.status}) and no crawl start paths given")
            return self._discover_by_crawl()
        self.discovery = {"mode": "openapi"}
        doc = json.loads(ex.response_body)
        endpoints: List[XEndpoint] = []
        for path, ops in sorted(doc.get("paths", {}).items()):
            for method, op in ops.items():
                if method.lower() not in ("get", "post"):
                    continue
                params = [XParam(p["name"], p["in"]) for p in op.get("parameters", [])]
                form = (op.get("requestBody", {}).get("content", {})
                        .get("application/x-www-form-urlencoded", {}).get("schema", {}).get("properties", {}))
                params += [XParam(k, "body") for k in form]
                ep = XEndpoint(method=method.upper(), path=path, params=params)
                if self.source:
                    route = next((r for r in self.source.routes if r.path == path and r.method == ep.method), None)
                    if route:
                        ep.handler = route.handler
                endpoints.append(ep)
        return endpoints

    def _discover_by_crawl(self) -> List[XEndpoint]:
        """Fallback for applications without an OpenAPI document: bounded HTML crawl (see crawl.py)."""
        from . import crawl as crawl_mod
        result = crawl_mod.crawl(self.loop, self.req, self.base_url, list(self.crawl_start))
        self.discovery = {"mode": "crawl", "pages": result.pages, "skipped": result.skipped,
                          "unsupported": result.unsupported}
        endpoints = []
        for ep in result.endpoints:
            params = [XParam(n, loc) for n, loc in ep["params"]]
            endpoints.append(XEndpoint(method=ep["method"], path=ep["path"], params=params))
        return endpoints

    # ----------------------------------------------------------- one parameter
    def _run_candidate(self, ep, param, ctx, ci, tpl, res) -> Optional[Dict[str, Any]]:
        nonce = self._nonce(ep, param, f"cand:{ctx.kind}:{ctx.tag}:{ctx.attr}:{ci}")
        value = tpl.replace("F", MARKER.format(nonce=nonce))
        ex, rec = self._send(ep, param, value, f"candidate.{ctx.kind}.{ci}")
        cand = {"context": ctx.kind, "template": tpl, "nonce": nonce, "seq": rec["seq"],
                "status": ex.status, "value": value, "outcome": None, "browser": None, "what_if": None}
        res["candidates"].append(cand)
        if ex.status == 0 or ex.error:
            cand["outcome"] = "request-error"
            res["errors"] += 1
            return None
        body, headers = self._bodies[rec["seq"]]
        if nonce not in body:
            cand["outcome"] = "neutralized"
            return None
        run = self.browser.probe(url=rec["url"], headers=headers, body=body, status=ex.status)
        cand["browser"] = run
        if nonce in run["hits"]:
            cand["outcome"] = "executed"
            return cand
        cand["outcome"] = "inert"
        if rec["csp"]:
            what_if = self.browser.probe(url=rec["url"], headers=headers, body=body, status=ex.status,
                                         ignore_csp=True)
            cand["what_if"] = {"hits": what_if["hits"], "csp_ignored": True}
            if nonce in what_if["hits"]:
                cand["outcome"] = "blocked-by-csp"
        return None

    def _replay(self, ep, param, winner: Dict[str, Any]) -> bool:
        ex, rec = self._send(ep, param, winner["value"], "replay.winning-candidate")
        if ex.status == 0 or ex.error:
            return False
        body, headers = self._bodies[rec["seq"]]
        run = self.browser.probe(url=rec["url"], headers=headers, body=body, status=ex.status)
        return winner["nonce"] in run["hits"]

    def _new_result(self, ep: XEndpoint, param: XParam) -> Dict[str, Any]:
        res: Dict[str, Any] = {"endpoint": ep.path, "method": ep.method, "parameter": param.name,
                               "location": param.location, "handler": ep.handler, "classification": None,
                               "reason": "", "reflections": 0, "survival": {}, "contexts": [],
                               "candidates": [], "controls": {}, "replay": None, "errors": 0, "winner": None,
                               "source_sinks": [], "source_note": ""}
        if self.source and ep.handler:
            res["source_sinks"] = self.source.unsafe_sinks(ep.handler)
        return res

    def test_param(self, ep: XEndpoint, param: XParam) -> Dict[str, Any]:
        res = self._new_result(ep, param)
        self._seq_log = []
        base = self._nonce(ep, param, "probe")
        # 1. Canary: the nonce alone, so every reflection is clean and its context is exact.
        ex, rec = self._send(ep, param, base, "canary")
        if ex.status == 0 or ex.error:
            return self._finish(res, "Inconclusive", f"canary request failed ({ex.error or ex.status})")
        body, headers = self._bodies[rec["seq"]]
        ct = _hdr(headers, "content-type")
        idxs, start = [], 0
        while (i := body.find(base, start)) != -1:
            idxs.append(i)
            start = i + len(base)
        res["reflections"] = len(idxs)
        if not idxs:
            return self._finish(res, "Rejected", "no reflection of the input")
        if "html" not in ct.lower():
            return self._finish(res, "Rejected", f"reflected, but the response is {ct or 'untyped'} and is not rendered as HTML")
        # 2. Special characters: which of them survive verbatim next to the nonce.
        ex_s, rec_s = self._send(ep, param, hc.probe_value(base), "probe.specials")
        if ex_s.status == 0 or ex_s.error:
            return self._finish(res, "Inconclusive", f"special-character probe failed ({ex_s.error or ex_s.status})")
        res["survival"] = hc.reflection_survival(self._bodies[rec_s["seq"]][0], base)
        contexts = []
        for i in idxs:
            c = hc.context_at(body, i)
            if c not in contexts:
                contexts.append(c)
        res["contexts"] = [c.__dict__ for c in contexts[:MAX_CONTEXTS]]

        winner = None
        for ctx in contexts[:MAX_CONTEXTS]:
            for ci, tpl in enumerate(hc.candidates_for(ctx)):
                winner = self._run_candidate(ep, param, ctx, ci, tpl, res)
                if winner:
                    break
            if winner:
                break

        # Controls run on the same parameter. Encoded markup must never execute.
        enc_nonce = self._nonce(ep, param, "control.encoded")
        enc_value = "&lt;svg/onload=" + MARKER.format(nonce=enc_nonce) + "&gt;"
        ex_c, rec_c = self._send(ep, param, enc_value, "control.encoded")
        enc_hit = False
        if ex_c.status and not ex_c.error:
            cb, ch = self._bodies[rec_c["seq"]]
            enc_hit = enc_nonce in self.browser.probe(url=rec_c["url"], headers=ch, body=cb, status=ex_c.status)["hits"]
        plain_value = "vfctrl" + self._nonce(ep, param, "control.plain")
        ex_p, rec_p = self._send(ep, param, plain_value, "control.plain")
        res["controls"] = {"encoded_markup_executed": enc_hit, "plain_text_status": ex_p.status,
                           "harness_ok": not enc_hit}
        if enc_hit:
            return self._finish(res, "Inconclusive", "encoded-markup control executed: validator fault, result not trusted")

        if winner:
            res["winner"] = {k: winner[k] for k in ("context", "template", "nonce", "seq")}
            reproduced = self._replay(ep, param, winner)
            res["replay"] = {"reproduced": reproduced}
            cls = "Confirmed" if reproduced else "Probable"
            reason = "marker executed in the browser under the deployed policy"
            if not reproduced:
                reason += "; replay did not reproduce"
            return self._finish(res, cls, reason)
        if res["errors"] and not any(c["outcome"] in ("inert", "neutralized", "blocked-by-csp") for c in res["candidates"]):
            return self._finish(res, "Inconclusive", "candidate requests failed")
        if any(c["outcome"] == "blocked-by-csp" for c in res["candidates"]):
            return self._finish(res, "Mitigated", "injection executes only when the Content-Security-Policy is removed")
        return self._finish(res, "Rejected", "reflected, but no candidate executed (encoded, stripped, or inert in every context)")

    def _finish(self, res: Dict[str, Any], cls: str, reason: str) -> Dict[str, Any]:
        res["classification"] = cls
        res["reason"] = reason
        res["seqs"] = list(self._seq_log)
        if res["source_sinks"] and cls == "Rejected":
            res["source_note"] = f"source flags sink {', '.join(res['source_sinks'])}; runtime did not execute it"
        if not res["source_sinks"] and cls == "Confirmed" and self.source and res["handler"]:
            res["source_note"] = "runtime executed the injection but source shows escaping on every path"
        return res

    # ----------------------------------------------------------- investigation
    def investigate(self, validator: ExecutionValidator, start: Optional[List[Tuple[str, str, str]]] = None) -> Dict[str, Any]:
        # Reflected-XSS probes send payloads. Only profiles that allow active testing may run them,
        # and that is checked before any request or browser work.
        if not getattr(self.req.profile, "allows_active", False):
            raise InvestigationError(f"reflected-XSS probing is active testing and is not permitted by profile "
                                     f"'{self.req.profile.name}'")
        self.browser = validator
        self.selfcheck = validator.selfcheck()
        if not self.selfcheck["ok"]:
            raise InvestigationError(f"browser validator self-check failed: {self.selfcheck}")
        self.aborted = None
        try:
            endpoints = self.discover()
        except ScanAborted as exc:
            # Budget exhaustion or operator stop: nothing is confirmed; the run is reported as aborted.
            self.aborted = str(exc)
            return self._summary([])
        by_key = {(e.method, e.path): e for e in endpoints}
        if start is None:
            queue = [(e.method, e.path, p.name) for e in endpoints for p in e.params]
        else:
            for m, path, _ in start:
                if (m, path) not in by_key:
                    raise InvestigationError(f"start route not in the discovered surface: {m} {path}")
            queue = list(start)
        done: set = set()
        follow_ups = 0
        while queue:
            key = queue.pop(0)
            if key in done:
                continue
            done.add(key)
            method, path, pname = key
            ep = by_key[(method, path)]
            param = next(p for p in ep.params if p.name == pname)
            try:
                res = self.test_param(ep, param)
            except ScanAborted as exc:
                self.aborted = str(exc)
                res = self._new_result(ep, param)
                self._finish(res, "Inconclusive", f"scan aborted before a verdict: {exc}")
                self.results.append(res)
                break
            self.results.append(res)
            if res["classification"] in POSITIVE and follow_ups < self.max_follow_ups:
                for nxt in self._follow_ups(ep, param, res, by_key):
                    if nxt not in done and nxt not in queue:
                        queue.append(nxt)
                        follow_ups += 1
        return self._summary(endpoints)

    def _follow_ups(self, ep: XEndpoint, param: XParam, res: Dict[str, Any], by_key) -> List[Tuple[str, str, str]]:
        out: List[Tuple[str, str, str]] = []
        for other in by_key.values():
            for p in other.params:
                if other is ep and p.name == param.name:
                    continue
                if other is not ep and p.name == param.name:
                    self.graph.add({"from": f"{ep.method} {ep.path}#{param.name}",
                                    "to": f"{other.method} {other.path}#{p.name}",
                                    "relation": "same_parameter", "name": p.name})
                    out.append((other.method, other.path, p.name))
                if other is ep:
                    self.graph.add({"from": f"{ep.method} {ep.path}#{param.name}",
                                    "to": f"{other.method} {other.path}#{p.name}",
                                    "relation": "same_endpoint"})
                    out.append((other.method, other.path, p.name))
        if self.source and ep.handler:
            for sink in res["source_sinks"]:
                for other in by_key.values():
                    if other is ep or not other.handler:
                        continue
                    if sink in self.source.unsafe_sinks(other.handler):
                        for p in other.params:
                            self.graph.add({"from": f"{ep.method} {ep.path}", "to": f"{other.method} {other.path}",
                                            "relation": "shared_render_sink", "sink": sink, "parameter": p.name})
                            out.append((other.method, other.path, p.name))
        return out

    # ----------------------------------------------------------- reporting
    def _write_finding(self, res: Dict[str, Any]) -> Dict[str, Any]:
        self._finding_counter += 1
        fid = f"VF-XSS-{self._finding_counter:04d}"
        body_file, body_sha = None, None
        body_redacted = False
        response_body_sha = None
        pick = res["winner"]["seq"] if res.get("winner") else None
        if pick is not None:
            body, _response_headers = self._bodies[pick]
            safe_body, body_redacted = redact_sensitive_text(body, secrets=self._redaction_secrets)
            response_body_sha = next((e.get("body_sha256") for e in self.evidence if e.get("seq") == pick),
                                     hashlib.sha256(body.encode("utf-8")).hexdigest())
            self.evidence_dir.mkdir(parents=True, exist_ok=True)
            bdir = self.evidence_dir / "bodies"
            bdir.mkdir(parents=True, exist_ok=True)
            body_file = str(bdir / f"{fid}.html")
            Path(body_file).write_text(safe_body, encoding="utf-8")
            body_sha = hashlib.sha256(safe_body.encode("utf-8")).hexdigest()
        record = {"finding_id": fid, "classification": res["classification"], "reason": res["reason"],
                  "endpoint": res["endpoint"], "method": res["method"], "parameter": res["parameter"],
                  "location": res["location"], "handler": res["handler"], "contexts": res["contexts"],
                  "survival": res["survival"], "candidates": res["candidates"], "controls": res["controls"],
                  "replay": res["replay"], "winner": res["winner"], "source_sinks": res["source_sinks"],
                  "source_note": res["source_note"], "body_file": body_file, "body_sha256": body_sha,
                  "response_body_sha256": response_body_sha, "body_redacted": body_redacted,
                  "validator": self.selfcheck, "requests": [e for e in self.evidence if e["seq"] in res["seqs"]]}
        path = self.evidence_dir / f"{fid}.json"
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record, indent=2, sort_keys=True, default=str), encoding="utf-8")
        res["finding_id"] = fid
        res["evidence_file"] = str(path)
        record["evidence_file"] = str(path)
        return record

    def _root_causes(self, positives: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        groups: Dict[str, List[Dict[str, Any]]] = {}
        for r in positives:
            key = r["source_sinks"][0] if r["source_sinks"] else f"unattributed:{r['method']} {r['endpoint']}:{r['parameter']}"
            groups.setdefault(key, []).append(r)
        out = []
        for i, (key, members) in enumerate(sorted(groups.items()), start=1):
            rank = {c: n for n, c in enumerate(("Confirmed", "Mitigated", "Probable"))}
            strongest = min(members, key=lambda m: rank[m["classification"]])["classification"]
            fn = self.source.functions.get(key) if self.source and not key.startswith("unattributed") else None
            out.append({"root_id": f"RC-XSS-{i:04d}", "sink": None if key.startswith("unattributed") else key,
                        "source_file": fn.file if fn else None, "source_line": fn.line if fn else None,
                        "classification": strongest,
                        "instances": [{"finding_id": m["finding_id"], "method": m["method"], "endpoint": m["endpoint"],
                                       "parameter": m["parameter"], "classification": m["classification"]} for m in members]})
        return out

    def _summary(self, endpoints: List[XEndpoint]) -> Dict[str, Any]:
        findings, rejected, discrepancies, source_notes = [], [], [], []
        for res in self.results:
            if res["classification"] == "Rejected":
                rejected.append({"endpoint": res["endpoint"], "parameter": res["parameter"], "reason": res["reason"]})
            else:
                rec = self._write_finding(res)
                findings.append(rec)
            if res["source_note"]:
                source_notes.append({"endpoint": res["endpoint"], "parameter": res["parameter"],
                                     "note": res["source_note"]})
                if res["classification"] in POSITIVE and "source shows escaping" in res["source_note"]:
                    discrepancies.append({"endpoint": res["endpoint"], "parameter": res["parameter"],
                                          "source": "escaped on every path", "runtime": res["classification"]})
        counts = {c: 0 for c in CLASSES}
        for res in self.results:
            counts[res["classification"]] = counts.get(res["classification"], 0) + 1
        positives = [r for r in findings if r["classification"] in POSITIVE]
        reached = {}
        for e in self.graph.edges:
            if e.get("relation") in ("same_parameter", "shared_render_sink", "same_endpoint"):
                reached.setdefault(e["to"], {"from": e["from"], "relation": e["relation"]})
        return {
            "endpoints": [{"method": e.method, "path": e.path, "handler": e.handler,
                           "params": [p.__dict__ for p in e.params]} for e in endpoints],
            "findings": findings,
            "aborted": self.aborted,
            "discovery": self.discovery,
            "rejected_hypotheses": rejected,
            "relationships": self.graph.edges,
            "reached_via": reached,
            "discrepancies": discrepancies,
            "source_notes": source_notes,
            "root_causes": self._root_causes(positives),
            "counts": counts,
            "requests": len(self.evidence),
            "validator": self.selfcheck,
            "results": [{k: v for k, v in r.items() if k != "candidates"} | {"finding_id": r.get("finding_id")}
                        for r in self.results],
            "unsupported": self.source.unsupported if self.source else [],
        }
