"""Deterministic hypothesis rules. A hypothesis is a question to test, never a result.

Each hypothesis records the rule that produced it and the observed evidence it cites. Hypotheses
are stored in their own table and never added to scan findings.
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List
from urllib.parse import urlsplit

from .evidence import FILE_PARAMS, REDIRECT_PARAMS, SQL_LIKE_PARAMS

PROPOSED = "PROPOSED"
CONFIRMED_BY_SCANNER = "CONFIRMED_BY_SCANNER"
REFUTED_IN_TESTED_SCOPE = "REFUTED_IN_TESTED_SCOPE"
OPEN_UNRESOLVED = "OPEN_UNRESOLVED"
UNTESTED = "UNTESTED"


@dataclass
class Hypothesis:
    hypothesis_id: str
    class_id: str
    rule_id: str
    claim: str
    evidence: List[str]
    prior: str                     # heuristic strength of the observed signal; never a verification
    status: str = PROPOSED
    scanner_status: str = ""
    source: str = "deterministic-rule"
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _hid(class_id: str, rule_id: str, evidence: List[str]) -> str:
    return "hyp-" + hashlib.sha256(f"{class_id}|{rule_id}|{'|'.join(sorted(evidence))}".encode()).hexdigest()[:12]


def _make(class_id, rule_id, claim, evidence, prior) -> Hypothesis:
    evidence = sorted(set(evidence))
    return Hypothesis(_hid(class_id, rule_id, evidence), class_id, rule_id, claim, evidence, prior)



def hypotheses_from_specialists(reports: List[Dict[str, Any]]) -> List[Hypothesis]:
    """Convert evidence-linked specialist leads into hypotheses, never findings."""
    out: List[Hypothesis] = []
    for report in reports:
        specialist_id = str(report.get("specialist_id", "specialist"))
        # Provider-backed LLM hypotheses must pass the separate skeptical review.
        # Missing, weak, rejected, or failed critic output stays visible in history but
        # cannot influence the execution planner.
        if report.get("orchestration") == "llm-specialist-v1":
            eligible = [lead for lead in report.get("leads", [])
                        if (lead.get("critic_review") or {}).get("verdict") == "SUPPORTED_AS_HYPOTHESIS"]
        else:
            eligible = report.get("leads", [])
        for lead in eligible:
            evidence = sorted({str(item) for item in lead.get("evidence", []) if str(item)})
            if not evidence:
                continue
            class_id = str(lead.get("class_id", "related_review"))
            rule_id = f"SPECIALIST-{specialist_id}-{lead.get('lead_id', 'lead')}"
            hypothesis = _make(class_id, rule_id, str(lead.get("summary", "Specialist review lead")),
                               evidence, str(lead.get("confidence", "low")))
            hypothesis.notes.append("Specialist-generated lead; not a vulnerability determination.")
            out.append(hypothesis)
    seen, unique = set(), []
    for hypothesis in out:
        if hypothesis.hypothesis_id not in seen:
            seen.add(hypothesis.hypothesis_id)
            unique.append(hypothesis)
    return unique


def generate_hypotheses(snap: Dict[str, Any]) -> List[Hypothesis]:
    out: List[Hypothesis] = []
    origin = snap.get("origin", "")
    if origin:
        out.append(_make("configuration", "R-EXP-1",
                         f"Fixed metadata or configuration paths on {origin} may be publicly readable",
                         [origin], "low"))
    if snap.get("dashboard_observed") and origin:
        out.append(_make("authentication_bypass", "R-IDENT-1",
                         "The observed dashboard may take its identity from a client-supplied header",
                         [origin + "/dashboard"], "low"))
    for param in snap.get("parameters", []):
        name, endpoint = str(param["name"]).lower(), str(param["endpoint"])
        location = str(param.get("location", "query")).lower()
        if name in FILE_PARAMS and location == "query":
            out.append(_make("path_traversal", "R-TRAV-1",
                             f"File-like parameter `{name}` on {endpoint} may resolve paths outside its base directory",
                             [endpoint], "medium"))
        if name in REDIRECT_PARAMS and location == "query":
            out.append(_make("open_redirect", "R-REDIR-1",
                             f"Redirect-like parameter `{name}` on {endpoint} may accept an external destination",
                             [endpoint], "medium"))
        if name in SQL_LIKE_PARAMS and location == "query":
            out.append(_make("sqli", "R-SQLI-1",
                             f"Query parameter `{name}` on {endpoint} may reach a database query unparameterized",
                             [endpoint], "low"))
        if name in {"url", "uri", "webhook", "callback", "proxy", "fetch", "resource", "feed", "u"}:
            out.append(_make("ssrf", "R-SSRF-1",
                             f"URL-like parameter `{name}` on {endpoint} may reach a server-side fetch sink",
                             [endpoint], "low"))
        if name in {"cmd", "exec", "command", "shell", "ping", "host", "ip"}:
            out.append(_make("command_injection", "R-CMD-1",
                             f"Command-like parameter `{name}` on {endpoint} may reach an operating-system process",
                             [endpoint], "low"))
        if name in {"filter", "where", "selector", "query", "search", "find", "match"}:
            out.append(_make("nosqli", "R-NOSQL-1",
                             f"Query-language parameter `{name}` on {endpoint} may reach a document-database operator parser",
                             [endpoint], "low"))
        if name in {"template", "view", "tpl", "render", "layout", "theme", "preview"}:
            out.append(_make("template_injection", "R-TPL-1",
                             f"Template-oriented parameter `{name}` on {endpoint} may be interpreted by a server-side template engine",
                             [endpoint], "low"))
        if name in {"price", "amount", "total", "qty", "quantity", "discount", "coupon", "balance", "credit"}:
            out.append(_make("critical_business_logic", "R-LOGIC-1",
                             f"Business-value parameter `{name}` on {endpoint} warrants invariant and server-side recalculation review",
                             [endpoint], "low"))
        if name in {"role", "is_admin", "admin", "permission", "permissions", "owner", "owner_id", "tenant", "tenant_id", "org_id", "account_id"}:
            out.append(_make("mass_assignment", "R-MASS-1",
                             f"Trust-boundary parameter `{name}` on {endpoint} warrants ownership and server-side assignment review",
                             [endpoint], "low"))
        # Generic reflection hypotheses are limited to parameters on observed successful
        # endpoints. They remain candidates until a context-aware verifier runs.
        if location == "query":
            out.append(_make("xss", "R-REFL-1",
                             f"Query parameter `{name}` on {endpoint} may be reflected into an HTML or script context",
                             [endpoint], "low"))

    for signal in snap.get("signals", []):
        kind = str(signal.get("kind", "")).lower()
        source = str(signal.get("url", "") or signal.get("source", ""))
        if source.startswith("inline:"):
            source = source[len("inline:"):]
        if not source or not urlsplit(source).scheme or not urlsplit(source).netloc:
            continue
        mapping = {
            "secret_like": ("sensitive_data_exposure", "R-SECRET-1", "A redacted secret-like pattern was observed in a client asset; validity and scope are unknown."),
            "graphql_hint": ("api_authorization", "R-GQL-1", "Client code references GraphQL; review resolver-level access control and object authorization."),
            "graphql_operation": ("api_authorization", "R-GQL-1", "A GraphQL operation name was observed in client code; review its authorization contract."),
            "websocket_hint": ("websocket_authorization", "R-WS-1", "Client code references WebSocket communication; review handshake and per-message authorization."),
            "source_map": ("information_disclosure", "R-MAP-1", "A source-map reference was observed; determine whether source content is publicly exposed."),
        }
        if kind in mapping:
            cls, rule, claim = mapping[kind]
            out.append(_make(cls, rule, claim, [source], "low"))
    for ep in snap.get("endpoints", []):
        out.append(_make("cors", "R-CORS-1",
                         f"{ep['url']} may reflect untrusted Origin values with credentials",
                         [ep["url"]], "low"))
    for corr in snap.get("correlations", []):
        if corr.get("kind") == "shared_identifier":
            out.append(_make("bola", "R-BOLA-1",
                             f"Identifier `{corr['key']}` is shared across endpoints; object ownership is untested",
                             corr["endpoints"], "low"))
    # Deduplicate by id while keeping the first occurrence (deterministic order).
    seen, unique = set(), []
    for h in out:
        if h.hypothesis_id not in seen:
            seen.add(h.hypothesis_id)
            unique.append(h)
    return unique
