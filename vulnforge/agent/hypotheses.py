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
        name, endpoint = param["name"], param["endpoint"]
        if name in FILE_PARAMS:
            out.append(_make("path_traversal", "R-TRAV-1",
                             f"File-like parameter `{name}` on {endpoint} may resolve paths outside its base directory",
                             [endpoint], "medium"))
        if name in REDIRECT_PARAMS:
            out.append(_make("open_redirect", "R-REDIR-1",
                             f"Redirect-like parameter `{name}` on {endpoint} may accept an external destination",
                             [endpoint], "medium"))
        if name in SQL_LIKE_PARAMS:
            out.append(_make("sqli", "R-SQLI-1",
                             f"Query parameter `{name}` on {endpoint} may reach a database query unparameterized",
                             [endpoint], "low"))
        out.append(_make("xss", "R-REFL-1",
                         f"Query parameter `{name}` on {endpoint} may be reflected unencoded in HTML",
                         [endpoint], "low"))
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
