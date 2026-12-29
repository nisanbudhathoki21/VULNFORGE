"""Deterministic investigation specialists with explicit evidence contracts.

Specialists do not execute requests and cannot create verified findings. They inspect the
read-only assessment snapshot and return bounded, traceable investigation leads. Active
verification remains exclusively in the central planner and scanner pipeline.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, Iterable, List
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Lead:
    lead_id: str
    class_id: str
    summary: str
    evidence: List[str]
    confidence: str = "low"


@dataclass
class SpecialistReport:
    specialist_id: str
    status: str
    inspected_items: int
    leads: List[Lead] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        value = asdict(self)
        value["leads"] = [asdict(lead) for lead in self.leads]
        return value


def _observed_urls(snap: Dict[str, Any]) -> set[str]:
    values = set()
    for collection in (snap.get("endpoints", []), snap.get("pages", [])):
        for item in collection:
            value = str(item.get("url", ""))
            if _is_url(value):
                values.add(value)
    return values


def _report(name: str, inspected: int, leads: Iterable[Lead], limitations: Iterable[str] = (),
            observed_urls: set[str] | None = None) -> SpecialistReport:
    rows = list(leads)
    # Contract: every lead cites one or more URLs already seen in the scoped snapshot.
    rows = [lead for lead in rows if lead.evidence and all(_is_url(x) for x in lead.evidence)
            and (observed_urls is None or all(x in observed_urls for x in lead.evidence))]
    return SpecialistReport(name, "LEADS_FOUND" if rows else "NO_LEAD", inspected, rows, list(limitations))


def _is_url(value: str) -> bool:
    p = urlsplit(str(value))
    return p.scheme in ("http", "https") and bool(p.netloc)


def endpoint_specialist(snap: Dict[str, Any]) -> SpecialistReport:
    endpoints = list(snap.get("endpoints", []))
    leads = []
    for ep in endpoints:
        url = str(ep.get("url", ""))
        path = urlsplit(url).path.lower()
        if _is_url(url) and any(token in path for token in ("/api", "/graphql", "/swagger", "/openapi")):
            leads.append(Lead("endpoint-api-" + str(len(leads) + 1), "api_surface",
                              "Observed API-like endpoint should be correlated with its schema and access-control surface.", [url]))
    return _report("endpoint_mapper", len(endpoints), leads,
                   ["Only endpoints observed by the crawler are considered; hidden routes are not inferred."],
                   _observed_urls(snap))


def input_specialist(snap: Dict[str, Any]) -> SpecialistReport:
    params = list(snap.get("parameters", []))
    leads = []
    for param in params:
        url = str(param.get("endpoint", ""))
        name = str(param.get("name", "")).lower()
        location = str(param.get("location", "query")).lower()
        if not _is_url(url):
            continue
        if name in {"file", "filename", "path", "doc", "document", "template", "include"} and location == "query":
            cls, why = "path_traversal", "Query-string file input merits bounded path-handling review."
        elif name in {"next", "redirect", "return", "returnto", "continue", "dest", "destination"} and location == "query":
            cls, why = "open_redirect", "Query-string redirect input merits destination-validation review."
        elif name in {"id", "user", "account", "tenant", "object", "record"}:
            cls, why = "bola", "Object-identifier input merits ownership and authorization review."
        else:
            continue
        leads.append(Lead(f"input-{cls}-{len(leads) + 1}", cls, f"Parameter `{name}`: {why}", [url], "medium"))
    return _report("input_surface", len(params), leads,
                   ["Parameter names are heuristic signals, not proof of reachability or vulnerability."],
                   _observed_urls(snap))


def identity_specialist(snap: Dict[str, Any]) -> SpecialistReport:
    pages = list(snap.get("pages", []))
    dashboard = bool(snap.get("dashboard_observed"))
    origin = str(snap.get("origin", ""))
    leads = []
    if dashboard and _is_url(origin):
        leads.append(Lead("identity-dashboard-1", "authentication_bypass",
                          "A dashboard route was observed; its authentication boundary needs explicit review.",
                          [origin.rstrip("/") + "/dashboard"]))
    return _report("identity_boundary", len(pages), leads,
                   ["No identity claims are sent by this specialist; authenticated behavior requires configured identities and approval."],
                   _observed_urls(snap))


def api_contract_specialist(snap: Dict[str, Any]) -> SpecialistReport:
    endpoints = list(snap.get("endpoints", []))
    leads = []
    for ep in endpoints:
        url = str(ep.get("url", ""))
        path = urlsplit(url).path.lower()
        if _is_url(url) and any(path.endswith(suffix) for suffix in ("/openapi.json", "/swagger.json", "/api-docs")):
            leads.append(Lead("api-contract-" + str(len(leads) + 1), "api_schema",
                              "An API description endpoint was observed and should be parsed as a declared contract, not treated as validated behavior.",
                              [url]))
    return _report("api_contract", len(endpoints), leads,
                   ["Schema declarations do not establish that operations are reachable or vulnerable."],
                   _observed_urls(snap))


def _signal_evidence(signal: Dict[str, Any], observed_urls: set[str]) -> List[str]:
    """Return only URLs already represented in the in-scope assessment snapshot."""
    candidates = [str(signal.get("url", "")), str(signal.get("source", ""))]
    source = str(signal.get("source", ""))
    if source.startswith("inline:"):
        candidates.append(source[len("inline:"):])
    return sorted({item for item in candidates if item in observed_urls and _is_url(item)})


def frontend_surface_specialist(snap: Dict[str, Any]) -> SpecialistReport:
    """Correlate JavaScript discovery signals without treating them as executable proof."""
    endpoints = list(snap.get("endpoints", []))
    pages = list(snap.get("pages", []))
    observed_urls = {str(item.get("url", "")) for item in endpoints + pages}
    leads: List[Lead] = []
    inspected = 0
    for signal in snap.get("signals", []):
        inspected += 1
        kind = str(signal.get("kind", "")).lower()
        evidence = _signal_evidence(signal, observed_urls)
        if not evidence:
            continue
        if kind == "secret_like":
            cls = "sensitive_data_exposure"
            summary = "A client-side asset contains a redacted secret-like pattern; validate whether the value is a live credential and revoke if exposed."
        elif kind in {"websocket_hint", "sse_hint"}:
            cls = "websocket_authorization"
            summary = "A real-time communication endpoint is referenced by client code; review handshake and per-message authorization."
        elif kind in {"graphql_hint", "graphql_operation"}:
            cls = "api_authorization"
            summary = "Client code references GraphQL; correlate operations with resolver-level authorization and object ownership."
        elif kind == "source_map":
            cls = "information_disclosure"
            summary = "A source-map reference is present; determine whether source content is publicly retrievable and contains sensitive implementation details."
        elif kind in {"spa_route", "js_path", "js_endpoint"}:
            cls = "api_authorization" if "api" in str(signal.get("detail", "")).lower() else "authorization_bypass"
            summary = "A client-side route or endpoint reference provides an additional surface for access-control review; route discovery is not proof of reachability."
        else:
            continue
        leads.append(Lead(f"frontend-{kind}-{len(leads) + 1}", cls, summary, evidence, "low"))
    return _report("frontend_surface", inspected, leads,
                   ["Static JavaScript signals do not prove runtime reachability, credential validity, or browser exploitability."],
                   observed_urls)


def business_logic_specialist(snap: Dict[str, Any]) -> SpecialistReport:
    """Identify state and trust-boundary surfaces from observed parameters and forms."""
    params = list(snap.get("parameters", []))
    endpoints = {str(item.get("url", "")): item for item in snap.get("endpoints", [])}
    leads: List[Lead] = []
    financial = {"price", "amount", "total", "qty", "quantity", "discount", "coupon", "balance", "credit", "quantity", "shipping"}
    privilege = {"role", "is_admin", "admin", "permission", "permissions", "owner", "owner_id", "tenant", "tenant_id", "org_id", "account_id"}
    url_fetch = {"url", "uri", "webhook", "callback", "proxy", "fetch", "resource", "feed", "dest", "destination"}
    for item in params:
        url = str(item.get("endpoint", ""))
        name = str(item.get("name", "")).lower()
        if url not in endpoints:
            continue
        if name in financial:
            leads.append(Lead(f"logic-financial-{len(leads) + 1}", "critical_business_logic",
                              f"Observed business-value parameter `{name}`; inspect server-side price, quantity, discount and state-transition invariants.", [url], "low"))
        if name in privilege:
            leads.append(Lead(f"logic-trust-{len(leads) + 1}", "mass_assignment",
                              f"Observed ownership or privilege-related parameter `{name}`; inspect whether the server derives this field from trusted identity rather than client input.", [url], "low"))
        if name in url_fetch:
            leads.append(Lead(f"logic-fetch-{len(leads) + 1}", "ssrf",
                              f"Observed URL-like parameter `{name}`; establish whether a server-side fetch sink exists before any SSRF test.", [url], "low"))
    for url, endpoint in endpoints.items():
        if endpoint.get("source") == "form" and str(endpoint.get("method", "GET")).upper() not in {"GET", "HEAD"}:
            leads.append(Lead(f"logic-form-{len(leads) + 1}", "csrf",
                              "A state-changing form action was observed; review anti-CSRF tokens, origin validation and cookie policy before testing.", [url], "low"))
    return _report("business_logic", len(params) + len(endpoints), leads,
                   ["Parameter and form names are prioritization clues; business impact and server-side trust behavior require independent verification."],
                   _observed_urls(snap))


def source_code_specialist(snap: Dict[str, Any]) -> SpecialistReport:
    """Turn parser-backed local code flows into review leads, never scanner findings."""
    items = list(snap.get("source_findings", []))
    leads: List[Lead] = []
    for item in items[:250]:
        if not isinstance(item, dict) or not item.get("evidence_id"):
            continue
        category = str(item.get("category", "source_code_review"))
        file_name = str(item.get("file", "unknown"))
        line = int(item.get("line", 0) or 0)
        sink = str(item.get("sink", "sensitive sink"))[:120]
        leads.append(Lead(
            f"source-flow-{len(leads) + 1}", "source_code_review",
            f"Parser-backed source-flow candidate: {category} at {file_name}:{line} reaches {sink}. "
            "Review sanitization, trust boundaries, route reachability and framework controls; this is not a confirmed vulnerability.",
            [f"source://{item['evidence_id']}"], "low"))
    # Source evidence is a stable file/line fingerprint rather than an HTTP URL. It is
    # intentionally excluded from active target planning until mapped to an observed route.
    return SpecialistReport("source_code_architect", "LEADS_FOUND" if leads else "NO_LEAD",
        len(items), leads,
        ["Source-flow leads are static analysis observations only.",
         "Source-only evidence cannot authorize or schedule network tests.",
         "Interprocedural propagation and framework semantics require additional adapters."])


def related_finding_specialist(snap: Dict[str, Any]) -> SpecialistReport:
    """Expand a verified issue into nearby, evidence-linked review leads—never auto-confirming them."""
    endpoints = {str(item.get("url", "")) for item in snap.get("endpoints", []) if _is_url(str(item.get("url", "")))}
    correlations = list(snap.get("correlations", []))
    findings = list(snap.get("verified_findings", []))
    leads: List[Lead] = []
    for finding in findings:
        root = str(finding.get("endpoint", ""))
        if root not in endpoints:
            continue
        title = str(finding.get("title", "security finding"))
        category = str(finding.get("category", "")).lower()
        if "bola" in category or "object" in category or "authorization" in category:
            class_id = "bola"
        elif "traversal" in category or "path" in category:
            class_id = "path_traversal"
        elif "redirect" in category:
            class_id = "open_redirect"
        else:
            class_id = "related_review"
        for corr in correlations:
            related = [str(url) for url in corr.get("endpoints", []) if str(url) in endpoints and str(url) != root]
            if root not in corr.get("endpoints", []) or not related:
                continue
            for target in related:
                relation = str(corr.get("kind", "observed_relation"))
                leads.append(Lead(
                    f"related-{finding.get('id', 'finding')}-{len(leads) + 1}", class_id,
                    f"Verified finding `{title}` has a related endpoint candidate through `{relation}`. Independently test the same security property at this endpoint; the relationship alone does not establish a second vulnerability.",
                    [root, target], "medium"))
    return _report("related_finding_investigator", len(findings) + len(correlations), leads,
                   ["Only independently VERIFIED findings seed this specialist. Correlation does not prove a shared implementation flaw or exploit chain."],
                   endpoints)


_SPECIALISTS: tuple[Callable[[Dict[str, Any]], SpecialistReport], ...] = (
    endpoint_specialist, input_specialist, identity_specialist, api_contract_specialist,
    frontend_surface_specialist, business_logic_specialist, source_code_specialist,
    related_finding_specialist,
)


def investigate(snapshot: Dict[str, Any], provider: str = "deterministic", llm_client=None,
                 max_llm_calls: int | None = None) -> List[Dict[str, Any]]:
    """Run deterministic specialists and, optionally, evidence-constrained LLM specialists.

    Model output is locally validated and remains a hypothesis. A provider failure is made
    visible in the report; deterministic specialists still run and assessment execution
    remains available through the normal planner and authorization gates.
    """
    reports = [specialist(snapshot).to_dict() for specialist in _SPECIALISTS]
    if provider and provider != "deterministic":
        try:
            from .llm import investigate_with_llm
            reports.extend(investigate_with_llm(snapshot, provider, client=llm_client, max_calls=max_llm_calls))
        except Exception as exc:  # noqa: BLE001 - model failure must not invalidate scanner evidence
            reports.append({
                "specialist_id": "llm_orchestrator",
                "status": "PROVIDER_ERROR",
                "inspected_items": 0,
                "leads": [],
                "limitations": [f"LLM orchestration unavailable ({type(exc).__name__}); deterministic specialists remain active."],
                "provider": provider,
                "orchestration": "llm-specialist-v1",
            })
    return reports
