"""Specialist roster contracts: bounded, evidence-linked, non-verifying analysis."""
from vulnforge.agent.specialists import investigate


def test_specialists_emit_distinct_evidence_linked_leads():
    snap = {
        "origin": "https://example.test",
        "pages": [{"url": "https://example.test/dashboard"}],
        "dashboard_observed": True,
        "endpoints": [
            {"url": "https://example.test/api/v1/users", "status": 200},
            {"url": "https://example.test/openapi.json", "status": 200},
            {"url": "https://example.test/download?file=a", "status": 200},
            {"url": "https://example.test/api/item?object=7", "status": 200},
            {"url": "https://example.test/search?q=x", "status": 200},
        ],
        "parameters": [
            {"name": "file", "endpoint": "https://example.test/download?file=a"},
            {"name": "object", "endpoint": "https://example.test/api/item?object=7"},
            {"name": "q", "endpoint": "https://example.test/search?q=x"},
        ],
    }
    reports = investigate(snap)
    assert [r["specialist_id"] for r in reports] == [
        "endpoint_mapper", "input_surface", "identity_boundary", "api_contract",
        "frontend_surface", "business_logic", "source_code_architect", "related_finding_investigator",
    ]
    leads = [lead for report in reports for lead in report["leads"]]
    assert {lead["class_id"] for lead in leads} >= {"api_surface", "path_traversal", "bola", "authentication_bypass", "api_schema"}
    assert all(lead["evidence"] for lead in leads)
    assert all("VERIFIED" not in lead["summary"] for lead in leads)


def test_specialists_do_not_invent_leads_from_untrusted_or_missing_urls():
    snap = {"origin": "", "pages": [], "endpoints": [{"url": "javascript:alert(1)"}],
            "parameters": [{"name": "file", "endpoint": "not-a-url"}], "dashboard_observed": True}
    reports = investigate(snap)
    assert all(report["leads"] == [] for report in reports)
    assert all(report["status"] == "NO_LEAD" for report in reports)


def test_frontend_and_business_logic_specialists_emit_only_observed_in_scope_urls():
    url = "https://example.test/api/v1/order?amount=10"
    snap = {
        "endpoints": [{"url": url, "status": 200, "source": "javascript", "method": "GET"}],
        "pages": [],
        "parameters": [
            {"name": "amount", "endpoint": url, "location": "query"},
            {"name": "webhook", "endpoint": url, "location": "json"},
        ],
        "signals": [
            {"kind": "graphql_operation", "url": url, "source": "https://example.test/app.js", "detail": "operation"},
            {"kind": "secret_like", "url": url, "source": "https://example.test/app.js", "detail": "redacted"},
            {"kind": "secret_like", "url": "https://outside.test/app.js", "source": "https://outside.test/app.js", "detail": "redacted"},
        ],
    }
    reports = {r["specialist_id"]: r for r in investigate(snap)}
    front = reports["frontend_surface"]["leads"]
    logic = reports["business_logic"]["leads"]
    assert {lead["class_id"] for lead in front} == {"api_authorization", "sensitive_data_exposure"}
    assert {lead["class_id"] for lead in logic} >= {"critical_business_logic", "ssrf"}
    assert all(url == evidence for lead in front + logic for evidence in lead["evidence"])


def test_related_finding_specialist_expands_only_verified_findings_and_marks_hypotheses():
    root = "https://example.test/api/users/42"
    related = "https://example.test/api/users/43"
    corr = {"kind": "shared_template", "endpoints": [root, related]}
    base = {"endpoints": [{"url": root}, {"url": related}], "correlations": [corr]}
    reports = {r["specialist_id"]: r for r in investigate({
        **base,
        "verified_findings": [{"id": "F-1", "category": "object-level-authorization", "title": "BOLA", "endpoint": root}],
    })}
    leads = reports["related_finding_investigator"]["leads"]
    assert len(leads) == 1
    assert leads[0]["class_id"] == "bola"
    assert set(leads[0]["evidence"]) == {root, related}
    assert "does not establish" in leads[0]["summary"]

    unverified = investigate({**base, "verified_findings": []})
    related_report = next(r for r in unverified if r["specialist_id"] == "related_finding_investigator")
    assert related_report["leads"] == []


def test_body_parameters_do_not_trigger_query_only_active_hypotheses():
    endpoint = "https://example.test/api/update"
    snap = {
        "endpoints": [{"url": endpoint, "status": 200}],
        "parameters": [
            {"name": "file", "endpoint": endpoint, "location": "json"},
            {"name": "redirect", "endpoint": endpoint, "location": "json"},
            {"name": "owner_id", "endpoint": endpoint, "location": "json"},
        ],
    }
    from vulnforge.agent.hypotheses import generate_hypotheses
    classes = {item.class_id for item in generate_hypotheses(snap)}
    assert "path_traversal" not in classes
    assert "open_redirect" not in classes
    assert "xss" not in classes
    assert "mass_assignment" in classes
