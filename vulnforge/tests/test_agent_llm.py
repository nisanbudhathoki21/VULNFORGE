import json

import httpx

from vulnforge.agent.llm import (
    LLMConfigurationError,
    LLMProviderClient,
    LLMSpecialistOrchestrator,
    ProviderSettings,
    _build_model_context,
    validate_provider_configuration,
)


def test_provider_configuration_is_environment_only_and_never_accepts_missing_keys(monkeypatch):
    monkeypatch.setenv("VULNFORGE_OPENAI_MODEL", "test-model")
    monkeypatch.setenv("VULNFORGE_OPENAI_API_KEY", "test-secret")
    settings = validate_provider_configuration("openai")
    assert settings.model == "test-model"
    assert settings.api_key == "test-secret"
    monkeypatch.delenv("VULNFORGE_OPENAI_API_KEY")
    try:
        validate_provider_configuration("openai")
    except LLMConfigurationError as exc:
        assert "API key" in str(exc)
    else:
        raise AssertionError("missing model API key must be rejected")


def test_openai_compatible_adapter_uses_json_contract_and_parses_response():
    captured = {}

    def handler(request):
        captured["url"] = str(request.url)
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"leads":[],"limitations":[]}'} }]})

    settings = ProviderSettings(provider="openai-compatible", model="test-model", api_key="key",
                                base_url="https://model.example/v1")
    client = LLMProviderClient(settings, transport=httpx.MockTransport(handler))
    try:
        result = client.complete("system", "user")
    finally:
        client.close()
    assert json.loads(result) == {"leads": [], "limitations": []}
    assert captured["url"].endswith("/chat/completions")
    assert captured["body"]["response_format"] == {"type": "json_object"}


def test_anthropic_and_gemini_adapters_parse_native_response_shapes():
    def anthropic_handler(request):
        assert request.url.path == "/v1/messages"
        return httpx.Response(200, json={"content": [{"type": "text", "text": '{"leads":[]}'}]})

    anth = LLMProviderClient(ProviderSettings(provider="anthropic", model="claude-test", api_key="secret",
                                              base_url="https://api.anthropic.com"),
                             transport=httpx.MockTransport(anthropic_handler))
    try:
        assert json.loads(anth.complete("sys", "usr")) == {"leads": []}
    finally:
        anth.close()

    def gemini_handler(request):
        assert ":generateContent" in request.url.path
        assert "key" not in request.url.params
        assert request.headers.get("x-goog-api-key") == "secret"
        return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": '{"leads":[]}'}]}}]})

    gem = LLMProviderClient(ProviderSettings(provider="gemini", model="gemini-test", api_key="secret",
                                             base_url="https://generativelanguage.googleapis.com"),
                            transport=httpx.MockTransport(gemini_handler))
    try:
        assert json.loads(gem.complete("sys", "usr")) == {"leads": []}
    finally:
        gem.close()


def test_model_context_never_sends_query_values_or_response_bodies():
    raw_url = "https://target.example/api/user?access_token=TOPSECRET&id=17"
    snapshot = {
        "origin": "https://target.example",
        "endpoints": [{"url": raw_url, "method": "GET", "status": 200, "source": "crawler",
                       "content_type": "application/json", "response_body": "PRIVATE BODY MUST NOT LEAK"}],
        "pages": [],
        "parameters": [{"name": "access_token", "endpoint": raw_url, "location": "query"}],
        "verified_findings": [], "correlations": [], "technologies": [], "signals": [], "api_inventory": [],
    }
    context, ref_to_url, url_to_ref = _build_model_context(snapshot)
    serialized = json.dumps(context)
    assert "TOPSECRET" not in serialized
    assert "PRIVATE BODY" not in serialized
    assert "[value-omitted]" in serialized
    assert ref_to_url == {"E0001": raw_url}  # exact evidence target remains local only
    assert url_to_ref == {raw_url: "E0001"}


def test_llm_specialists_are_parallel_and_only_exact_observed_evidence_is_accepted():
    observed = "https://target.example/api/orders?id=1001&session=DO-NOT-SEND"
    requests_seen = []

    def handler(request):
        body = json.loads(request.content)
        requests_seen.append(body)
        system = body.get("messages", [{}])[0].get("content", "")
        prompt = body.get("messages", [{}, {"content": ""}])[1].get("content", "")
        if "skeptical evidence reviewer" in system:
            proposed = json.loads(prompt)
            lead_ids = [lead["lead_id"] for lead in proposed["candidate_leads"]]
            reviews = [{"lead_id": lead_id, "verdict": "WEAK_SUPPORT", "reason": "Only a parameter name is visible."}
                       for lead_id in lead_ids]
            content = json.dumps({"reviews": reviews})
        else:
            content = json.dumps({"leads": [
                {"class_id": "bola", "summary": "Review ownership checks for the observed order API.",
                 "evidence_refs": ["E0001"], "confidence": "medium", "rationale": "An object identifier is present.",
                 "next_check": "Compare access decisions using two explicitly configured test identities.", "prerequisites": ["Two authorized lab identities"]},
                {"class_id": "ssrf", "summary": "This must be rejected because its evidence reference is fabricated.",
                 "evidence_refs": ["https://attacker.invalid"], "confidence": "high"}
            ], "limitations": ["No source code is available."]})
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    client = LLMProviderClient(
        ProviderSettings(provider="openai-compatible", model="fixture-model", api_key="local-test-key",
                         base_url="https://llm.fixture/v1"),
        transport=httpx.MockTransport(handler),
    )
    snapshot = {
        "origin": "https://target.example",
        "endpoints": [{"url": observed, "method": "GET", "status": 200, "source": "crawler",
                       "content_type": "application/json"}],
        "pages": [], "parameters": [{"name": "id", "endpoint": observed, "location": "query"}],
        "correlations": [], "verified_findings": [], "technologies": [], "signals": [], "api_inventory": [],
        "dashboard_observed": False, "identity_configured": False,
    }
    try:
        reports = LLMSpecialistOrchestrator(client, max_workers=4).investigate(snapshot)
    finally:
        client.close()

    specialist_reports = [r for r in reports if r["specialist_id"] != "skeptical_evidence_reviewer"]
    leads = [lead for report in specialist_reports for lead in report["leads"]]
    assert len(specialist_reports) == 8
    assert leads
    assert all(lead["evidence"] == [observed] for lead in leads)
    assert all(lead["verification_state"] == "HYPOTHESIS_ONLY_REVIEW_REQUIRED" for lead in leads)
    assert all(lead["confidence"] == "low" for lead in leads)
    sent = json.dumps(requests_seen)
    assert "DO-NOT-SEND" not in sent
    assert "attacker.invalid" not in json.dumps(reports)


def test_unrecognized_class_and_unobserved_evidence_are_discarded():
    seen = []

    def handler(request):
        body = json.loads(request.content)
        seen.append(body)
        content = json.dumps({"leads": [
            {"class_id": "made_up_exploit", "summary": "invalid class", "evidence_refs": ["E0001"]},
            {"class_id": "bola", "summary": "unobserved route", "evidence_refs": ["E9999"]},
        ], "limitations": []})
        if "skeptical evidence reviewer" in body["messages"][0]["content"]:
            content = '{"reviews":[]}'
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    client = LLMProviderClient(ProviderSettings(provider="openai-compatible", model="m", base_url="https://model.test/v1"),
                               transport=httpx.MockTransport(handler))
    snap = {"endpoints": [{"url": "https://in-scope.example/api"}], "pages": [], "parameters": [],
            "correlations": [], "verified_findings": [], "technologies": [], "signals": [], "api_inventory": []}
    try:
        reports = LLMSpecialistOrchestrator(client).investigate(snap)
    finally:
        client.close()
    assert all(not report["leads"] for report in reports)


def test_llm_only_classes_get_explicit_non_execution_planner_decisions():
    from types import SimpleNamespace
    from vulnforge.agent.hypotheses import Hypothesis
    from vulnforge.agent.planner import SKIP, plan

    target = "http://127.0.0.1:8888/api/fetch"
    hypothesis = Hypothesis("hyp-llm-ssrf", "ssrf", "LLM-ROLE", "Review possible URL fetch behavior.",
                            [target], "low", source="llm-specialist")
    config = SimpleNamespace(profile_name="lab", active_requested=True, test_profile="full", check_classes=None,
                             auth_data={})

    class Auth:
        def check(self, *_args, **_kwargs):
            return True, "allowed"

    decision = next(item for item in plan([hypothesis], config=config, authorization=Auth()) if item.class_id == "ssrf")
    assert decision.decision == SKIP
    assert "No independently verified active verifier" in decision.reason


def test_run_assessment_records_llm_proposals_without_promoting_them(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from vulnforge.agent import loop
    from vulnforge.agent.memory import AssessmentMemory

    url = "http://127.0.0.1:9998/api/fetch?webhook=sample"
    endpoint = SimpleNamespace(url=url, normalized=url, scope_status="IN_SCOPE", status=200, method="GET",
                               source="crawler", content_type="application/json", state_changing=False, evidence_ids=[])
    parameter = SimpleNamespace(name="webhook", endpoint_url=url, location="query")
    context = SimpleNamespace(
        endpoints={"ep1": endpoint}, pages=[], parameters={"p1": parameter}, signals=[], api_inventory=[],
        technologies={}, findings=[], vulnerability_matrix=[], config=SimpleNamespace(auth_data={}),
    )
    monkeypatch.setattr(loop, "run_scan", lambda *_args, **_kwargs: SimpleNamespace(context=context))
    monkeypatch.setattr(loop, "investigate", lambda _snap, provider="deterministic", **_kwargs: [{
        "specialist_id": "llm_attack_surface", "status": "LEADS_FOUND", "inspected_items": 1,
        "leads": [{"lead_id": "lead-1", "class_id": "ssrf", "summary": "Review the observed server-side fetch candidate.",
                   "evidence": [url], "confidence": "low", "verification_state": "HYPOTHESIS_ONLY"}],
        "limitations": [],
    }])

    class Auth:
        def check(self, *_args, **_kwargs):
            return True, "allowed"

    from vulnforge.engine.orchestrator import ScanConfig
    config = ScanConfig(target="http://127.0.0.1:9998/", original_target="http://127.0.0.1:9998/",
                        profile_name="lab", allowed_hosts=["127.0.0.1"], allowed_ports=[9998],
                        allow_private=True, authorization_confirmed=True, active_requested=True, test_profile="full")
    memory = AssessmentMemory(str(tmp_path / "agent.db"))
    try:
        result = loop.run_assessment(config, Auth(), memory, assessment_id="asm-llmtest", max_rounds=1,
                                     provider="ollama")
        ssrf = next(item for item in result["hypotheses"] if item["class_id"] == "ssrf")
        decision = next(item for item in result["rounds"][0]["decisions"] if item["class_id"] == "ssrf")
        assert ssrf["status"] == "UNTESTED"
        assert decision["decision"] == "SKIP"
        assert "No independently verified active verifier" in decision["reason"]
        assert result["scanner_verified_findings"] == []
        assert "ollama LLM specialists" in result["reasoning"]
    finally:
        memory.close()


def test_openai_provider_rejects_plain_http_non_loopback_endpoint(monkeypatch):
    monkeypatch.setenv("VULNFORGE_OPENAI_API_KEY", "api-key")
    monkeypatch.setenv("VULNFORGE_OPENAI_MODEL", "model")
    monkeypatch.setenv("VULNFORGE_OPENAI_BASE_URL", "http://model.external.example/v1")
    try:
        validate_provider_configuration("openai")
    except LLMConfigurationError as exc:
        assert "HTTPS" in str(exc)
    else:
        raise AssertionError("provider API keys must not be sent to a remote cleartext endpoint")


def test_skeptical_critic_rejects_unsupported_leads_before_planner():
    from vulnforge.agent.hypotheses import hypotheses_from_specialists

    observed = "https://target.example/api/orders"

    def handler(request):
        body = json.loads(request.content)
        system = body.get("messages", [{}])[0].get("content", "")
        if "skeptical evidence reviewer" in system:
            prompt = json.loads(body["messages"][1]["content"])
            ids = [lead["lead_id"] for lead in prompt["candidate_leads"]]
            content = json.dumps({"reviews": [{"lead_id": lead_id, "verdict": "UNSUPPORTED",
                                                "reason": "No supplied evidence supports this claim."}
                                 for lead_id in ids]})
        else:
            content = json.dumps({"leads": [{"class_id": "bola", "summary": "Unfounded ownership hypothesis.",
                                               "evidence_refs": ["E0001"]}], "limitations": []})
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    client = LLMProviderClient(ProviderSettings(provider="openai-compatible", model="m", api_key="key",
                                                base_url="https://model.test/v1"),
                               transport=httpx.MockTransport(handler))
    snapshot = {"endpoints": [{"url": observed}], "pages": [], "parameters": [], "correlations": [],
                "verified_findings": [], "technologies": [], "signals": [], "api_inventory": []}
    try:
        reports = LLMSpecialistOrchestrator(client, max_specialists=1).investigate(snapshot)
    finally:
        client.close()
    analyst = next(row for row in reports if row["specialist_id"] == "attack_surface_architect")
    assert analyst["leads"] == []
    assert analyst["status"] == "LEADS_REJECTED"
    assert analyst["rejected_leads"][0]["disposition"] == "REJECTED_BY_SKEPTICAL_REVIEW"
    assert hypotheses_from_specialists(reports) == []


def test_llm_hypotheses_without_critic_support_cannot_reach_planner():
    from vulnforge.agent.hypotheses import hypotheses_from_specialists

    report = {"specialist_id": "attack_surface_architect", "orchestration": "llm-specialist-v1",
              "leads": [{"class_id": "bola", "summary": "Possible object access issue.",
                         "evidence": ["https://target.example/api/item"], "confidence": "low"}]}
    assert hypotheses_from_specialists([report]) == []


def test_model_context_maps_relations_and_redacts_path_identifiers():
    url1 = "https://target.example/api/users/nisan/orders/12345?token=never-send"
    url2 = "https://target.example/api/users/another-user/orders/54321"
    snapshot = {
        "endpoints": [{"url": url1, "method": "GET", "status": 200}, {"url": url2, "method": "GET", "status": 200}],
        "pages": [], "parameters": [], "correlations": [{"kind": "shared_user_resource", "endpoints": [url1, url2]}],
        "verified_findings": [{"id": "finding-1", "category": "bola", "endpoint": url1,
                               "title": "Sensitive user email must not be shared"}],
        "technologies": [], "signals": [], "api_inventory": [],
    }
    context, _, _ = _build_model_context(snapshot)
    serialized = json.dumps(context)
    assert "nisan" not in serialized
    assert "another-user" not in serialized
    assert "12345" not in serialized and "54321" not in serialized
    assert "never-send" not in serialized
    assert "Sensitive user email" not in serialized
    assert context["relations"] == [{"kind": "shared_user_resource", "evidence_refs": ["E0001", "E0002"]}]
    assert context["verified_findings"][0]["evidence_ref"] == "E0001"


def test_llm_orchestrator_honors_remaining_call_budget_and_counts_critic_call():
    calls = []

    def handler(request):
        calls.append(request)
        body = json.loads(request.content)
        system = body.get("messages", [{}])[0].get("content", "")
        if "skeptical evidence reviewer" in system:
            content = '{"reviews":[{"lead_id":"attack_surface_architect-1","verdict":"SUPPORTED_AS_HYPOTHESIS","reason":"Observed endpoint reference supports further testing."}]}'
        else:
            content = '{"leads":[{"class_id":"bola","summary":"Review object-level authorization for observed API endpoint.","evidence_refs":["E0001"]}],"limitations":[]}'
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    client = LLMProviderClient(ProviderSettings(provider="openai-compatible", model="m", api_key="key",
                                                base_url="https://model.test/v1"),
                               transport=httpx.MockTransport(handler))
    snapshot = {"endpoints": [{"url": "https://target.example/api/items"}], "pages": [], "parameters": [],
                "correlations": [], "verified_findings": [], "technologies": [], "signals": [], "api_inventory": []}
    try:
        reports = LLMSpecialistOrchestrator(client, max_calls=2).investigate(snapshot)
    finally:
        client.close()
    assert len(calls) == 2
    assert len([r for r in reports if r.get("call_count") == 1]) == 2
    assert any(r["specialist_id"] == "skeptical_evidence_reviewer" and r["status"] == "REVIEW_COMPLETED"
               for r in reports)
    from vulnforge.agent.hypotheses import hypotheses_from_specialists
    assert len(hypotheses_from_specialists(reports)) == 1


def test_llm_orchestrator_skips_incomplete_team_when_only_one_call_remains():
    def handler(_request):
        raise AssertionError("no provider request should be made with an incomplete review budget")

    client = LLMProviderClient(ProviderSettings(provider="openai-compatible", model="m", api_key="key",
                                                base_url="https://model.test/v1"),
                               transport=httpx.MockTransport(handler))
    try:
        reports = LLMSpecialistOrchestrator(client, max_calls=1).investigate({"endpoints": [], "pages": []})
    finally:
        client.close()
    assert reports[0]["status"] == "CALL_BUDGET_EXHAUSTED"
    assert reports[0]["call_count"] == 0
