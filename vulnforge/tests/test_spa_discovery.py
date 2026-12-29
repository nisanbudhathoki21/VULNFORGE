from vulnforge.webapi.spa_discovery import discover_har, discover_javascript

BASE = "https://app.example.test/"

def test_javascript_extracts_api_calls_and_dynamic_route_templates():
    source = '''
      fetch('/api/v1/users/' + id);
      axios.get("/api/orders/:orderId");
      axios.post("/api/orders");
      const route = { path: "/api/accounts/[accountId]" };
      fetch('https://evil.example/collect');
      fetch('/assets/app.js');
    '''
    result = discover_javascript({"bundle.js": source}, base_url=BASE)
    paths = {(r.method, r.path) for r in result.candidates}
    assert ("GET", "/api/orders/{orderId}") in paths
    assert any("dynamic fetch" in x for x in result.unsupported)
    assert not any(method == "POST" and path == "/api/orders" for method, path in paths)
    assert any("state-changing axios method POST" in x for x in result.unsupported)
    assert ("ROUTE", "/api/accounts/{accountId}") in paths
    assert all("evil.example" not in r.path for r in result.candidates)
    assert any("non-same-origin" in x for x in result.rejected)

def test_har_only_imports_same_origin_read_only_api_requests():
    har = {"log": {"entries": [
        {"request": {"method": "GET", "url": "https://app.example.test/api/v2/invoices/42"}, "response": {"status": 200}},
        {"request": {"method": "POST", "url": "https://app.example.test/api/v2/invoices"}, "response": {"status": 201}},
        {"request": {"method": "GET", "url": "https://third.example/api/secrets"}, "response": {"status": 200}},
    ]}}
    result = discover_har(har, base_url=BASE)
    assert len(result.candidates) == 1
    assert result.candidates[0].path == "/api/v2/invoices/42"
    assert result.rejected and "POST" in result.rejected[0]

def test_har_never_enables_mutation_methods_even_if_requested():
    har = {"log": {"entries": [{"request": {"method": "DELETE", "url": "https://app.example.test/api/users/1"}}]}}
    result = discover_har(har, base_url=BASE, methods=("GET", "DELETE"))
    assert not result.candidates
    assert "DELETE" in result.rejected[0]

def test_axios_mutations_are_reported_not_added_as_routes():
    source = "axios.post('/api/users', payload); axios.get('/api/users');"
    result = discover_javascript({"bundle.js": source}, base_url=BASE)
    assert ("GET", "/api/users") in {(r.method, r.path) for r in result.candidates}
    assert not any(r.method == "POST" for r in result.candidates)
    assert not any(r.path == "/api/users" and r.method == "ROUTE" for r in result.candidates)
    assert any("state-changing axios method POST" in x for x in result.unsupported)

def test_same_origin_normalizes_default_ports_and_rejects_url_credentials():
    source = "fetch('https://app.example.test:443/api/me'); fetch('https://user:pass@app.example.test/api/secret');"
    result = discover_javascript({"bundle.js": source}, base_url=BASE)
    assert any(r.path == "/api/me" for r in result.candidates)
    assert not any("secret" in r.path for r in result.candidates)

def test_axios_config_methods_are_not_assumed_safe():
    source = "axios({url: '/api/admin', method: 'POST'}); axios({url: '/api/profile'});"
    result = discover_javascript({"bundle.js": source}, base_url=BASE)
    assert ("GET", "/api/profile") in {(r.method, r.path) for r in result.candidates}
    assert not any(r.path == "/api/admin" for r in result.candidates)
    assert any("state-changing axios config method POST" in x for x in result.unsupported)
