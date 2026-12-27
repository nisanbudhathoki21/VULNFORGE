"""Batch 6: offline endpoint correlation. Pure cases plus a live crawl of the loopback high lab."""
import asyncio
import threading
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit

import pytest

from vulnforge.core.authorization import AuthorizationContext
from vulnforge.core.models import Endpoint, HttpExchange, Parameter, ScanContext
from vulnforge.core.profiles import get_profile
from vulnforge.engine import endpoint_correlation as EC
from vulnforge.http.client import Requester
from labs.runtime import create_server


def test_path_template_replaces_identifier_segments_only():
    assert EC.path_template("/api/orders/1001") == "/api/orders/{id}"
    assert EC.path_template("/api/documents/D-ACME-01") == "/api/documents/{id}"
    assert EC.path_template("/api/orders") == "/api/orders"


def test_shared_template_and_identifier_are_correlated_with_open_authorization():
    eps = [{"url": "http://h/api/orders?id=1001", "evidence_ids": ["e1"]},
           {"url": "http://h/api/orders?id=1002", "evidence_ids": ["e2"]},
           {"url": "http://h/api/documents/1001", "evidence_ids": ["e3"]}]
    recs = EC.correlate_endpoints(eps)
    kinds = {(r["kind"], r["key"]) for r in recs}
    assert ("shared_template", "h/api/orders") in kinds
    assert ("shared_identifier", "1001") in kinds
    for r in recs:
        assert r["status"] == "OBSERVED_CORRELATION"
        assert r["authorization_result"] == "NOT_DETERMINED"   # a correlation is never an authorization result


def test_single_endpoint_produces_no_correlation_and_output_is_deterministic():
    assert EC.correlate_endpoints([{"url": "http://h/api/public"}]) == []
    eps = [{"url": "http://h/api/orders?id=1"}, {"url": "http://h/api/orders?id=2"}]
    assert EC.correlate_endpoints(eps) == EC.correlate_endpoints(list(reversed(eps)))


def test_adapter_uses_only_observed_in_scope_successful_endpoints():
    ctx = SimpleNamespace(endpoints={}, parameters={})
    ok = Endpoint(url="http://h/api/orders?id=1001", normalized="x", method="GET", status=200, scope_status="IN_SCOPE")
    bad = Endpoint(url="http://h/api/orders?id=1002", normalized="x", method="GET", status=404, scope_status="IN_SCOPE")
    out = Endpoint(url="http://other/api/orders?id=1003", normalized="x", method="GET", status=200, scope_status="OUT_OF_SCOPE")
    ctx.endpoints = {"a": ok, "b": bad, "c": out}
    assert EC.correlations_for_context(ctx) == []   # only one eligible endpoint remains
    assert all("1002" not in str(r) and "1003" not in str(r) for r in EC.correlations_for_context(ctx))


@pytest.fixture()
def high_lab():
    server = create_server("high", port=0, patched=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_live_lab_links_are_observed_then_correlated_without_findings(high_lab):
    """Links are taken from the observed home page, each is fetched with GET, and only the 2xx results are correlated."""
    import re
    from urllib.parse import urljoin
    port = int(high_lab.rsplit(":", 1)[1])
    auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port], allowed_methods=["GET"],
                                profile_name="lab", allow_private=True, confirmed=True)
    profile = get_profile("lab")
    requester = Requester(auth, profile, timeout=3)

    async def go():
        try:
            home = await requester.send("GET", high_lab + "/", module="correlation-test")
            links = []
            for href in re.findall(r"href=['\"]([^'\"]*)['\"]", home.response_body or ""):
                url = urljoin(high_lab + "/", href)
                if urlsplit(url).netloc == f"127.0.0.1:{port}" and urlsplit(url).path.startswith("/api/") and url not in links:
                    links.append(url)
            observed = []
            for url in links:
                ex = await requester.send("GET", url, module="correlation-test")
                observed.append((url, ex))
            return observed
        finally:
            await requester.close()
    observed = asyncio.run(go())
    ctx = SimpleNamespace(endpoints={}, parameters={}, findings=[])
    for url, ex in observed:
        ctx.endpoints[url] = Endpoint(url=url, normalized=url, method="GET", status=ex.status,
                                      scope_status="IN_SCOPE", evidence_ids=[ex.exchange_id])
        for name, _value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            ctx.parameters[(url, name)] = Parameter(name=name, location="query", endpoint_url=url, method="GET")
    recs = EC.correlations_for_context(ctx)
    shared_name = [r for r in recs if r["kind"] == "shared_parameter" and r["key"] == "name"]
    assert shared_name, "attachment and file routes both take a `name` parameter"
    assert any(u.startswith(high_lab + "/api/attachment") for u in shared_name[0]["endpoints"])
    assert any(u.startswith(high_lab + "/api/file") for u in shared_name[0]["endpoints"])
    for r in recs:
        assert r["status"] == "OBSERVED_CORRELATION" and r["authorization_result"] == "NOT_DETERMINED"
        assert set(r["endpoints"]) <= set(ctx.endpoints)            # only observed URLs appear
    assert ctx.findings == []
