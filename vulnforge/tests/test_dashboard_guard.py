"""Batch 7: dashboard self-security. Host allowlist, optional bearer token, non-loopback startup refusal."""
import asyncio
import httpx
import pytest

import vulnforge.dashboard as server


def _get(path, host=None, headers=None):
    hdrs = dict(headers or {})
    if host is not None:
        hdrs["Host"] = host
    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server.app), base_url="http://127.0.0.1:8000") as c:
            return await c.get(path, headers=hdrs)
    return asyncio.run(go())


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("VULNFORGE_DASHBOARD_TOKEN", raising=False)
    monkeypatch.delenv("VULNFORGE_DASHBOARD_ALLOWED_HOSTS", raising=False)


def test_loopback_host_headers_are_served():
    for host in ("127.0.0.1:8000", "localhost:8000", "[::1]:8000", "127.0.0.1"):
        assert _get("/api/vf/scans", host=host).status_code == 200, host


def test_foreign_host_header_is_rejected_for_every_route():
    # DNS rebinding: a page on evil.example that resolves to 127.0.0.1 must not reach the API.
    assert _get("/api/vf/scans", host="evil.example:8000").status_code == 421
    assert _get("/", host="evil.example:8000").status_code == 421


def test_explicit_allowed_host_is_accepted(monkeypatch):
    monkeypatch.setenv("VULNFORGE_DASHBOARD_ALLOWED_HOSTS", "dash.lan.test")
    assert _get("/api/vf/scans", host="dash.lan.test:8000").status_code == 200
    assert _get("/api/vf/scans", host="other.lan.test:8000").status_code == 421


def test_token_is_required_on_api_routes_when_configured(monkeypatch):
    monkeypatch.setenv("VULNFORGE_DASHBOARD_TOKEN", "s3cret-token-value")
    assert _get("/api/vf/scans").status_code == 401
    assert _get("/api/vf/scans", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert _get("/api/vf/scans", headers={"Authorization": "Bearer s3cret-token-value"}).status_code == 200


def test_token_does_not_gate_the_static_shell(monkeypatch):
    monkeypatch.setenv("VULNFORGE_DASHBOARD_TOKEN", "s3cret-token-value")
    assert _get("/").status_code == 200


def test_non_loopback_bind_refuses_to_start_without_token(monkeypatch):
    monkeypatch.setenv("HOST", "0.0.0.0")
    monkeypatch.delenv("VULNFORGE_DASHBOARD_TOKEN", raising=False)
    called = []
    import uvicorn
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: called.append(True))
    with pytest.raises(SystemExit, match="non-loopback"):
        server.main()
    assert called == []


def test_non_loopback_bind_starts_when_token_is_set(monkeypatch):
    monkeypatch.setenv("HOST", "0.0.0.0")
    monkeypatch.setenv("VULNFORGE_DASHBOARD_TOKEN", "s3cret-token-value")
    called = []
    import uvicorn
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: called.append(k.get("host")))
    server.main()
    assert called == ["0.0.0.0"]
