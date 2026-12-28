
"""Batch 7: dashboard self-security.

Tests host allowlisting, optional bearer-token authentication,
and refusal to start on a non-loopback interface without a token.
"""

import asyncio

import httpx
import pytest

import vulnforge.dashboard as server


def _get(path, host=None, headers=None):
    hdrs = dict(headers or {})

    if host is not None:
        hdrs["Host"] = host

    async def go():
        transport = httpx.ASGITransport(app=server.app)

        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://127.0.0.1:8000",
        ) as client:
            return await client.get(path, headers=hdrs)

    return asyncio.run(go())


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch, tmp_path):
    """Isolate dashboard security tests from user databases and environment."""
    monkeypatch.delenv("VULNFORGE_DASHBOARD_TOKEN", raising=False)
    monkeypatch.delenv("VULNFORGE_DASHBOARD_ALLOWED_HOSTS", raising=False)

    # Each test gets a fresh structured database.
    monkeypatch.setenv(
        "VULNFORGE_SCAN_DB_PATH",
        str(tmp_path / "dashboard-guard-test.db"),
    )


def test_loopback_host_headers_are_served():
    for host in (
        "127.0.0.1:8000",
        "localhost:8000",
        "[::1]:8000",
        "127.0.0.1",
    ):
        response = _get("/api/vf/scans", host=host)
        assert response.status_code == 200, (
            f"Host {host!r}: expected 200, "
            f"received {response.status_code}: {response.text}"
        )


def test_foreign_host_header_is_rejected_for_every_route():
    # DNS rebinding: a page on evil.example resolving to 127.0.0.1
    # must not be able to access the dashboard.
    api_response = _get("/api/vf/scans", host="evil.example:8000")
    shell_response = _get("/", host="evil.example:8000")

    assert api_response.status_code == 421
    assert shell_response.status_code == 421


def test_explicit_allowed_host_is_accepted(monkeypatch):
    monkeypatch.setenv(
        "VULNFORGE_DASHBOARD_ALLOWED_HOSTS",
        "dash.lan.test",
    )

    allowed_response = _get(
        "/api/vf/scans",
        host="dash.lan.test:8000",
    )
    rejected_response = _get(
        "/api/vf/scans",
        host="other.lan.test:8000",
    )

    assert allowed_response.status_code == 200
    assert rejected_response.status_code == 421


def test_token_is_required_on_api_routes_when_configured(monkeypatch):
    monkeypatch.setenv(
        "VULNFORGE_DASHBOARD_TOKEN",
        "s3cret-token-value",
    )

    missing_token = _get("/api/vf/scans")

    wrong_token = _get(
        "/api/vf/scans",
        headers={"Authorization": "Bearer wrong"},
    )

    valid_token = _get(
        "/api/vf/scans",
        headers={"Authorization": "Bearer s3cret-token-value"},
    )

    assert missing_token.status_code == 401
    assert wrong_token.status_code == 401
    assert valid_token.status_code == 200


def test_token_does_not_gate_the_static_shell(monkeypatch):
    monkeypatch.setenv(
        "VULNFORGE_DASHBOARD_TOKEN",
        "s3cret-token-value",
    )

    response = _get("/")

    assert response.status_code == 200


def test_non_loopback_bind_refuses_to_start_without_token(monkeypatch):
    monkeypatch.setenv("HOST", "0.0.0.0")
    monkeypatch.delenv("VULNFORGE_DASHBOARD_TOKEN", raising=False)

    called = []

    import uvicorn

    monkeypatch.setattr(
        uvicorn,
        "run",
        lambda *args, **kwargs: called.append(True),
    )

    with pytest.raises(SystemExit, match="non-loopback"):
        server.main()

    assert called == []


def test_non_loopback_bind_starts_when_token_is_set(monkeypatch):
    monkeypatch.setenv("HOST", "0.0.0.0")
    monkeypatch.setenv(
        "VULNFORGE_DASHBOARD_TOKEN",
        "s3cret-token-value",
    )

    called = []

    import uvicorn

    monkeypatch.setattr(
        uvicorn,
        "run",
        lambda *args, **kwargs: called.append(kwargs.get("host")),
    )

    server.main()

    assert called == ["0.0.0.0"]
