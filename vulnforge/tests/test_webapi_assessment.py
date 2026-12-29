"""Assessment configuration, scope enforcement, budgets, stop, and evidence isolation for real environments.

These tests use no network except loopback ports that are deliberately closed, to observe refusals and
budget accounting. Real-environment assessments are not exercised here; see docs/REAL_WORLD_VALIDATION.md.
"""
import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest

from vulnforge.core.profiles import PROFILES
from vulnforge.http.client import Requester
from vulnforge.webapi import assessment as asm
from vulnforge.webapi import xss as xss_mod
from vulnforge.webapi.engine import InvestigationError

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


def _iso(dt):
    return dt.isoformat()


def lab_cfg(**over):
    cfg = {"schema_version": 1, "name": "local lab", "environment": "lab",
           "base_url": "http://127.0.0.1:9001", "profile": "lab",
           "scope": {"allowed_hosts": ["127.0.0.1"]}, "evidence_dir": "ev"}
    cfg.update(over)
    return cfg


def staging_cfg(tmp_path, **over):
    (tmp_path / "scope.pdf").write_text("written authorization placeholder for tests", encoding="utf-8")
    cfg = {"schema_version": 1, "name": "staging assessment", "environment": "authorized-staging",
           "base_url": "https://staging.example.test", "profile": "production-safe",
           "authorization": {"reference": "SOW-TEST-001", "approver": "Jane Operator",
                             "approved_at": _iso(NOW - timedelta(days=10)),
                             "expires_at": _iso(NOW + timedelta(days=30)),
                             "scope_document": "scope.pdf"},
           "scope": {"allowed_hosts": ["staging.example.test"]},
           "budget": {"max_requests": 500, "requests_per_second": 1.0},
           "auth": {"principals": {"alice": {"env": "VF_TEST_ALICE"}}},
           "evidence_dir": "ev"}
    cfg.update(over)
    return cfg


def write(tmp_path, cfg, name="assessment.json"):
    p = tmp_path / name
    p.write_text(json.dumps(cfg), encoding="utf-8")
    return p


def load(tmp_path, cfg, name="assessment.json"):
    return asm.load_assessment(write(tmp_path, cfg, name), now=NOW)


# ------------------------------------------------------------------ valid configurations
def test_lab_configuration_loads_on_loopback(tmp_path):
    a = load(tmp_path, lab_cfg())
    assert a.environment == "lab" and a.profile.name == "lab" and a.active_allowed


def test_production_safe_profile_is_non_destructive(tmp_path):
    a = load(tmp_path, staging_cfg(tmp_path))
    assert a.profile.name == "production-safe"
    assert a.profile.allows_active is False
    assert a.profile.active_check_classes == []
    assert a.profile.requests_per_second == 1.0          # the file's lower rate applies
    assert a.profile.max_requests == 500


def test_manifest_records_configuration_hash_and_no_secret_values(tmp_path, monkeypatch):
    monkeypatch.setenv("VF_TEST_ALICE", "s3cr3t-value-do-not-store")
    a = load(tmp_path, staging_cfg(tmp_path))
    text = json.dumps(a.manifest)
    assert "s3cr3t-value-do-not-store" not in text
    assert "VF_TEST_ALICE" not in text                    # not even the variable name
    assert a.manifest["config_sha256"] == a.config_sha256 and len(a.config_sha256) == 64
    assert a.manifest["principals"] == ["alice"]


def test_credentials_are_resolved_in_memory_only(tmp_path, monkeypatch):
    monkeypatch.setenv("VF_TEST_ALICE", "tok-123")
    a = load(tmp_path, staging_cfg(tmp_path))
    assert a.principal_headers() == {"alice": {"Authorization": "Bearer tok-123"}}


def test_missing_credential_is_an_error_not_an_anonymous_run(tmp_path, monkeypatch):
    monkeypatch.delenv("VF_TEST_ALICE", raising=False)
    a = load(tmp_path, staging_cfg(tmp_path))
    with pytest.raises(asm.AssessmentConfigError, match="not set"):
        a.principal_headers()


# ------------------------------------------------------------------ invalid configurations
def test_unknown_key_is_refused(tmp_path):
    with pytest.raises(asm.AssessmentConfigError, match="unknown key"):
        load(tmp_path, lab_cfg(surprise=True))


def test_literal_credential_in_file_is_refused(tmp_path):
    cfg = staging_cfg(tmp_path, auth={"principals": {"alice": {"env": "VF_X"}}, "api_token": "abc123"})
    with pytest.raises(asm.AssessmentConfigError, match="literal credential"):
        load(tmp_path, cfg)


def test_lowercase_environment_variable_name_is_refused(tmp_path):
    cfg = staging_cfg(tmp_path, auth={"principals": {"alice": {"env": "vf_alice"}}})
    with pytest.raises(asm.AssessmentConfigError, match="uppercase"):
        load(tmp_path, cfg)


def test_unknown_environment_and_schema_are_refused(tmp_path):
    with pytest.raises(asm.AssessmentConfigError, match="environment must be"):
        load(tmp_path, lab_cfg(environment="production-ish"))
    with pytest.raises(asm.AssessmentConfigError, match="schema_version"):
        load(tmp_path, lab_cfg(schema_version=2))


def test_base_url_outside_allowed_hosts_is_refused(tmp_path):
    with pytest.raises(asm.AssessmentConfigError, match="not in scope"):
        load(tmp_path, lab_cfg(base_url="http://127.0.0.2:9001"))


def test_lab_environment_refuses_non_loopback_target(tmp_path):
    cfg = lab_cfg(base_url="http://10.1.2.3:9001", scope={"allowed_hosts": ["10.1.2.3"]})
    with pytest.raises(asm.AssessmentConfigError, match="loopback"):
        load(tmp_path, cfg)


def test_budget_must_be_positive_and_numeric(tmp_path):
    with pytest.raises(asm.AssessmentConfigError, match="positive"):
        load(tmp_path, lab_cfg(budget={"max_requests": 0}))
    with pytest.raises(asm.AssessmentConfigError, match="number"):
        load(tmp_path, lab_cfg(budget={"max_requests": "lots"}))


def test_nonempty_evidence_dir_is_refused(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "old.json").write_text("{}", encoding="utf-8")
    with pytest.raises(asm.AssessmentConfigError, match="already contains"):
        load(tmp_path, lab_cfg())


# ------------------------------------------------------------------ approval boundary
@pytest.mark.parametrize("approver", ["director", "llm", "VulnForge", "ai-assistant", "specialist-verifier", "x"])
def test_agent_or_empty_approver_is_refused(tmp_path, approver):
    cfg = staging_cfg(tmp_path)
    cfg["authorization"]["approver"] = approver
    with pytest.raises(asm.AssessmentConfigError):
        load(tmp_path, cfg)


def test_authorized_environment_requires_reference_and_scope_document(tmp_path):
    cfg = staging_cfg(tmp_path)
    cfg["authorization"]["reference"] = ""
    with pytest.raises(asm.AssessmentConfigError, match="reference"):
        load(tmp_path, cfg)
    cfg = staging_cfg(tmp_path)
    cfg["authorization"]["scope_document"] = "missing.pdf"
    with pytest.raises(asm.AssessmentConfigError, match="not found"):
        load(tmp_path, cfg)


def test_expired_authorization_window_is_refused(tmp_path):
    cfg = staging_cfg(tmp_path)
    cfg["authorization"]["expires_at"] = _iso(NOW - timedelta(seconds=1))
    with pytest.raises(asm.AssessmentConfigError, match="expired"):
        load(tmp_path, cfg)


def test_naive_timestamp_is_refused(tmp_path):
    cfg = staging_cfg(tmp_path)
    cfg["authorization"]["expires_at"] = "2027-06-01T00:00:00"
    with pytest.raises(ValueError, match="ISO-8601"):
        load(tmp_path, cfg)


def test_future_approval_date_is_refused(tmp_path):
    cfg = staging_cfg(tmp_path)
    cfg["authorization"]["approved_at"] = _iso(NOW + timedelta(days=1))
    with pytest.raises(asm.AssessmentConfigError, match="in the past"):
        load(tmp_path, cfg)


# ------------------------------------------------------------------ production rules
def test_authorized_environment_refuses_wildcard_hosts(tmp_path):
    cfg = staging_cfg(tmp_path, scope={"allowed_hosts": ["*.example.test"]})
    with pytest.raises(asm.AssessmentConfigError, match="wildcard"):
        load(tmp_path, cfg)


def test_production_requires_production_safe_profile(tmp_path):
    cfg = staging_cfg(tmp_path, environment="authorized-production", profile="lab")
    with pytest.raises(asm.AssessmentConfigError, match="production-safe"):
        load(tmp_path, cfg)


def test_staging_refuses_active_profiles(tmp_path):
    cfg = staging_cfg(tmp_path, profile="lab")
    with pytest.raises(asm.AssessmentConfigError, match="production-safe"):
        load(tmp_path, cfg)


def test_production_refuses_private_targets(tmp_path):
    cfg = staging_cfg(tmp_path, environment="authorized-production",
                      scope={"allowed_hosts": ["staging.example.test"], "allow_private": True})
    with pytest.raises(asm.AssessmentConfigError, match="private"):
        load(tmp_path, cfg)


def test_authorized_budget_ceiling_is_enforced(tmp_path):
    cfg = staging_cfg(tmp_path, budget={"max_requests": 999999})
    with pytest.raises(asm.AssessmentConfigError, match="ceiling"):
        load(tmp_path, cfg)


def test_state_changing_methods_are_refused_under_production_safe(tmp_path):
    cfg = staging_cfg(tmp_path, scope={"allowed_hosts": ["staging.example.test"],
                                       "allowed_methods": ["GET", "POST"]})
    with pytest.raises(Exception):
        load(tmp_path, cfg)


# ------------------------------------------------------------------ enforcement at request time
def test_out_of_scope_host_is_refused_without_network(tmp_path):
    a = load(tmp_path, staging_cfg(tmp_path))
    ok, reason = a.authorization.check("https://other-host.example.net/api", purpose="test", method="GET")
    assert ok is False


def test_out_of_scope_port_is_refused(tmp_path):
    a = load(tmp_path, staging_cfg(tmp_path))
    ok, _ = a.authorization.check("https://staging.example.test:8443/x", purpose="test", method="GET")
    assert ok is False


def test_emergency_stop_sends_nothing(tmp_path):
    from vulnforge.http.client import ScanAborted
    a = load(tmp_path, lab_cfg(base_url="http://127.0.0.1:9", scope={"allowed_hosts": ["127.0.0.1"], "allowed_ports": [9]}))
    req = Requester(a.authorization, a.profile)
    a.emergency_stop("operator emergency stop")

    async def run():
        with pytest.raises(ScanAborted, match="stopped"):
            await req.send("GET", "http://127.0.0.1:9/x", module="test")

    asyncio.run(run())
    asyncio.run(req.close())
    assert a.authorization.stopped and a.authorization.stop_reason == "operator emergency stop"
    assert req.budget.sent == 0


def test_budget_exhaustion_stops_further_requests(tmp_path):
    from vulnforge.http.client import ScanAborted
    cfg = lab_cfg(base_url="http://127.0.0.1:9", scope={"allowed_hosts": ["127.0.0.1"], "allowed_ports": [9]},
                  budget={"max_requests": 1})
    a = load(tmp_path, cfg)
    req = Requester(a.authorization, a.profile)

    async def run():
        first = await req.send("GET", "http://127.0.0.1:9/a", module="test")   # closed port: a real attempt
        with pytest.raises(ScanAborted, match="budget"):
            await req.send("GET", "http://127.0.0.1:9/b", module="test")
        return first

    first = asyncio.run(run())
    asyncio.run(req.close())
    assert first.status == 0 and first.error and "budget" not in str(first.error).lower()
    assert req.budget.sent == 1
    assert a.authorization.stopped and a.authorization.stop_reason == "request budget exhausted"


def test_active_xss_probing_is_refused_under_production_safe(tmp_path):
    a = load(tmp_path, staging_cfg(tmp_path))
    req = Requester(a.authorization, a.profile)
    inv = xss_mod.XssInvestigator(base_url="https://staging.example.test", requester=req,
                                  evidence_dir=tmp_path / "x", source_path=None, loop=None)
    with pytest.raises(InvestigationError, match="not permitted by profile 'production-safe'"):
        inv.investigate(None)
    asyncio.run(req.close())


def test_audit_file_is_written_next_to_evidence(tmp_path):
    a = load(tmp_path, lab_cfg())
    asm.prepare_evidence_dir(a)
    a.authorization.note("scope_allow", "test")
    path = a.write_audit()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["decisions"] and data["stopped"] is False
    assert (a.evidence_dir / "assessment-manifest.json").exists()


def test_profiles_registry_is_unchanged_by_assessment_module():
    # The production profile lives in the assessment module; the shared profile registry is untouched.
    assert "production-safe" not in PROFILES
    assert "lab" in PROFILES
