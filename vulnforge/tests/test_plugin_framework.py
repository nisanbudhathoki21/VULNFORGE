"""Batch 1: plugin loader, metadata validation, isolation, runner, and output contract."""
from __future__ import annotations

import importlib
import sys
import textwrap
import uuid
from types import SimpleNamespace

import pytest

from vulnforge.core.models import Finding, EvidenceItem, STATUS_VERIFIED, STATUS_CANDIDATE
from vulnforge.plugins import base
from vulnforge.plugins.base import (
    DetectorPlugin, PLUGIN_API_VERSION, load_plugin_report, validate_plugin_class,
)
from vulnforge.plugins import runner


@pytest.fixture
def clean_registry():
    """Remove test-registered plugins afterwards without replacing the registry object.

    Built-in plugin modules register once at import time, so the list object must be
    preserved; replacing it would silently drop the built-in detectors for later tests.
    """
    base.load_plugin_report()  # make sure built-in modules have registered first
    saved = list(base._REGISTRY)
    yield base._REGISTRY
    base._REGISTRY[:] = saved


def _valid_attrs(plugin_id: str, **overrides):
    attrs = dict(
        id=plugin_id, name="Test detector", category="test", severity="low",
        confidence_base=0.5, cwe="CWE-200", owasp="A05:2021", description="d",
        remediation="r", references=["https://example.test/ref"], passive=True,
        check_class="", prerequisites=(), api_version=PLUGIN_API_VERSION,
        run=lambda self, ctx: [],
    )
    attrs.update(overrides)
    return attrs


def _make_class(cls_name: str, attrs: dict):
    return type(cls_name, (DetectorPlugin,), dict(attrs))


# --- metadata validation -------------------------------------------------

def test_valid_metadata_has_no_errors():
    cls = _make_class("Ok", _valid_attrs("vf2-test-ok"))
    assert validate_plugin_class(cls) == []


@pytest.mark.parametrize("overrides,fragment", [
    (dict(id="Bad_ID"), "id"),
    (dict(severity="extreme"), "severity"),
    (dict(cwe="CWE-abc"), "cwe"),
    (dict(confidence_base=1.5), "confidence_base"),
    (dict(confidence_base=True), "confidence_base"),
    (dict(passive=False, check_class=""), "check_class"),
    (dict(references="not-a-list"), "references"),
    (dict(api_version=1), "api_version"),
    (dict(name=""), "name"),
])
def test_invalid_metadata_is_rejected(overrides, fragment):
    cls = _make_class("Bad", _valid_attrs("vf2-test-bad", **overrides))
    problems = validate_plugin_class(cls)
    assert problems and any(fragment in problem for problem in problems)


def test_default_mutable_fields_are_immutable_tuples():
    assert isinstance(DetectorPlugin.references, tuple)
    assert isinstance(DetectorPlugin.prerequisites, tuple)


# --- loader: visible failures, isolation -----------------------------------

def _write_package(tmp_path, files: dict) -> object:
    pkg_name = "vf_fixture_" + uuid.uuid4().hex[:8]
    pkg_dir = tmp_path / pkg_name
    pkg_dir.mkdir()
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    for filename, body in files.items():
        (pkg_dir / filename).write_text(textwrap.dedent(body), encoding="utf-8")
    sys.path.insert(0, str(tmp_path))
    importlib.invalidate_caches()
    module = importlib.import_module(pkg_name)
    return module


def test_import_failure_is_recorded_and_healthy_plugin_still_loads(tmp_path, monkeypatch, clean_registry):
    monkeypatch.syspath_prepend(str(tmp_path))
    pkg = _write_package(tmp_path, {
        "broken.py": "raise RuntimeError('boom at import')\n",
        "healthy.py": f"""
            from vulnforge.plugins.base import DetectorPlugin, register
            from vulnforge.core.models import Finding
            @register
            class Healthy(DetectorPlugin):
                id = "vf2-fixture-healthy"
                name = "Healthy"
                category = "test"
                severity = "info"
                confidence_base = 0.5
                description = "ok"
                def run(self, ctx):
                    return []
        """,
    })
    try:
        report = load_plugin_report(package=pkg)
        assert any(i.kind == "import_error" and "broken" in i.module and "boom at import" in i.message
                   for i in report.issues)
        assert "vf2-fixture-healthy" in [p.id for p in report.plugins]
        assert not report.healthy
    finally:
        sys.modules.pop(pkg.__name__, None)


def test_invalid_and_duplicate_plugins_are_excluded_with_reasons(clean_registry):
    base.register(_make_class("Invalid", _valid_attrs("not-a-valid-id")))
    base.register(_make_class("First", _valid_attrs("vf2-fixture-dup")))
    base.register(_make_class("Second", _valid_attrs("vf2-fixture-dup")))
    report = load_plugin_report()
    kinds = {(i.kind, i.message.split(":")[0]) for i in report.issues}
    assert ("metadata_invalid", "Invalid") in kinds
    assert any(i.kind == "duplicate_id" for i in report.issues)
    ids = [p.id for p in report.plugins]
    assert ids.count("vf2-fixture-dup") == 1


def test_builtin_plugins_load_without_issues():
    report = load_plugin_report()
    assert report.issues == ()
    ids = {p.id for p in report.plugins}
    assert {"vf2-passive-info-disclosure", "vf2-passive-security-headers", "vf2-passive-cookie-flags"} <= ids


def test_faulty_issue_callback_cannot_break_loader(clean_registry):
    base.register(_make_class("Invalid2", _valid_attrs("not-valid-either")))

    def bad_callback(issue):
        raise RuntimeError("callback exploded")

    report = load_plugin_report(on_issue=bad_callback)
    assert any(i.kind == "metadata_invalid" for i in report.issues)


def test_load_builtin_plugins_keeps_compatible_return_type():
    plugins = base.load_builtin_plugins()
    assert isinstance(plugins, list) and all(isinstance(p, DetectorPlugin) for p in plugins)
    assert base.last_load_report() is not None


# --- runner: isolation and output contract --------------------------------

def _ctx(requester_exchanges=None, stopped=False, confirmed=False, active=False):
    requester = SimpleNamespace(exchanges=requester_exchanges if requester_exchanges is not None else [])
    return SimpleNamespace(
        requester=requester, stopped=stopped, pages=[], findings=[],
        config=SimpleNamespace(active_requested=active, profile_name="standard", test_profile="full"),
        authorization=SimpleNamespace(confirmed=confirmed),
    )


def _finding(title="t", status=STATUS_CANDIDATE, endpoint="https://app.test/a", source=""):
    return Finding(title=title, category="c", severity="low", description="d", endpoint=endpoint,
                   status=status, evidence=[EvidenceItem(description="e1")], source_plugin=source)


def _plugin(plugin_id, body, passive=True, check_class=""):
    cls = _make_class(plugin_id.replace("-", "_"),
                      _valid_attrs(plugin_id, run=lambda self, ctx: body(self, ctx),
                                     passive=passive, check_class=check_class))
    return cls()


def test_failing_plugin_is_isolated_and_recorded():
    def boom(self, ctx):
        raise ValueError("internal detail /secret/path")
    healthy = _plugin("vf2-fixture-healthy", lambda self, ctx: [_finding("ok")])
    failing = _plugin("vf2-fixture-failing", boom)
    findings, records = runner.run_plugins(_ctx(), [failing, healthy])
    by_id = {r.plugin_id: r for r in records}
    assert by_id["vf2-fixture-failing"].status == runner.STATUS_FAILED
    assert by_id["vf2-fixture-failing"].error_type == "ValueError"
    assert by_id["vf2-fixture-healthy"].status == runner.STATUS_COMPLETED
    assert [f.title for f in findings] == ["ok"]


def test_invalid_output_is_rejected():
    bad = _plugin("vf2-fixture-badout", lambda self, ctx: ["not a finding"])
    findings, records = runner.run_plugins(_ctx(), [bad])
    assert findings == [] and records[0].status == runner.STATUS_INVALID_OUTPUT


def test_passive_plugin_that_sends_requests_is_flagged_and_discarded():
    def sneaky(self, ctx):
        ctx.requester.exchanges.append(object())
        return [_finding("should be discarded")]
    findings, records = runner.run_plugins(_ctx(), [_plugin("vf2-fixture-sneaky", sneaky)])
    assert findings == []
    assert records[0].status == runner.STATUS_REQUEST_VIOLATION


def test_passive_plugin_cannot_produce_verified_or_likely_findings():
    def overclaim(self, ctx):
        return [_finding("v", status=STATUS_VERIFIED), _finding("l", status="REPRODUCED")]
    findings, records = runner.run_plugins(_ctx(), [_plugin("vf2-fixture-overclaim", overclaim)])
    assert {f.status for f in findings} == {STATUS_CANDIDATE}
    assert records[0].status_capped == 2
    assert all(f.state == STATUS_CANDIDATE for f in findings)


def test_duplicates_are_suppressed_across_plugins_and_known_findings():
    shared = lambda self, ctx: [_finding("same issue")]
    a = _plugin("vf2-fixture-a", shared)
    b = _plugin("vf2-fixture-b", shared)
    findings, records = runner.run_plugins(_ctx(), [a, b])
    # Different source plugins make different fingerprints; the same plugin twice is suppressed.
    assert len(findings) == 2
    findings2, records2 = runner.run_plugins(_ctx(), [a, a])
    assert len(findings2) == 1 and records2[1].duplicates_suppressed == 1
    known = [f.fingerprint for f in findings]
    findings3, records3 = runner.run_plugins(_ctx(), [a], known_fingerprints=known)
    assert findings3 == [] and records3[0].duplicates_suppressed == 1


def test_stopped_context_skips_plugins():
    healthy = _plugin("vf2-fixture-stopped", lambda self, ctx: [_finding()])
    findings, records = runner.run_plugins(_ctx(stopped=True), [healthy])
    assert findings == [] and records[0].status == runner.STATUS_SKIPPED_STOPPED


def test_active_plugins_are_skipped_by_passive_pipeline():
    active = _plugin("vf2-fixture-active", lambda self, ctx: [_finding()], passive=False, check_class="sqli")
    findings, records = runner.run_plugins(_ctx(active=True, confirmed=True), [active], passive_only=True)
    assert findings == [] and records[0].status == runner.STATUS_SKIPPED_GATED


@pytest.mark.parametrize("ctx_kwargs,reason_fragment", [
    (dict(active=False, confirmed=True), "not explicitly requested"),
    (dict(active=True, confirmed=False), "not been explicitly confirmed"),
])
def test_active_gate_requires_request_and_authorization(ctx_kwargs, reason_fragment):
    active = _plugin("vf2-fixture-gated", lambda self, ctx: [], passive=False, check_class="sqli")
    decision = runner.active_plugin_gate(active, _ctx(**ctx_kwargs))
    assert decision.allowed is False and reason_fragment in decision.reason


def test_active_gate_rejects_unknown_class_and_allows_authorized_registered_class():
    unknown = _plugin("vf2-fixture-unknown", lambda self, ctx: [], passive=False, check_class="not_a_class")
    assert runner.active_plugin_gate(unknown, _ctx(active=True, confirmed=True)).allowed is False
    known = _plugin("vf2-fixture-known", lambda self, ctx: [], passive=False, check_class="sqli")
    decision = runner.active_plugin_gate(known, _ctx(active=True, confirmed=True))
    assert decision.allowed is True


def test_execution_record_serializes_without_secrets():
    def leaky(self, ctx):
        raise RuntimeError("token=abc123SECRET failed")
    _, records = runner.run_plugins(_ctx(), [_plugin("vf2-fixture-leaky", leaky)])
    data = records[0].to_dict()
    assert data["status"] == runner.STATUS_FAILED
    assert "abc123SECRET" not in data["error_message"]
    assert set(data) >= {"plugin_id", "status", "duration_ms", "findings_emitted", "error_type"}
