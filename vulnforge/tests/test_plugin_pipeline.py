"""Batch 1 integration: the passive pipeline records plugin executions and persists them in the report."""
from __future__ import annotations

from vulnforge.core.store import Store
from vulnforge.engine.orchestrator import run_scan
from vulnforge.tests.test_pipeline_e2e import _auth, _config  # reuse the proven scan configuration

BUILTIN = {"vf2-passive-info-disclosure", "vf2-passive-security-headers", "vf2-passive-cookie-flags"}


def test_passive_pipeline_records_every_plugin_and_persists_report(mock_server, tmp_path):
    result = run_scan(_config(mock_server, "passive"), _auth(mock_server))
    ctx = result.context
    executions = {row["plugin_id"]: row for row in ctx.plugin_executions}
    assert BUILTIN <= set(executions)
    assert all(row["status"] == "COMPLETED" for row in executions.values()), executions
    assert all(row["passive"] is True and row["duration_ms"] >= 0 for row in executions.values())
    # Passive detectors can only produce candidates: nothing passive may be VERIFIED or LIKELY.
    assert all(f.status == "CANDIDATE" for f in ctx.findings if f.source_plugin in BUILTIN)
    # Recorded counts must match what was kept.
    for plugin_id, row in executions.items():
        kept = sum(1 for f in ctx.findings if f.source_plugin == plugin_id)
        assert kept == row["findings_recorded"], plugin_id

    store = Store(str(tmp_path / "plugins.db"))
    store.save_scan(result)
    doc = store.get_report(ctx.scan_id)
    assert {row["plugin_id"] for row in doc["plugin_executions"]} >= BUILTIN
    assert isinstance(doc["plugin_load_issues"], list) and doc["plugin_load_issues"] == []
