import importlib
import pkgutil

from vulnforge.plugins import base


def test_loader_reports_import_failure_and_continues(monkeypatch):
    monkeypatch.setattr(base, "_REGISTRY", [])
    modules = [(None, "vulnforge.plugins.broken_plugin", False), (None, "vulnforge.plugins.healthy_plugin", False)]
    monkeypatch.setattr(pkgutil, "walk_packages", lambda *a, **k: iter(modules))

    def fake_import(name):
        if name.endswith("broken_plugin"):
            raise RuntimeError("simulated import failure")

        class HealthyPlugin(base.DetectorPlugin):
            id = "vf2-test-healthy-plugin"
            description = "Healthy test plugin"
            def run(self, ctx):
                return []
        base.register(HealthyPlugin)

    monkeypatch.setattr(importlib, "import_module", fake_import)
    issues = []
    report = base.load_plugin_report(on_issue=issues.append)
    assert [plugin.id for plugin in report.plugins] == ["vf2-test-healthy-plugin"]
    assert len(issues) == 1
    assert issues[0].module == "vulnforge.plugins.broken_plugin"
    assert "simulated import failure" in issues[0].message
