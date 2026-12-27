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
            id = "test-healthy-plugin"
            def run(self, ctx):
                return []
        base.register(HealthyPlugin)

    monkeypatch.setattr(importlib, "import_module", fake_import)
    errors = []
    plugins = base.load_builtin_plugins(on_error=lambda name, exc: errors.append((name, str(exc))))
    assert [plugin.id for plugin in plugins] == ["test-healthy-plugin"]
    assert errors == [("vulnforge.plugins.broken_plugin", "simulated import failure")]
