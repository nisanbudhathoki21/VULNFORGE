"""VulnForge plugin framework (Phase 2, Batch 1).

Every detector is a ``DetectorPlugin`` subclass decorated with ``@register``.
Plugins are discovered from ``vulnforge.plugins.*``.

Contract:
  * Metadata is validated when plugins are loaded. A plugin with invalid
    metadata is excluded and the reason is recorded as a ``PluginLoadIssue``.
  * Import failures are never silent. Each one is recorded as a
    ``PluginLoadIssue`` and logged on the ``vulnforge.plugins`` logger.
  * Passive plugins analyze already-collected data and must not send requests.
    The runner (``vulnforge.plugins.runner``) enforces this.
  * Active plugins declare ``check_class``. They run only through the runner's
    authorization gate (see ``runner.active_plugin_gate``).
  * A plugin never widens scope. Its context is the same read-only ScanContext.

Compatibility: ``registered_plugins()`` and ``load_builtin_plugins()`` keep their
original signatures. The second returns the list of valid plugin instances.
"""
from __future__ import annotations

import abc
import importlib
import logging
import pkgutil
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Type

from ..core.models import Finding, ScanContext

logger = logging.getLogger("vulnforge.plugins")

PLUGIN_API_VERSION = 2
PLUGIN_ID_RE = re.compile(r"^vf2-[a-z0-9]+(?:-[a-z0-9]+)*$")
CWE_RE = re.compile(r"^CWE-[1-9][0-9]*$")
VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
_MAX_MESSAGE_LENGTH = 300


class DetectorPlugin(abc.ABC):
    # --- metadata -------------------------------------------------------
    id: str = "vf2-unnamed"
    name: str = "Unnamed detector"
    category: str = "misc"
    severity: str = "info"                    # ceiling suggestion
    confidence_base: float = 0.5              # 0.0 - 1.0
    cwe: str = ""                             # "CWE-<n>" or empty
    owasp: str = ""
    description: str = ""
    remediation: str = ""
    references: Tuple[str, ...] = ()          # immutable default
    passive: bool = True                      # True == no new requests
    check_class: str = ""                     # required for active plugins
    prerequisites: Tuple[str, ...] = ()       # immutable default; advisory
    verification_requirements: str = ""       # what a VERIFIED outcome would need
    api_version: int = PLUGIN_API_VERSION

    @abc.abstractmethod
    def run(self, ctx: ScanContext) -> List[Finding]:
        """Analyze the scan context and return findings (may be empty)."""
        raise NotImplementedError


@dataclass(frozen=True)
class PluginLoadIssue:
    module: str
    kind: str          # import_error | metadata_invalid | duplicate_id | instantiation_error
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {"module": self.module, "kind": self.kind, "message": self.message}


@dataclass(frozen=True)
class PluginLoadReport:
    plugins: Tuple[DetectorPlugin, ...] = ()
    issues: Tuple[PluginLoadIssue, ...] = ()

    @property
    def healthy(self) -> bool:
        return not self.issues


_REGISTRY: List[Type[DetectorPlugin]] = []


def register(cls: Type[DetectorPlugin]) -> Type[DetectorPlugin]:
    if cls not in _REGISTRY:
        _REGISTRY.append(cls)
    return cls


def _safe_message(exc: BaseException) -> str:
    text = f"{type(exc).__name__}: {exc}".replace("\n", " ").strip()
    return text[:_MAX_MESSAGE_LENGTH]


def validate_plugin_class(cls: Type[DetectorPlugin]) -> List[str]:
    """Return a list of metadata problems. An empty list means the class is valid."""
    errors: List[str] = []
    pid = getattr(cls, "id", "")
    if not isinstance(pid, str) or not PLUGIN_ID_RE.match(pid):
        errors.append(f"id {pid!r} must match vf2-<lowercase-words>")
    for attr in ("name", "category", "description"):
        value = getattr(cls, attr, "")
        if not isinstance(value, str) or not value.strip():
            errors.append(f"{attr} must be a non-empty string")
    if getattr(cls, "severity", None) not in VALID_SEVERITIES:
        errors.append(f"severity must be one of {', '.join(VALID_SEVERITIES)}")
    confidence = getattr(cls, "confidence_base", None)
    if not isinstance(confidence, (int, float)) or isinstance(confidence, bool) or not 0.0 <= float(confidence) <= 1.0:
        errors.append("confidence_base must be a number between 0.0 and 1.0")
    cwe = getattr(cls, "cwe", "")
    if cwe and (not isinstance(cwe, str) or not CWE_RE.match(cwe)):
        errors.append(f"cwe {cwe!r} must be empty or CWE-<number>")
    if not isinstance(getattr(cls, "passive", None), bool):
        errors.append("passive must be a bool")
    elif not cls.passive and not str(getattr(cls, "check_class", "")).strip():
        errors.append("active plugins must declare check_class")
    for attr in ("references", "prerequisites"):
        value = getattr(cls, attr, ())
        if not isinstance(value, (list, tuple)) or not all(isinstance(item, str) for item in value):
            errors.append(f"{attr} must be a list or tuple of strings")
    if getattr(cls, "api_version", None) != PLUGIN_API_VERSION:
        errors.append(f"api_version must be {PLUGIN_API_VERSION}")
    if not callable(getattr(cls, "run", None)):
        errors.append("run() is missing")
    return errors


def _normalize_instance(instance: DetectorPlugin) -> DetectorPlugin:
    """Give each instance its own mutable copies so shared class state cannot leak between plugins."""
    instance.references = tuple(instance.references)
    instance.prerequisites = tuple(instance.prerequisites)
    return instance


def load_plugin_report(
    on_issue: Optional[Callable[[PluginLoadIssue], None]] = None,
    *,
    package: Any = None,
) -> PluginLoadReport:
    """Import every plugin module, validate metadata, and return the full report.

    ``on_issue`` is an optional callback. Its exceptions are logged and never
    propagate, so a faulty callback cannot break the loader.
    """
    issues: List[PluginLoadIssue] = []

    def _report(issue: PluginLoadIssue) -> None:
        issues.append(issue)
        logger.warning("plugin load issue [%s] %s: %s", issue.kind, issue.module, issue.message)
        if on_issue is not None:
            try:
                on_issue(issue)
            except Exception:  # noqa: BLE001 - callback must never break loading
                logger.exception("plugin load issue callback failed")

    if package is None:
        from .. import plugins as package  # local import avoids a cycle at module import time
    prefix = package.__name__ + "."
    module_names: List[str] = []
    try:
        for _finder, name, _is_pkg in pkgutil.walk_packages(package.__path__, prefix):
            if name.rsplit(".", 1)[-1].startswith("_"):
                continue
            module_names.append(name)
    except Exception as exc:  # noqa: BLE001
        _report(PluginLoadIssue(package.__name__, "import_error", _safe_message(exc)))

    for name in module_names:
        try:
            importlib.import_module(name)
        except Exception as exc:  # noqa: BLE001 - recorded, never silent
            _report(PluginLoadIssue(name, "import_error", _safe_message(exc)))

    plugins: List[DetectorPlugin] = []
    seen_ids: Dict[str, str] = {}
    for cls in list(_REGISTRY):
        module = cls.__module__
        errors = validate_plugin_class(cls)
        if errors:
            _report(PluginLoadIssue(module, "metadata_invalid", f"{cls.__name__}: " + "; ".join(errors)))
            continue
        if cls.id in seen_ids:
            _report(PluginLoadIssue(module, "duplicate_id",
                                    f"{cls.__name__} reuses id {cls.id!r} already held by {seen_ids[cls.id]}"))
            continue
        try:
            instance = _normalize_instance(cls())
        except Exception as exc:  # noqa: BLE001
            _report(PluginLoadIssue(module, "instantiation_error", f"{cls.__name__}: {_safe_message(exc)}"))
            continue
        seen_ids[cls.id] = cls.__name__
        plugins.append(instance)
    return PluginLoadReport(tuple(plugins), tuple(issues))


_LAST_REPORT: Optional[PluginLoadReport] = None


def last_load_report() -> Optional[PluginLoadReport]:
    """Return the report from the most recent ``load_builtin_plugins`` call, if any."""
    return _LAST_REPORT


def registered_plugins() -> List[DetectorPlugin]:
    """Return valid plugin instances from the registry (no import side effects)."""
    return list(load_plugin_report().plugins)


def load_builtin_plugins() -> List[DetectorPlugin]:
    """Import bundled plugin modules and return the valid instances.

    Load problems are logged and stored; use ``last_load_report()`` to inspect them.
    """
    global _LAST_REPORT
    _LAST_REPORT = load_plugin_report()
    return list(_LAST_REPORT.plugins)
