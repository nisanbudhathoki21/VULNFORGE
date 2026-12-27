"""Isolated, observable plugin execution (Phase 2, Batch 1).

The runner is the only place that executes plugins. For each plugin it:

  1. checks the gate (stop flag; for active plugins, explicit authorization,
     an active-capable safety mode, and a selected vulnerability class);
  2. runs the plugin inside a try/except so one failure cannot stop others;
  3. verifies the plugin sent no requests, when the passive contract applies;
  4. validates that the output is a list of ``Finding`` objects;
  5. caps passive findings at CANDIDATE, since passive analysis cannot verify;
  6. suppresses duplicates using stable fingerprints;
  7. records one ``PluginExecution`` row per plugin, whatever the outcome.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ..core.identity import split_duplicates
from ..core.lifecycle import cap_passive, legacy_for_state, state_for_legacy
from ..core.models import Finding, STATUS_CANDIDATE
from ..core.redaction import redact_text
from .base import DetectorPlugin

logger = logging.getLogger("vulnforge.plugins")

STATUS_COMPLETED = "COMPLETED"
STATUS_FAILED = "FAILED"
STATUS_INVALID_OUTPUT = "INVALID_OUTPUT"
STATUS_REQUEST_VIOLATION = "REQUEST_VIOLATION"
STATUS_SKIPPED_STOPPED = "SKIPPED_STOPPED"
STATUS_SKIPPED_GATED = "SKIPPED_GATED"

_MAX_ERROR_LENGTH = 300


@dataclass
class PluginExecution:
    plugin_id: str
    name: str
    passive: bool
    status: str
    started_at: float = 0.0
    duration_ms: float = 0.0
    findings_emitted: int = 0
    findings_recorded: int = 0
    duplicates_suppressed: int = 0
    status_capped: int = 0
    error_type: str = ""
    error_message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plugin_id": self.plugin_id,
            "name": self.name,
            "passive": self.passive,
            "status": self.status,
            "started_at": self.started_at,
            "duration_ms": round(self.duration_ms, 2),
            "findings_emitted": self.findings_emitted,
            "findings_recorded": self.findings_recorded,
            "duplicates_suppressed": self.duplicates_suppressed,
            "status_capped": self.status_capped,
            "error_type": self.error_type,
            "error_message": self.error_message,
        }


@dataclass(frozen=True)
class GateDecision:
    allowed: bool
    reason: str


def _safe_error(exc: BaseException) -> str:
    return redact_text(f"{type(exc).__name__}: {exc}").replace("\n", " ")[:_MAX_ERROR_LENGTH]


def _request_count(ctx: Any) -> Optional[int]:
    requester = getattr(ctx, "requester", None)
    exchanges = getattr(requester, "exchanges", None) if requester is not None else None
    return len(exchanges) if isinstance(exchanges, list) else None


def active_plugin_gate(plugin: DetectorPlugin, ctx: Any) -> GateDecision:
    """Decide whether an active plugin may run. Passive plugins are always allowed here.

    An active plugin needs all of: an explicit active request, an active-capable
    safety mode, a registered vulnerability class selected by the test profile,
    and an authorization context that has been explicitly confirmed.
    """
    if plugin.passive:
        return GateDecision(True, "passive plugin")
    from ..core.profiles import get_profile
    from ..engine.vulnerability_registry import VULNERABILITY_CLASSES

    config = getattr(ctx, "config", None)
    if not getattr(config, "active_requested", False):
        return GateDecision(False, "active testing was not explicitly requested")
    try:
        profile = get_profile(getattr(config, "profile_name", "standard"))
    except Exception:  # noqa: BLE001 - unknown profile means no active testing
        return GateDecision(False, "unknown safety profile")
    if not profile.allows_active:
        return GateDecision(False, "the selected safety mode does not permit active testing")
    class_id = plugin.check_class
    definition = VULNERABILITY_CLASSES.get(class_id)
    if definition is None:
        return GateDecision(False, f"check_class {class_id!r} is not a registered vulnerability class")
    test_profile = str(getattr(config, "test_profile", "full") or "full").lower()
    if test_profile != "full" and test_profile not in definition["profiles"]:
        return GateDecision(False, f"class {class_id!r} is outside the {test_profile!r} portfolio")
    if not getattr(getattr(ctx, "authorization", None), "confirmed", False):
        return GateDecision(False, "authorization has not been explicitly confirmed")
    if getattr(ctx, "requester", None) is None:
        return GateDecision(False, "no scoped Requester is available")
    return GateDecision(True, "authorized active plugin")


def run_plugins(
    ctx: Any,
    plugins: Sequence[DetectorPlugin],
    *,
    passive_only: bool = True,
    known_fingerprints: Iterable[str] = (),
) -> Tuple[List[Finding], List[PluginExecution]]:
    """Run plugins in isolation and return (new unique findings, execution records).

    With ``passive_only`` set (the default for the current pipeline), active
    plugins are recorded as ``SKIPPED_GATED`` and never executed.
    """
    executions: List[PluginExecution] = []
    collected: List[Finding] = []
    known = set(known_fingerprints)

    for plugin in plugins:
        record = PluginExecution(plugin.id, plugin.name, bool(plugin.passive), STATUS_COMPLETED,
                                 started_at=time.time())
        executions.append(record)
        if getattr(ctx, "stopped", False):
            record.status = STATUS_SKIPPED_STOPPED
            continue
        if not plugin.passive:
            if passive_only:
                record.status = STATUS_SKIPPED_GATED
                record.error_message = "active plugins are not executed by the passive pipeline"
                continue
            decision = active_plugin_gate(plugin, ctx)
            if not decision.allowed:
                record.status = STATUS_SKIPPED_GATED
                record.error_message = decision.reason
                continue

        before = _request_count(ctx)
        started = time.perf_counter()
        try:
            output = plugin.run(ctx)
        except Exception as exc:  # noqa: BLE001 - isolation boundary
            record.duration_ms = (time.perf_counter() - started) * 1000
            record.status = STATUS_FAILED
            record.error_type = type(exc).__name__
            record.error_message = _safe_error(exc)
            logger.warning("plugin %s failed: %s", plugin.id, record.error_message)
            continue
        record.duration_ms = (time.perf_counter() - started) * 1000

        after = _request_count(ctx)
        if plugin.passive and before is not None and after is not None and after > before:
            record.status = STATUS_REQUEST_VIOLATION
            record.error_message = f"passive plugin issued {after - before} request(s); its output was discarded"
            continue

        if not isinstance(output, list) or not all(isinstance(item, Finding) for item in output):
            record.status = STATUS_INVALID_OUTPUT
            record.error_type = "TypeError"
            record.error_message = "plugin must return a list of Finding objects"
            continue

        record.findings_emitted = len(output)
        for finding in output:
            finding.source_plugin = finding.source_plugin or plugin.id
            if plugin.passive:
                before_state = state_for_legacy(finding.status)
                capped = cap_passive(before_state)
                if capped != before_state:
                    finding.status = legacy_for_state(capped)
                    finding.state = finding.status
                    record.status_capped += 1

        unique, duplicates = split_duplicates(output, known)
        known.update(item.fingerprint for item in unique)
        record.duplicates_suppressed = len(duplicates)
        record.findings_recorded = len(unique)
        collected.extend(unique)

    return collected, executions
