"""Assessment service: lifecycle, pause/resume/stop, human approval, and crash recovery (Batch 9).

Each assessment has its own SQLite memory file in the agent data directory. Its status is persisted
there, so a process restart can tell which assessments were interrupted. The service never accepts
or stores credentials; it builds scope only from the target URL and the selected safety mode.
"""
from __future__ import annotations

import ipaddress
import os
import re
import sys
import threading
import traceback
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from ..core.authorization import AuthorizationContext
from ..engine.orchestrator import ScanConfig
from ..engine.vulnerability_registry import PROFILE_NAMES
from ..core.store import Store
from .loop import AssessmentStopped, run_assessment
from .memory import AssessmentMemory
from .llm import LLMConfigurationError, validate_provider_configuration

PENDING, RUNNING, PAUSED, AWAITING_APPROVAL = "CREATED", "RUNNING", "PAUSED", "AWAITING_APPROVAL"
COMPLETED, STOPPED, FAILED, INTERRUPTED = "COMPLETED", "STOPPED", "FAILED", "INTERRUPTED"
ACTIVE_STATES = {RUNNING, PAUSED}
SAFETY_MODES = ("safe-active", "lab")
PROVIDERS = ("deterministic", "openai", "anthropic", "gemini", "openai-compatible", "ollama")
ID_RE = re.compile(r"^asm-[0-9a-f]{12}$")


class ServiceError(ValueError):
    """Invalid request. The message is safe to show to the operator. `code` is the HTTP status to return."""

    def __init__(self, message: str, code: int = 400):
        super().__init__(message)
        self.code = code


def approval_phrase(class_id: str) -> str:
    return f"APPROVE {class_id}"


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_target(target: str, safety_mode: str) -> Dict[str, Any]:
    parts = urlsplit((target or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise ServiceError("Target must be an http or https URL without embedded credentials.")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    host = parts.hostname.lower()
    loopback = _is_loopback(host)
    if safety_mode == "lab" and not loopback:
        raise ServiceError("The lab safety mode is restricted to loopback targets.")
    origin = f"{parts.scheme}://{parts.netloc}/"
    return {"origin": origin, "host": host, "port": port, "loopback": loopback}


class _Control:
    """Round-boundary controller: pause blocks at the next checkpoint; stop raises at it."""

    def __init__(self) -> None:
        self._running = threading.Event()
        self._running.set()
        self.stop_requested = False

    def checkpoint(self, stage: str) -> None:
        while True:
            if self.stop_requested:
                raise AssessmentStopped(f"Stopped by operator before {stage}.")
            if self._running.wait(0.2):
                return

    def pause(self) -> None:
        self._running.clear()

    def resume(self) -> None:
        self._running.set()

    def stop(self) -> None:
        self.stop_requested = True
        self._running.set()   # wake a paused worker so it can see the stop


class AssessmentManager:
    def __init__(self, data_dir: str, scan_db_path: Optional[str] = None):
        self.dir = Path(data_dir)
        self.scan_db_path = scan_db_path or os.environ.get("VULNFORGE_SCAN_DB_PATH", "vulnforge.db")
        self.dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._controls: Dict[str, _Control] = {}
        self._threads: Dict[str, threading.Thread] = {}
        self._auth: Dict[str, AuthorizationContext] = {}
        self.recover()

    # ------------------------------------------------------------ persistence helpers
    def _db_path(self, assessment_id: str) -> Path:
        if not ID_RE.match(assessment_id):
            raise ServiceError("Unknown assessment identifier.", code=404)
        return self.dir / f"{assessment_id}.db"

    def _memory(self, assessment_id: str) -> AssessmentMemory:
        path = self._db_path(assessment_id)
        if not path.exists():
            raise ServiceError("Unknown assessment identifier.", code=404)
        return AssessmentMemory(str(path))

    def recover(self) -> List[str]:
        """Mark assessments that were running when the process ended as INTERRUPTED. Returns their ids."""
        interrupted: List[str] = []
        for db in sorted(self.dir.glob("asm-*.db")):
            mem = AssessmentMemory(str(db))
            try:
                row = mem.assessment(db.stem)
                if row and row["status"] in ACTIVE_STATES:
                    mem.set_status(db.stem, INTERRUPTED, "The process ended before this assessment finished.")
                    interrupted.append(db.stem)
            finally:
                mem.close()
        return interrupted

    # ------------------------------------------------------------ lifecycle
    def create(self, *, target: str, safety_mode: str, test_profile: str = "full", max_rounds: int = 3,
               provider: str = "deterministic", authorized: bool = False) -> Dict[str, Any]:
        if not authorized:
            raise ServiceError("Confirm that you own or are explicitly authorized to test this target.")
        if safety_mode not in SAFETY_MODES:
            raise ServiceError("Unknown safety mode.")
        if test_profile not in PROFILE_NAMES:
            raise ServiceError("Unknown vulnerability priority profile.")
        if not 1 <= int(max_rounds) <= 5:
            raise ServiceError("max_rounds must be between 1 and 5.")
        if provider not in PROVIDERS:
            raise ServiceError("Unknown reasoning provider.")
        try:
            provider_settings = validate_provider_configuration(provider)
        except LLMConfigurationError as exc:
            raise ServiceError(str(exc)) from exc
        scope = parse_target(target, safety_mode)
        assessment_id = "asm-" + uuid.uuid4().hex[:12]
        config = {"target": scope["origin"], "host": scope["host"], "port": scope["port"],
                  "loopback": scope["loopback"], "safety_mode": safety_mode, "test_profile": test_profile,
                  "max_rounds": int(max_rounds), "provider": provider,
                  "provider_model": provider_settings.model}
        mem = AssessmentMemory(str(self._db_path(assessment_id)))
        mem.new_assessment(assessment_id, scope["origin"], config)
        mem.close()
        self._start(assessment_id)
        return self.get(assessment_id)

    def _build(self, assessment_id: str):
        mem = self._memory(assessment_id)
        try:
            row = mem.assessment(assessment_id)
        finally:
            mem.close()
        c = row["config"]
        profile = "lab" if c["safety_mode"] == "lab" else "safe-active"
        auth = AuthorizationContext(
            allowed_hosts=[c["host"]], allowed_ports=[c["port"]], allowed_methods=["GET"],
            profile_name=profile, allow_private=bool(c["loopback"]), confirmed=True)
        cfg = ScanConfig(
            target=c["target"], original_target=c["target"], profile_name=profile,
            allowed_hosts=[c["host"]], allowed_ports=[c["port"]], allowed_methods=["GET"],
            allow_private=bool(c["loopback"]), authorization_confirmed=True,
            active_requested=True, test_profile=c["test_profile"])
        return cfg, auth, int(c["max_rounds"]), str(c.get("provider", "deterministic"))

    def _start(self, assessment_id: str) -> None:
        with self._lock:
            thread = self._threads.get(assessment_id)
            if thread and thread.is_alive():
                return
            control = _Control()
            self._controls[assessment_id] = control
            cfg, auth, max_rounds, provider = self._build(assessment_id)
            self._auth[assessment_id] = auth
            thread = threading.Thread(target=self._worker, args=(assessment_id, cfg, auth, max_rounds, provider, control),
                                      name=f"assessment-{assessment_id}", daemon=True)
            self._threads[assessment_id] = thread
            thread.start()

    def _worker(self, assessment_id, cfg, auth, max_rounds, provider, control) -> None:
        mem = AssessmentMemory(str(self._db_path(assessment_id)))
        store = Store(self.scan_db_path)
        try:
            mem.set_status(assessment_id, RUNNING)
            result = run_assessment(cfg, auth, mem, assessment_id=assessment_id, max_rounds=max_rounds,
                                    control=control, persist=store.save_scan, provider=provider)
            if control.stop_requested:
                mem.set_status(assessment_id, STOPPED, "Stopped by operator.")
            elif result["pending_approvals"]:
                mem.set_status(assessment_id, AWAITING_APPROVAL, result["stop_reason"])
            else:
                mem.set_status(assessment_id, COMPLETED, "")
        except AssessmentStopped as exc:
            mem.set_status(assessment_id, STOPPED, str(exc))
        except Exception as exc:  # noqa: BLE001 - recorded; the exception text is kept short and generic
            detail = f"{type(exc).__name__}: assessment stopped with an internal error."
            sys.stderr.write(f"[agent {assessment_id}] {traceback.format_exc()[-800:]}\n")
            mem.set_status(assessment_id, FAILED, detail)
        finally:
            mem.close()
            if hasattr(store, "close"):
                store.close()

    # ------------------------------------------------------------ operator controls
    def pause(self, assessment_id: str) -> Dict[str, Any]:
        with self._lock:
            row = self._state(assessment_id)
            if row["status"] != RUNNING:
                raise ServiceError(f"Only a running assessment can be paused (status: {row['status']}).", code=409)
            self._controls[assessment_id].pause()
            self._set(assessment_id, PAUSED, "Paused by operator; takes effect at the next round boundary.")
        return self.get(assessment_id)

    def resume(self, assessment_id: str) -> Dict[str, Any]:
        with self._lock:
            row = self._state(assessment_id)
            if row["status"] != PAUSED:
                raise ServiceError(f"Only a paused assessment can be resumed (status: {row['status']}).", code=409)
            self._controls[assessment_id].resume()
            self._set(assessment_id, RUNNING, "")
        return self.get(assessment_id)

    def stop(self, assessment_id: str) -> Dict[str, Any]:
        with self._lock:
            row = self._state(assessment_id)
            if row["status"] not in ACTIVE_STATES:
                raise ServiceError(f"Only a running or paused assessment can be stopped (status: {row['status']}).", code=409)
            control = self._controls.get(assessment_id)
            if control:
                control.stop()
            auth = self._auth.get(assessment_id)
            if auth is not None:
                auth.stop("operator stop")
        return self.get(assessment_id)

    def approve(self, assessment_id: str, class_id: str, confirmation: str, decided_by: str = "dashboard-operator") -> Dict[str, Any]:
        with self._lock:
            row = self._state(assessment_id)
            if row["status"] != AWAITING_APPROVAL:
                raise ServiceError("This assessment is not waiting for approval.", code=409)
            mem = self._memory(assessment_id)
            try:
                pending = [a["class_id"] for a in mem.history(assessment_id)["approvals"] if a["status"] == "PENDING"]
            finally:
                mem.close()
            if class_id not in pending:
                raise ServiceError("No pending approval exists for that class.", code=409)
            if (confirmation or "").strip() != approval_phrase(class_id):
                raise ServiceError(f"Type exactly `{approval_phrase(class_id)}` to approve this operation.")
            mem = self._memory(assessment_id)
            try:
                mem.grant_approval(assessment_id, class_id, decided_by=decided_by)
            finally:
                mem.close()
            # Report RUNNING before the worker starts, so callers never see a stale AWAITING_APPROVAL.
            self._set(assessment_id, RUNNING, "")
            self._start(assessment_id)   # resumes from memory; the granted class is now allowed to run
        return self.get(assessment_id)

    def _state(self, assessment_id: str) -> Dict[str, Any]:
        mem = self._memory(assessment_id)
        try:
            return mem.assessment(assessment_id)
        finally:
            mem.close()

    def _set(self, assessment_id: str, status: str, note: str) -> None:
        mem = self._memory(assessment_id)
        try:
            mem.set_status(assessment_id, status, note)
        finally:
            mem.close()

    # ------------------------------------------------------------ read models
    def list(self) -> List[Dict[str, Any]]:
        out = []
        for db in sorted(self.dir.glob("asm-*.db"), reverse=True):
            mem = AssessmentMemory(str(db))
            try:
                row = mem.assessment(db.stem)
            finally:
                mem.close()
            if row:
                out.append(self._summary(row))
        return out

    @staticmethod
    def _summary(row: Dict[str, Any]) -> Dict[str, Any]:
        c = row["config"]
        return {"assessment_id": row["assessment_id"], "target": row["target"], "status": row["status"],
                "status_note": row["error"], "safety_mode": c.get("safety_mode"), "test_profile": c.get("test_profile"),
                "max_rounds": c.get("max_rounds"), "provider": c.get("provider"),
                "provider_model": c.get("provider_model", "deterministic-rules"),
                "created_at": row["created_at"], "updated_at": row["updated_at"]}

    def get(self, assessment_id: str) -> Dict[str, Any]:
        mem = self._memory(assessment_id)
        try:
            row = mem.assessment(assessment_id)
            hist = mem.history(assessment_id)
            integrity = mem.integrity_ok()
        finally:
            mem.close()
        return {"assessment": self._summary(row), "rounds": hist["rounds"], "decisions": hist["decisions"],
                "hypotheses": hist["hypotheses"], "approvals": hist["approvals"],
                "specialist_reports": hist.get("specialist_reports", []),
                "integrity_ok": integrity,
                "reasoning_summary": reasoning_summary(hist),
                "notice": "Hypotheses are proposals. Only scanner-verified findings are results; see the findings endpoint."}


def reasoning_summary(hist: Dict[str, Any]) -> List[str]:
    """Deterministic, evidence-derived summary of what the agent decided and why. No model text."""
    import json as _json
    rounds = hist.get("rounds", [])
    decisions = hist.get("decisions", [])
    if not rounds:
        return ["No rounds recorded yet."]
    lines: List[str] = []
    if any(r["kind"] == "observe" for r in rounds):
        lines.append("Observation round completed without active requests.")
    executed = sorted({c for r in rounds if r["kind"] == "verify" and r.get("finished_at")
                       for c in _json.loads(r.get("classes") or "[]")})
    if executed:
        lines.append("Verification ran for: " + ", ".join(executed) + ".")
    pending = sorted({d["class_id"] for d in decisions if d["decision"] == "NEEDS_APPROVAL"})
    if pending:
        lines.append("Human approval was required before running: " + ", ".join(pending) + ".")
    skipped = sorted({d["class_id"] + " (" + d["reason"].rstrip(".") + ")" for d in decisions
                      if d["decision"] == "SKIP" and d["class_id"] not in executed
                      and "No evidence-backed" not in d["reason"]})
    if skipped:
        lines.append("Not run: " + "; ".join(skipped[:8]) + ".")
    statuses: Dict[str, int] = {}
    for h in hist.get("hypotheses", []):
        statuses[h["status"]] = statuses.get(h["status"], 0) + 1
    if statuses:
        lines.append("Hypotheses: " + ", ".join(f"{k.lower().replace('_', ' ')} {v}" for k, v in sorted(statuses.items())) + ".")
    specialist_reports = hist.get("specialist_reports", [])
    if specialist_reports:
        lead_count = sum(len(item.get("report", {}).get("leads", [])) for item in specialist_reports)
        lines.append(f"Specialist investigation: {len(specialist_reports)} durable report(s), {lead_count} evidence-linked lead(s).")
    return lines
