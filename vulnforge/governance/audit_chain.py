"""Append-only, hash-chained audit log for a single engagement.

Each record stores the SHA-256 of its canonical JSON form together with the hash
of the previous record. Editing, deleting, reordering or inserting any record
breaks ``verify()``. The log is a JSON Lines file opened in append mode; the
writer never rewrites earlier lines.

This is tamper-evidence, not tamper-proofing: anyone with write access to the
file can recreate a whole chain. Anchoring the head hash outside the file
(for example in an operator-held note) is the caller's responsibility and is
documented as a limitation in the governance report.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

GENESIS = "0" * 64
_SECRET_KEYS = ("password", "token", "secret", "authorization", "cookie", "api_key", "apikey")


class AuditChainError(RuntimeError):
    """Raised when the chain is corrupt or an append cannot be made safely."""


def _redact(value: Any) -> Any:
    """Replace values under secret-looking keys before anything is written."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if any(s in str(k).lower() for s in _SECRET_KEYS):
                out[k] = "[REDACTED]"
            else:
                out[k] = _redact(v)
        return out
    if isinstance(value, list):
        return [_redact(v) for v in value]
    return value


def canonical(record: Dict[str, Any]) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def record_hash(record: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical(record).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    records: int
    head: str
    error: Optional[str] = None
    bad_seq: Optional[int] = None


class AuditChain:
    """One chain per engagement file. Thread-safe within a process."""

    def __init__(self, path: Path | str, engagement_id: str):
        if not engagement_id or not isinstance(engagement_id, str):
            raise AuditChainError("engagement_id is required")
        self.path = Path(path)
        self.engagement_id = engagement_id
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ read
    def _read_lines(self) -> List[str]:
        if not self.path.exists():
            return []
        with self.path.open("r", encoding="utf-8") as fh:
            return [line.rstrip("\n") for line in fh if line.strip()]

    def head(self) -> str:
        lines = self._read_lines()
        if not lines:
            return GENESIS
        return json.loads(lines[-1])["hash"]

    def records(self) -> List[Dict[str, Any]]:
        return [json.loads(line) for line in self._read_lines()]

    # ----------------------------------------------------------------- write
    def append(self, actor: str, action: str, detail: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if not actor or not action:
            raise AuditChainError("actor and action are required")
        with self._lock:
            lines = self._read_lines()
            if lines:
                last = json.loads(lines[-1])
                seq, prev = last["seq"] + 1, last["hash"]
            else:
                seq, prev = 1, GENESIS
            body = {
                "seq": seq,
                "engagement_id": self.engagement_id,
                "ts": round(time.time(), 6),
                "actor": actor,
                "action": action,
                "detail": _redact(detail or {}),
                "prev": prev,
            }
            body["hash"] = record_hash(body)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(canonical(body) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            return body

    # ---------------------------------------------------------------- verify
    def verify(self) -> VerifyResult:
        lines = self._read_lines()
        prev = GENESIS
        for expected_seq, line in enumerate(lines, start=1):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return VerifyResult(False, expected_seq - 1, prev, "malformed JSON", expected_seq)
            stored = rec.pop("hash", None)
            if rec.get("seq") != expected_seq:
                return VerifyResult(False, expected_seq - 1, prev, "sequence gap or reorder", expected_seq)
            if rec.get("engagement_id") != self.engagement_id:
                return VerifyResult(False, expected_seq - 1, prev, "foreign engagement record", expected_seq)
            if rec.get("prev") != prev:
                return VerifyResult(False, expected_seq - 1, prev, "broken prev link", expected_seq)
            if record_hash(rec) != stored:
                return VerifyResult(False, expected_seq - 1, prev, "record hash mismatch", expected_seq)
            prev = stored
        return VerifyResult(True, len(lines), prev)
