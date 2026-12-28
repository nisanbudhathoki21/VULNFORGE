"""How scans, the CLI and the dashboard use the evidence keyring.

Scan path (called by the CLI, before any request):
  open_for_scan()  -> keyring document, or a typed ConfigError. Nothing is generated and no request is sent.
  make_sealer()    -> the function the store applies to each test record after redaction and before the write.

Verification path (no network, read-only database access):
  verify_database() -> one row per stored test record: status, key id, and a note. Used by `keyring verify`
                       and by the dashboard. Exit codes are defined by exit_code_for().

Records written with `--unsealed` carry no integrity block. They are reported as UNSEALED_LEGACY, never VERIFIED.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import keyring as K

EXIT_OK = 0
EXIT_INTEGRITY_FAILURE = 3        # TAMPERED, UNKNOWN_KEY, MALFORMED or UNSUPPORTED_VERSION found
EXIT_KEYRING_UNAVAILABLE = 4      # missing, corrupt, insecure or inaccessible keyring
EXIT_USAGE = 2
FAILURE_STATUSES = frozenset({"TAMPERED", "UNKNOWN_KEY", "MALFORMED", "UNSUPPORTED_VERSION"})


def open_for_scan(path: Optional[str] = None) -> Dict[str, Any]:
    """The only keyring entry point for a scan. Raises ConfigError (a typed subclass) when unusable."""
    return K.load(path)


def make_sealer(doc: Dict[str, Any]):
    """Return the function the store applies to each redacted test record before writing it."""
    def seal(record: Dict[str, Any]) -> Dict[str, Any]:
        return K.seal(record, doc)
    return seal


def _read_tests(db_path: str, scan_id: Optional[str]) -> List[Dict[str, Any]]:
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True)
    try:
        if scan_id:
            rows = con.execute("SELECT test_id, scan_id, data_json FROM tests WHERE scan_id=? ORDER BY test_id",
                               (scan_id,)).fetchall()
        else:
            rows = con.execute("SELECT test_id, scan_id, data_json FROM tests ORDER BY scan_id, test_id").fetchall()
    finally:
        con.close()
    out = []
    for test_id, row_scan, blob in rows:
        try:
            record = json.loads(blob or "{}")
        except ValueError:
            record = None
        out.append({"test_id": test_id, "scan_id": row_scan, "record": record})
    return out


def verify_database(db_path: str, doc: Dict[str, Any], scan_id: Optional[str] = None) -> Dict[str, Any]:
    """Verify every stored test record against the keyring. Records are read; nothing is written."""
    rows = _read_tests(db_path, scan_id)
    results = []
    counts: Dict[str, int] = {}
    for row in rows:
        if row["record"] is None:
            verdict = {"status": "MALFORMED", "kid": None, "note": "stored record is not valid JSON"}
        else:
            verdict = K.verify(row["record"], doc)
        counts[verdict["status"]] = counts.get(verdict["status"], 0) + 1
        results.append({"test_id": row["test_id"], "scan_id": row["scan_id"], **verdict})
    return {"database": str(db_path), "active_key": doc["active"], "records": len(rows), "counts": counts,
            "results": results, "exit_code": exit_code_for(counts)}


def exit_code_for(counts: Dict[str, int]) -> int:
    if any(counts.get(s, 0) for s in FAILURE_STATUSES):
        return EXIT_INTEGRITY_FAILURE
    return EXIT_OK


def dashboard_verdict(db_path: str, scan_id: str, test_id: str, keyring_file: Optional[str] = None) -> Dict[str, Any]:
    """Verdict for one stored record, for the dashboard. Never returns key material or record content."""
    try:
        doc = K.load(keyring_file)
    except K.ConfigError as exc:
        return {"status": "KEY_UNAVAILABLE", "kid": None, "note": type(exc).__name__}
    rows = [r for r in _read_tests(db_path, scan_id) if r["test_id"] == test_id]
    if not rows or rows[0]["record"] is None:
        return {"status": "NOT_FOUND", "kid": None, "note": "record not found"}
    return K.verify(rows[0]["record"], doc)
