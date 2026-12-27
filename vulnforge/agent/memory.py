"""Persistent assessment memory (SQLite). Holds research history, hypotheses, decisions, and approvals.

Hypotheses live here, not in the scan store, so they cannot be mistaken for findings.
"""
from __future__ import annotations

import json
import sqlite3
import time
from typing import Any, Dict, List, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS assessments(assessment_id TEXT PRIMARY KEY, target TEXT, created_at REAL);
CREATE TABLE IF NOT EXISTS rounds(assessment_id TEXT, round_no INTEGER, kind TEXT, scan_id TEXT,
    classes TEXT, started_at REAL, finished_at REAL, PRIMARY KEY(assessment_id, round_no));
CREATE TABLE IF NOT EXISTS hypotheses(assessment_id TEXT, hypothesis_id TEXT, class_id TEXT, rule_id TEXT,
    claim TEXT, evidence TEXT, prior TEXT, status TEXT, scanner_status TEXT, first_round INTEGER,
    PRIMARY KEY(assessment_id, hypothesis_id));
CREATE TABLE IF NOT EXISTS decisions(assessment_id TEXT, round_no INTEGER, class_id TEXT, decision TEXT,
    reason TEXT, hypothesis_ids TEXT, targets TEXT);
CREATE TABLE IF NOT EXISTS approvals(assessment_id TEXT, class_id TEXT, status TEXT, decided_by TEXT,
    decided_at REAL, PRIMARY KEY(assessment_id, class_id));
"""


class AssessmentMemory:
    def __init__(self, path: str):
        self.path = path
        self._con = sqlite3.connect(path)
        self._con.row_factory = sqlite3.Row
        self._con.executescript(SCHEMA)

    def close(self) -> None:
        self._con.close()

    def new_assessment(self, assessment_id: str, target: str) -> None:
        self._con.execute("INSERT OR IGNORE INTO assessments VALUES(?,?,?)", (assessment_id, target, time.time()))
        self._con.commit()

    def record_round(self, assessment_id: str, round_no: int, kind: str, scan_id: str, classes: List[str]) -> None:
        self._con.execute("INSERT OR REPLACE INTO rounds VALUES(?,?,?,?,?,?,?)",
                          (assessment_id, round_no, kind, scan_id, json.dumps(classes), time.time(), None))
        self._con.commit()

    def finish_round(self, assessment_id: str, round_no: int) -> None:
        self._con.execute("UPDATE rounds SET finished_at=? WHERE assessment_id=? AND round_no=?",
                          (time.time(), assessment_id, round_no))
        self._con.commit()

    def upsert_hypothesis(self, assessment_id: str, h: Dict[str, Any], round_no: int) -> None:
        self._con.execute(
            "INSERT INTO hypotheses VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(assessment_id, hypothesis_id) "
            "DO UPDATE SET status=excluded.status, scanner_status=excluded.scanner_status",
            (assessment_id, h["hypothesis_id"], h["class_id"], h["rule_id"], h["claim"], json.dumps(h["evidence"]),
             h["prior"], h["status"], h.get("scanner_status", ""), round_no))
        self._con.commit()

    def record_decisions(self, assessment_id: str, round_no: int, items: List[Dict[str, Any]]) -> None:
        for it in items:
            self._con.execute("INSERT INTO decisions VALUES(?,?,?,?,?,?,?)",
                              (assessment_id, round_no, it["class_id"], it["decision"], it["reason"],
                               json.dumps(it["hypothesis_ids"]), json.dumps(it["targets"])))
        self._con.commit()

    def request_approval(self, assessment_id: str, class_id: str) -> None:
        self._con.execute("INSERT OR IGNORE INTO approvals VALUES(?,?,?,?,?)",
                          (assessment_id, class_id, "PENDING", "", None))
        self._con.commit()

    def grant_approval(self, assessment_id: str, class_id: str, decided_by: str) -> None:
        self._con.execute("INSERT OR REPLACE INTO approvals VALUES(?,?,?,?,?)",
                          (assessment_id, class_id, "GRANTED", decided_by, time.time()))
        self._con.commit()

    def granted_classes(self, assessment_id: str) -> List[str]:
        rows = self._con.execute("SELECT class_id FROM approvals WHERE assessment_id=? AND status='GRANTED'",
                                 (assessment_id,)).fetchall()
        return [r["class_id"] for r in rows]

    def history(self, assessment_id: str) -> Dict[str, Any]:
        def rows(sql):
            return [dict(r) for r in self._con.execute(sql, (assessment_id,)).fetchall()]
        return {"rounds": rows("SELECT * FROM rounds WHERE assessment_id=? ORDER BY round_no"),
                "decisions": rows("SELECT * FROM decisions WHERE assessment_id=? ORDER BY round_no, class_id"),
                "hypotheses": rows("SELECT * FROM hypotheses WHERE assessment_id=? ORDER BY class_id, hypothesis_id"),
                "approvals": rows("SELECT * FROM approvals WHERE assessment_id=? ORDER BY class_id")}
