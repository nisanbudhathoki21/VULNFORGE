"""P6 end to end through the real CLI: an operator interrupt during active probing, budget-limited and unconsented
scans, unavailable keyring before any request, and a secret-leak scan over every persisted and displayed output.

Each scanner run is a separate `python -m vulnforge` process. The loopback lab runs in this test process, and its
received-request counter is the ground truth. Records are read back from SQLite, not from the scan result.
"""
from __future__ import annotations

import json
import os
import re
import signal
import sqlite3
import subprocess
import sys
import time
import zlib
from pathlib import Path

import pytest

from labs.research_fixture import create_research_server

REPO = Path(__file__).resolve().parents[2]
PY = sys.executable
POSIX = os.name == "posix"


def _cli(*args, timeout=600):
    return subprocess.run([PY, "-m", "vulnforge", *args], cwd=str(REPO), capture_output=True, text=True,
                          timeout=timeout, env=dict(os.environ))


def _scan_args(w, out_name, *extra):
    return ["scan", f"http://127.0.0.1:{w['port']}/", "--lab", "--yes", "--scope", str(w["scope"]),
            "--auth", str(w["auth"]), "--db", str(w["db"]), "--out", str(w["dir"] / out_name), "--json",
            "--keyring", str(w["keyring"]), *extra]


def _write_auth(path, port, *, repeat=True, samples=None, consent=True, headers=None):
    spec = {"url": f"http://127.0.0.1:{port}/api/item", "method": "POST", "field": "id", "baseline": 7,
            "content_type": "application/json"}
    if repeat:
        spec["repeat_state_changing"] = True
    if samples:
        spec["stability_samples"] = samples
    doc = {"json_tests": [spec] if consent else []}
    if headers:
        doc["headers"] = headers
    path.write_text(json.dumps(doc))


@pytest.fixture
def lab():
    server = create_research_server("vulnerable")
    try:
        yield server
    finally:
        server.shutdown()


@pytest.fixture
def work(tmp_path, lab):
    port = lab.server_address[1]
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"allowed_hosts": ["127.0.0.1"], "allowed_methods": ["GET", "HEAD", "OPTIONS", "POST"]}))
    auth = tmp_path / "auth.json"
    _write_auth(auth, port, samples=3)
    return {"dir": tmp_path, "scope": scope, "auth": auth, "keyring": tmp_path / "ring" / "evidence_keyring.json",
            "db": tmp_path / "scans.db", "port": port}


def _init_keyring(w):
    run = _cli("keyring", "init", "--keyring", str(w["keyring"]))
    assert run.returncode == 0, run.stdout + run.stderr


def _verify(w):
    run = _cli("keyring", "verify", "--db", str(w["db"]), "--keyring", str(w["keyring"]))
    # last line: "Checked N record(s) against keyring key K: VERIFIED=3, TAMPERED=1" or "... : no records"
    last = run.stdout.strip().splitlines()[-1] if run.stdout.strip() else ""
    counts = {k: int(v) for k, v in re.findall(r"([A-Z_]+)=(\d+)", last.split(":", 1)[-1])} if ": " in last else {}
    return run.returncode, counts, run


def _scan_row(db):
    with sqlite3.connect(str(db)) as con:
        return con.execute("SELECT status, stats_json FROM scans").fetchone()


def _test_rows(db):
    with sqlite3.connect(str(db)) as con:
        return [json.loads(blob) for (blob,) in con.execute("SELECT data_json FROM tests").fetchall()]


def _json_rows(db):
    return [r for r in _test_rows(db) if r.get("type") == "json-type-confusion"]


# ---------------------------------------------------------------- operator interrupt during active probing
@pytest.mark.skipif(not POSIX, reason="POSIX SIGINT delivery: the harness sends SIGINT to a child process, which has no Windows equivalent here; Windows interruption is an open item")
def test_operator_interrupt_during_probing_is_recorded_sealed_and_accounted(work, lab):
    _init_keyring(work)
    log = work["dir"] / "interrupt.log"
    with open(log, "wb") as out:
        proc = subprocess.Popen([PY, "-m", "vulnforge", *_scan_args(work, "out-int")], cwd=str(REPO),
                                stdout=out, stderr=subprocess.STDOUT, env=dict(os.environ))
    try:
        deadline = time.time() + 180
        while lab.hits["POST"] < 3 and proc.poll() is None and time.time() < deadline:
            time.sleep(0.02)
        assert proc.poll() is None, "the scan finished before the interrupt point; the test is not valid"
        proc.send_signal(signal.SIGINT)
        rc = proc.wait(timeout=300)
    finally:
        if proc.poll() is None:
            proc.kill()
    received = sum(lab.hits.values())
    status, stats_json = _scan_row(work["db"])
    stats = json.loads(stats_json)
    json_rows = _json_rows(work["db"])

    assert rc == 0, log.read_text(errors="replace")[-2000:]
    assert status == "aborted"                                       # the stored scan records the interruption
    assert stats["requests_sent"] == received > 0                    # accounting equals what the lab received
    assert [r["status"] for r in json_rows].count("INTERRUPTED") == 1
    interrupted = next(r for r in json_rows if r["status"] == "INTERRUPTED")
    assert interrupted["result_state"] == "INCONCLUSIVE"
    assert all(r.get("result") not in ("REPRODUCIBLE", "POTENTIAL", "NOT_REPRODUCED") for r in json_rows
               if r["status"] == "INTERRUPTED")

    code, counts, run = _verify(work)
    assert code == 0, run.stdout + run.stderr
    assert counts and set(counts) == {"VERIFIED"} and counts["VERIFIED"] == len(_test_rows(work["db"]))


def test_tampering_with_an_interrupted_scan_record_is_detected(work, lab):
    """Same interruption shape without a signal: a stored record changed after persistence is TAMPERED (exit 3)."""
    _init_keyring(work)
    run = _cli(*_scan_args(work, "out-tamper", "--max-requests", "12"))
    assert run.returncode == 0, run.stdout + run.stderr
    code, counts, _ = _verify(work)
    assert code == 0 and set(counts) == {"VERIFIED"}

    with sqlite3.connect(str(work["db"])) as con:
        test_id, blob = con.execute("SELECT test_id, data_json FROM tests ORDER BY test_id LIMIT 1").fetchone()
        record = json.loads(blob)
        record["status"] = "EXECUTED" if record.get("status") != "EXECUTED" else "NOT_RUN"   # a forged outcome
        con.execute("UPDATE tests SET data_json=? WHERE test_id=?", (json.dumps(record), test_id))
    code, counts, run = _verify(work)
    assert code == 3 and counts.get("TAMPERED", 0) >= 1, run.stdout + run.stderr


# ---------------------------------------------------------------- budget and consent, end to end
def test_budget_limited_scan_sends_no_more_than_the_budget_and_all_records_verify(work, lab):
    _init_keyring(work)
    run = _cli(*_scan_args(work, "out-budget", "--max-requests", "6"))
    assert run.returncode == 0, run.stdout + run.stderr
    received = sum(lab.hits.values())
    status, stats_json = _scan_row(work["db"])
    assert received <= 6 and json.loads(stats_json)["requests_sent"] == received
    assert lab.hits["POST"] == 0                                    # the candidate did not fit: nothing was transmitted
    rows = _json_rows(work["db"])
    assert rows and all(r["status"] == "NOT_RUN" and "request budget" in r.get("reason", "") for r in rows)
    code, counts, run = _verify(work)
    assert code == 0 and set(counts) == {"VERIFIED"}


def test_state_changing_probes_need_an_explicit_consent_entry_end_to_end(work, lab):
    _write_auth(work["auth"], work["port"], consent=False)
    _init_keyring(work)
    run = _cli(*_scan_args(work, "out-noconsent"))
    assert run.returncode == 0, run.stdout + run.stderr
    assert lab.hits["POST"] == 0
    assert all(r["status"] != "EXECUTED" for r in _json_rows(work["db"]))


def test_repeats_are_refused_without_repeat_authorization_and_requests_match_the_records(work, lab):
    _write_auth(work["auth"], work["port"], repeat=False, samples=1)
    _init_keyring(work)
    run = _cli(*_scan_args(work, "out-norepeat"))
    assert run.returncode == 0, run.stdout + run.stderr
    rows = _json_rows(work["db"])
    assert rows
    repeats = [run.get("repeat") for r in rows for run in r.get("payload_runs", [])]
    assert repeats and "NOT_AUTHORIZED" in repeats and "SENT" not in repeats    # the runner refused every repeat
    assert sum(r.get("sent", 0) for r in rows) == lab.hits["POST"]   # every POST belongs to a recorded candidate


# ---------------------------------------------------------------- keyring unavailable before any request
def test_keyring_path_that_is_a_directory_stops_the_scan_before_any_request(work, lab):
    work["keyring"].mkdir(parents=True)
    run = _cli(*_scan_args(work, "out-dirkey"))
    assert run.returncode == 4, run.stdout + run.stderr
    assert "Scan not started" in run.stderr
    assert sum(lab.hits.values()) == 0
    assert work["keyring"].is_dir() and not list(work["keyring"].iterdir())
    assert not work["db"].exists() or not _test_rows(work["db"])


# ---------------------------------------------------------------- secrets never leave the scanner
SECRET_TOKEN = "SECRET-TOKEN-7f3a9c2e-do-not-store"
SECRET_COOKIE = "SESSION-VALUE-b41d08aa-do-not-store"


def _pdf_text(data: bytes) -> bytes:
    """Inflate Flate streams so compressed PDF content is also searched (no PDF library is assumed)."""
    parts = [data]
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        try:
            parts.append(zlib.decompress(m.group(1)))
        except zlib.error:
            pass
    return b"\n".join(parts)


def test_session_secrets_are_absent_from_the_database_reports_and_console(work, lab):
    # the scanner sends these as request headers; they must never reach storage, reports or the console
    _write_auth(work["auth"], work["port"], samples=2, headers={
        "Authorization": f"Bearer {SECRET_TOKEN}", "Cookie": f"session={SECRET_COOKIE}"})
    _init_keyring(work)
    run = _cli(*_scan_args(work, "out-secret"))
    assert run.returncode == 0, run.stdout + run.stderr
    assert lab.hits["POST"] > 0 and lab.hits["GET"] > 0            # the authenticated scan really ran

    haystacks = {"stdout": run.stdout.encode(), "stderr": run.stderr.encode(), "database": Path(work["db"]).read_bytes()}
    for path in (work["dir"] / "out-secret").rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            haystacks[str(path.relative_to(work["dir"]))] = _pdf_text(data) if path.suffix == ".pdf" else data
    for name, data in haystacks.items():
        for secret in (SECRET_TOKEN.encode(), SECRET_COOKIE.encode()):
            assert secret not in data, f"secret value found in {name}"
    assert any(b"REDACTED" in data for name, data in haystacks.items() if name == "database")  # headers were redacted
