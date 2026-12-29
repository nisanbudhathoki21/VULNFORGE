"""P4 evidence keyring across real processes: init, scan, verify, rotate, tamper, lost and corrupt keyrings.

Every CLI step runs in its own subprocess. The lab server runs in this process on loopback; the scanner and the
verifier never share memory with each other. Records are read back from the SQLite file, not from the scan result.
"""
from __future__ import annotations

import json
import os
import sqlite3
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from labs.research_fixture import create_research_server
from vulnforge.research import keyring as K

REPO = Path(__file__).resolve().parents[2]
PY = sys.executable
POSIX = os.name == "posix"


def cli(*args, env_extra=None, timeout=600):
    env = dict(os.environ)
    env.update(env_extra or {})
    return subprocess.run([PY, "-m", "vulnforge", *args], cwd=str(REPO), capture_output=True, text=True,
                          timeout=timeout, env=env)


@pytest.fixture
def lab_port():
    server = create_research_server("vulnerable")
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()


@pytest.fixture
def work(tmp_path, lab_port):
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"allowed_hosts": ["127.0.0.1"], "allowed_methods": ["GET", "HEAD", "OPTIONS", "POST"]}))
    auth = tmp_path / "auth.json"
    auth.write_text(json.dumps({"json_tests": [{
        "url": f"http://127.0.0.1:{lab_port}/api/item", "method": "POST", "field": "id", "baseline": 7,
        "content_type": "application/json", "repeat_state_changing": True}]}))
    return {"dir": tmp_path, "scope": scope, "auth": auth, "keyring": tmp_path / "ring" / "evidence_keyring.json",
            "db": tmp_path / "scans.db", "port": lab_port}


def scan(w, name, *extra):
    out = w["dir"] / f"out-{name}"
    return cli("scan", f"http://127.0.0.1:{w['port']}/", "--lab", "--yes", "--scope", str(w["scope"]),
               "--auth", str(w["auth"]), "--db", str(w["db"]), "--out", str(out), "--json",
               "--keyring", str(w["keyring"]), *extra)


def verify(w, *extra):
    return cli("keyring", "verify", "--db", str(w["db"]), "--keyring", str(w["keyring"]), *extra)


def stored_tests(db):
    with sqlite3.connect(str(db)) as con:
        rows = con.execute("SELECT test_id, scan_id, data_json FROM tests ORDER BY scan_id, test_id").fetchall()
    return [(tid, sid, json.loads(blob)) for tid, sid, blob in rows]


def all_text_of(path: Path) -> str:
    chunks = []
    for p in path.rglob("*"):
        if p.is_file():
            chunks.append(p.read_bytes().decode("latin-1"))
    return "\n".join(chunks)


def test_sealed_records_verify_in_a_separate_process_and_contain_no_key_material(work):
    init = cli("keyring", "init", "--keyring", str(work["keyring"]))
    assert init.returncode == 0, init.stderr
    doc = K.load(str(work["keyring"]))                      # read in this process only to know what must not leak
    run = scan(work, "one")
    assert run.returncode == 0, run.stderr[-800:]
    check = verify(work)
    assert check.returncode == 0, check.stdout + check.stderr
    assert "VERIFIED" in check.stdout and "TAMPERED" not in check.stdout
    tests = stored_tests(work["db"])
    assert tests and all("integrity" in rec for _, _, rec in tests)
    assert all(rec["integrity"]["kid"] == doc["active"] for _, _, rec in tests)
    # Fingerprints in the record were keyed with the persistent keyring key, not a per-process random key.
    fps = [o["fingerprint"] for _, _, rec in tests for o in rec.get("observations", []) if o.get("fingerprint")]
    assert fps and all(fp["digest_key_id"] == doc["active"] for fp in fps)
    # No key material in the database, the report directory, or the printed output.
    db_text = work["db"].read_bytes().decode("latin-1")
    assert not K.contains_key_material(db_text, doc)
    assert not K.contains_key_material(all_text_of(work["dir"] / "out-one"), doc)
    assert not K.contains_key_material(run.stdout + run.stderr + check.stdout, doc)


def test_rotation_keeps_earlier_records_verifiable_and_new_scans_use_the_new_key(work):
    assert cli("keyring", "init", "--keyring", str(work["keyring"])).returncode == 0
    first_key = K.load(str(work["keyring"]))["active"]
    assert scan(work, "before").returncode == 0
    rot = cli("keyring", "rotate", "--keyring", str(work["keyring"]))
    assert rot.returncode == 0, rot.stderr
    second_key = K.load(str(work["keyring"]))["active"]
    assert second_key != first_key
    assert scan(work, "after").returncode == 0
    check = verify(work)
    assert check.returncode == 0, check.stdout
    by_scan = {}
    for _, sid, rec in stored_tests(work["db"]):
        by_scan.setdefault(sid, set()).add(rec["integrity"]["kid"])
    kids = sorted(by_scan.values(), key=lambda s: sorted(s)[0])
    assert {frozenset(s) for s in kids} == {frozenset({first_key}), frozenset({second_key})}
    status = json.loads(cli("keyring", "status", "--keyring", str(work["keyring"])).stdout)
    retired = [k for k in status["keys"] if k["retired"]]
    assert [k["kid"] for k in retired] == [first_key]               # retired, not deleted


def test_a_record_changed_after_sealing_is_tampered_and_fails_the_check(work):
    assert cli("keyring", "init", "--keyring", str(work["keyring"])).returncode == 0
    assert scan(work, "tamper").returncode == 0
    with sqlite3.connect(str(work["db"])) as con:
        tid, blob = con.execute("SELECT test_id, data_json FROM tests LIMIT 1").fetchone()
        rec = json.loads(blob)
        rec["result"] = "REPRODUCIBLE" if rec.get("result") != "REPRODUCIBLE" else "NOT_REPRODUCED"
        con.execute("UPDATE tests SET data_json=? WHERE test_id=?", (json.dumps(rec), tid))
        con.commit()
    check = verify(work)
    assert check.returncode == 3, check.stdout
    assert "TAMPERED" in check.stdout


def test_a_lost_keyring_makes_old_records_unknown_key_never_verified(work, tmp_path):
    assert cli("keyring", "init", "--keyring", str(work["keyring"])).returncode == 0
    assert scan(work, "lost").returncode == 0
    replacement = tmp_path / "other" / "ring.json"
    assert cli("keyring", "init", "--keyring", str(replacement)).returncode == 0
    check = cli("keyring", "verify", "--db", str(work["db"]), "--keyring", str(replacement))
    assert check.returncode == 3, check.stdout
    assert "UNKNOWN_KEY" in check.stdout and "VERIFIED" not in check.stdout.replace("UNKNOWN_KEY", "")


def test_a_missing_keyring_refuses_the_scan_and_does_not_create_one(work):
    run = scan(work, "missing")
    assert run.returncode == 4, run.stdout + run.stderr
    assert "Scan not started" in run.stderr
    assert not work["keyring"].exists()
    assert not work["db"].exists() or not stored_tests(work["db"])


def test_a_corrupt_keyring_is_refused_and_is_not_regenerated(work):
    work["keyring"].parent.mkdir(parents=True, exist_ok=True)
    work["keyring"].write_text("{ not json")
    if POSIX:
        os.chmod(work["keyring"], 0o600)
    before = work["keyring"].read_bytes()
    run = scan(work, "corrupt")
    assert run.returncode == 4, run.stderr
    assert work["keyring"].read_bytes() == before                    # untouched: nothing was regenerated


@pytest.mark.skipif(not POSIX, reason="POSIX mode bits: Windows uses NTFS ACLs; the keyring ACL is reported NOT_VERIFIED_ON_WINDOWS")
def test_an_insecure_keyring_file_is_refused(work):
    assert cli("keyring", "init", "--keyring", str(work["keyring"])).returncode == 0
    os.chmod(work["keyring"], 0o644)
    run = scan(work, "insecure")
    assert run.returncode == 4 and "mode 644" in run.stderr
    assert stat.S_IMODE(os.stat(work["keyring"]).st_mode) == 0o644   # not silently changed


def test_unsealed_records_are_reported_as_unsealed_and_no_keyring_is_needed(work):
    run = scan(work, "legacy", "--unsealed")
    assert run.returncode == 0, run.stderr[-800:]
    assert not work["keyring"].exists()
    tests = stored_tests(work["db"])
    assert tests and all("integrity" not in rec for _, _, rec in tests)
    check = cli("keyring", "verify", "--db", str(work["db"]), "--keyring", str(work["keyring"]))
    assert check.returncode == 4                                     # no keyring: the check itself cannot run
    # With a keyring present, the same unsealed records are reported as UNSEALED_LEGACY, never VERIFIED.
    assert cli("keyring", "init", "--keyring", str(work["keyring"])).returncode == 0
    check = verify(work)
    assert check.returncode == 0 and "UNSEALED_LEGACY" in check.stdout and "VERIFIED" not in check.stdout.replace(
        "UNSEALED_LEGACY", "")


def test_fingerprint_digests_agree_across_processes_with_one_keyring_and_differ_with_another(work, tmp_path):
    assert cli("keyring", "init", "--keyring", str(work["keyring"])).returncode == 0
    other = tmp_path / "other.json"
    assert cli("keyring", "init", "--keyring", str(other)).returncode == 0
    script = ("import json,sys\n"
              "from vulnforge.research import differential as D\n"
              "D.use_keyring(__import__('vulnforge.research.keyring',fromlist=['x']).load(sys.argv[1]))\n"
              "print(json.dumps(D.fingerprint(200,'application/json','{\"a\": 1, \"t\": \"x\"}',{}, None)))\n")

    def fp(keyfile):
        out = subprocess.run([PY, "-c", script, str(keyfile)], cwd=str(REPO), capture_output=True, text=True,
                             timeout=120)
        assert out.returncode == 0, out.stderr
        return json.loads(out.stdout)

    a1, a2, b = fp(work["keyring"]), fp(work["keyring"]), fp(other)
    assert a1["raw_digest"] == a2["raw_digest"] and a1["digest_key_id"] == a2["digest_key_id"]
    assert a1["raw_digest"] != b["raw_digest"]
    from vulnforge.research import differential as D
    assert D.compare(a1, b)["comparable"] is False                  # digests under different keys are never compared
