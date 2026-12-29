"""Demo database generation (scripts/make_demo_db.py).

Fast guards run everywhere. The end-to-end test starts the loopback labs on 127.0.0.1:9001-9003 like the other lab tests,
so it must run serially with them.
"""
from __future__ import annotations

import hashlib
import importlib.util
import sqlite3
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "make_demo_db.py"


def _load():
    spec = importlib.util.spec_from_file_location("make_demo_db", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mdb = _load()


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_the_root_database_path_is_refused_even_with_force():
    with pytest.raises(SystemExit, match="refusing to write the root vulnforge.db"):
        mdb.validate_output(ROOT / "vulnforge.db", force=True)


def test_an_existing_output_is_not_replaced_without_force(tmp_path):
    existing = tmp_path / "demo.db"
    existing.write_bytes(b"not a database, must survive")
    with pytest.raises(SystemExit, match="pass --force"):
        mdb.validate_output(existing, force=False)
    assert existing.read_bytes() == b"not a database, must survive"
    assert mdb.validate_output(existing, force=True) == existing.resolve()


def test_the_tracked_template_is_schema_only():
    assert mdb.TEMPLATE.exists()
    assert mdb.template_is_empty(mdb.TEMPLATE)


def test_the_generator_refuses_a_template_that_has_records(tmp_path):
    fake = tmp_path / "template.db"
    c = sqlite3.connect(fake)
    c.execute("create table scans (scan_id text)")
    c.execute("insert into scans values ('x')")
    c.commit()
    c.close()
    assert not mdb.template_is_empty(fake)


def test_end_to_end_generation_from_the_labs(tmp_path):
    root_db = ROOT / "vulnforge.db"
    root_before = _sha(root_db) if root_db.exists() else None
    template_before = _sha(mdb.TEMPLATE)
    out = tmp_path / "demo.db"

    assert mdb.main(["--out", str(out), "--keyring", str(tmp_path / "keyring.json")]) == 0

    summary = mdb.summarize(out)
    assert summary["integrity"] == "ok"
    assert summary["scan_count"] == 3
    assert all(s["status"] == "completed" for s in summary["scans"])
    by_target = {s["target"]: s for s in summary["scans"]}
    verified = {(f["severity"], f["status"]) for s in by_target.values() for f in s["findings"]}
    # The critical lab's owner/non-owner assertions must be VERIFIED with the example auth file, and the high lab's
    # tenant-boundary check too. These are the real scanner outcomes, not seeded records.
    assert any(f["severity"] == "critical" and f["status"] == "VERIFIED"
               for f in by_target["http://127.0.0.1:9001/"]["findings"])
    assert ("high", "VERIFIED") in verified
    # Nothing that the generator touched is the tracked template or the local root database.
    assert _sha(mdb.TEMPLATE) == template_before
    assert (_sha(root_db) if root_db.exists() else None) == root_before
    # Labs were stopped and their ports are free again.
    assert not any(mdb._port_open(p) for _, p, _, _ in mdb.LABS)
