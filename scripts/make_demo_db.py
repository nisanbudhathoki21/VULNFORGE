#!/usr/bin/env python3
"""Generate a demo results database from the three loopback training labs.

Why this exists: the root `vulnforge.db` was an untracked-by-policy local database of QA/demo scans. It is no longer
tracked in git. This script rebuilds equivalent demo data from the same labs through the normal CLI scan path, so a
clean checkout can reproduce it.

What it does
  1. Copies the tracked schema-only template `data/vulnforge.db` (zero scan records) to the output path.
  2. Starts the critical (9001), high (9002), and medium (9003) labs bound to 127.0.0.1, and checks each port is free first.
  3. Runs one scan per lab, serially, with `vulnforge scan --lab --profile lab --yes`, using the lab's example auth file
     where one exists (`examples/critical-lab-auth.json`, `examples/high-lab-auth.json`).
  4. Stops the labs and verifies their ports are closed.
  5. Writes a summary JSON next to the database.

What it does not do
  * It never writes to the root `vulnforge.db`, and it refuses to write to that path.
  * It never overwrites an existing output file unless --force is given.
  * It does not store keyring material in the repository. Pass a keyring path outside the repository, or accept the
    per-user default. The keyring is created only if the given path does not exist.
  * Findings are produced by the real scanner, so IDs, timestamps, and timings differ between runs. The summary
    records counts, which are the reproducible part, and vulnforge/tests/test_demo_db_generation.py checks the guarantees that must hold on every run.

Usage
  python scripts/make_demo_db.py --out demo/vulnforge-demo.db --keyring ~/.config/vulnforge/demo_keyring.json
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "data" / "vulnforge.db"
ROOT_DB = ROOT / "vulnforge.db"
LABS = [
    # (level, port, severity flag, auth file or None)
    ("critical", 9001, "--critical", "examples/critical-lab-auth.json"),
    ("high", 9002, "--high", "examples/high-lab-auth.json"),
    ("medium", 9003, "--medium", None),
]


def _port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _wait_port(port: int, timeout: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _port_open(port):
            return True
        time.sleep(0.2)
    return False


def _cli(*args: str, timeout: float = 900.0) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "vulnforge", *args], cwd=str(ROOT), capture_output=True,
                          text=True, timeout=timeout, env={**os.environ, "PYTHONUTF8": "1"})


def validate_output(out: Path, force: bool) -> Path:
    out = out if out.is_absolute() else (Path.cwd() / out)
    out = out.resolve()
    if out == ROOT_DB.resolve():
        raise SystemExit("refusing to write the root vulnforge.db; choose another --out path")
    if out.exists() and not force:
        raise SystemExit(f"{out} exists; pass --force to replace it (the root vulnforge.db is never replaced)")
    return out


def template_is_empty(path: Path) -> bool:
    c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return c.execute("select count(*) from scans").fetchone()[0] == 0
    finally:
        c.close()


def summarize(db: Path) -> Dict[str, object]:
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        scans = []
        for scan_id, target, status in c.execute("select scan_id,target,status from scans order by started_at"):
            findings = c.execute("select severity,status,count(*) from findings where scan_id=? group by 1,2 "
                                 "order by 1,2", (scan_id,)).fetchall()
            exchanges = c.execute("select count(*) from exchanges where scan_id=?", (scan_id,)).fetchone()[0]
            scans.append({"target": target, "status": status, "exchanges": exchanges,
                          "findings": [{"severity": s, "status": st, "count": n} for s, st, n in findings]})
        integrity = c.execute("pragma integrity_check").fetchone()[0]
        return {"integrity": integrity, "scan_count": len(scans), "scans": scans}
    finally:
        c.close()


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="demo/vulnforge-demo.db", help="output database path (default: demo/vulnforge-demo.db)")
    ap.add_argument("--keyring", required=True, help="evidence keyring path (created if missing; keep it outside the repo)")
    ap.add_argument("--force", action="store_true", help="replace an existing output database")
    args = ap.parse_args(argv)

    out = validate_output(Path(args.out), args.force)
    if not TEMPLATE.exists():
        raise SystemExit(f"schema template missing: {TEMPLATE}")
    if not template_is_empty(TEMPLATE):
        raise SystemExit("template is not empty; refusing to build demo data on top of existing records")
    busy = [p for _, p, _, _ in LABS if _port_open(p)]
    if busy:
        raise SystemExit(f"lab ports already in use: {busy}; stop those processes first")

    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    shutil.copyfile(TEMPLATE, out)
    keyring = Path(args.keyring).expanduser()
    if not keyring.exists():
        r = _cli("keyring", "init", "--keyring", str(keyring))
        if r.returncode != 0:
            raise SystemExit(f"keyring init failed: {r.stderr or r.stdout}")

    reports = out.parent / "reports"
    labs: List[subprocess.Popen] = []
    log: Dict[str, object] = {"database": str(out), "steps": []}
    try:
        for level, port, _, _ in LABS:
            labs.append(subprocess.Popen([sys.executable, "-m", "vulnforge", "lab", level], cwd=str(ROOT),
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            if not _wait_port(port):
                raise SystemExit(f"lab {level} did not listen on 127.0.0.1:{port}")
        for level, port, sev, auth in LABS:
            cmd = ["scan", f"http://127.0.0.1:{port}/", "--lab", "--profile", "lab", sev, "--yes",
                   "--db", str(out), "--keyring", str(keyring), "--timeout", "5", "--out", str(reports)]
            if auth:
                cmd += ["--auth", str(ROOT / auth)]
            r = _cli(*cmd)
            log["steps"].append({"lab": level, "port": port, "returncode": r.returncode,
                                 "tail": (r.stdout or "")[-400:]})
            if r.returncode != 0:
                raise SystemExit(f"scan of {level} failed (rc={r.returncode}): {(r.stderr or r.stdout)[-400:]}")
    finally:
        for p in labs:
            p.terminate()
        for p in labs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=10)
    still = [port for _, port, _, _ in LABS if _port_open(port)]
    if still:
        raise SystemExit(f"lab ports still open after shutdown: {still}")

    summary = summarize(out)
    summary["labs_stopped"] = True
    (out.parent / "demo-summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
