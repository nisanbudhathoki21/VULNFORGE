"""Import a CWE catalogue CSV into the intelligence database.

Guarantees:
- Header must match exactly; otherwise the file is rejected and nothing is written to cwe_entries.
- Every data row is either imported or recorded as an issue (no silent drops).
- Identical duplicate IDs: one kept, a warning recorded. Conflicting duplicate IDs: all rows for that ID rejected.
- Re-importing an unchanged file is a no-op apart from the run record.
- Changed fields on existing entries are recorded in cwe_change_history.
- Entries missing from a later import are reported as absent, never deleted.
- Source version comes only from the file name (e.g. v4.15); if absent it is recorded as UNSPECIFIED.
"""
import csv
import hashlib
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from .classify import CURATED_DETECTORS, applicability_for, classify_domain
from .schema import connect

EXPECTED_HEADER = ["CWE ID", "Name", "Level", "Description"]
ALLOWED_LEVELS = ("Pillar", "Class", "Base", "Variant", "Compound")
SOURCE_NAME = "MITRE CWE Software Weaknesses"
_ID_RE = re.compile(r"CWE-[1-9][0-9]*")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
TRACKED_FIELDS = ("name", "level", "description", "domain", "domain_basis", "applicability", "applicability_basis")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def source_version_from_name(file_name: str) -> Tuple[str, str]:
    m = re.search(r"v(\d+(?:\.\d+)+)", os.path.basename(file_name), re.I)
    if m:
        return m.group(1), "file-name"
    return "UNSPECIFIED", "not-stated"


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_row(fields: List[str]) -> Tuple[Optional[dict], List[Tuple[str, str]]]:
    """Return (record, []) when valid, or (None, [(code, detail), ...]) when rejected."""
    issues: List[Tuple[str, str]] = []
    if len(fields) != 4:
        return None, [("FIELD_COUNT", f"expected 4 fields, found {len(fields)}")]
    cwe_id, name, level, description = fields
    if not cwe_id.strip():
        issues.append(("MISSING_ID", "CWE ID is empty"))
    elif not _ID_RE.fullmatch(cwe_id):
        issues.append(("INVALID_ID", f"{cwe_id!r} is not CWE-<positive integer>"))
    if not name.strip():
        issues.append(("MISSING_NAME", "Name is empty"))
    elif _CONTROL_RE.search(name):
        issues.append(("CONTROL_CHARACTER", "Name contains a control character"))
    if level not in ALLOWED_LEVELS:
        issues.append(("INVALID_LEVEL", f"Level {level!r} is not one of {', '.join(ALLOWED_LEVELS)}"))
    if not description.strip():
        issues.append(("MISSING_DESCRIPTION", "Description is empty"))
    elif _CONTROL_RE.search(description):
        issues.append(("CONTROL_CHARACTER", "Description contains a control character"))
    if issues:
        return None, issues
    domain, domain_basis = classify_domain(name, description)
    applicability, app_basis = applicability_for(cwe_id)
    return {
        "cwe_id": cwe_id, "cwe_number": int(cwe_id[4:]), "name": name, "level": level, "description": description,
        "domain": domain, "domain_basis": domain_basis, "applicability": applicability,
        "applicability_basis": app_basis,
    }, []


def _read_rows(path: str) -> Tuple[Optional[List[str]], List[Tuple[int, List[str]]]]:
    with open(path, encoding="utf-8-sig", newline="") as fh:
        reader = csv.reader(fh)
        try:
            header = next(reader)
        except StopIteration:
            return None, []
        return header, [(i, row) for i, row in enumerate(reader, start=2)]


def import_cwe_csv(db_path: str, csv_path: str) -> Dict[str, object]:
    file_name = os.path.basename(csv_path)
    sha = _sha256(csv_path)
    version, origin = source_version_from_name(file_name)
    con = connect(db_path)
    try:
        with con:
            con.execute("INSERT OR IGNORE INTO intel_sources(source_name, source_version, version_origin, file_name, file_sha256)"
                        " VALUES (?,?,?,?,?)", (SOURCE_NAME, version, origin, file_name, sha))
            source_id = con.execute("SELECT source_id FROM intel_sources WHERE source_name=? AND file_sha256=?",
                                    (SOURCE_NAME, sha)).fetchone()[0]
            cur = con.execute("INSERT INTO cwe_import_runs(source_id, imported_at, status, total_rows, inserted, updated,"
                              " unchanged, rejected, warnings) VALUES (?,?,?,?,?,?,?,?,?)",
                              (source_id, _now(), "RUNNING", 0, 0, 0, 0, 0, 0))
            run_id = cur.lastrowid
        counts = {"inserted": 0, "updated": 0, "unchanged": 0, "rejected": 0, "warnings": 0}
        issues: List[tuple] = []

        header, rows = _read_rows(csv_path)
        if header != EXPECTED_HEADER:
            issues.append((None, None, "HEADER_MISMATCH", "error",
                           f"expected {EXPECTED_HEADER}, found {header}"))
            return _finish(con, run_id, "REJECTED_FILE", 0, counts, issues, version, origin, sha, file_name)

        # Pass 1: validate every row, group by ID to find duplicates.
        valid: Dict[str, Tuple[int, dict]] = {}
        by_id: Dict[str, List[Tuple[int, List[str]]]] = {}
        for row_no, fields in rows:
            cwe_id = fields[0].strip() if fields else ""
            if cwe_id:
                by_id.setdefault(cwe_id, []).append((row_no, fields))
        for row_no, fields in rows:
            record, errs = validate_row(fields)
            if errs:
                for code, detail in errs:
                    issues.append((row_no, fields[0] if fields else None, code, "error", detail))
                continue
            group = by_id[record["cwe_id"]]
            if len(group) > 1:
                if all(f == fields for _, f in group):
                    if group[0][0] == row_no:
                        issues.append((row_no, record["cwe_id"], "DUPLICATE_IDENTICAL", "warning",
                                       f"identical row appears {len(group)} times; kept first occurrence"))
                    else:
                        continue
                else:
                    issues.append((row_no, record["cwe_id"], "DUPLICATE_CONFLICT", "error",
                                   "ID appears with conflicting content; all occurrences rejected"))
                    continue
            if any(_has_edge_space(v) for v in fields):
                issues.append((row_no, record["cwe_id"], "EDGE_WHITESPACE", "warning",
                               "name or description has leading/trailing whitespace; stored exactly as supplied"))
            valid[record["cwe_id"]] = (row_no, record)

        # Rows rejected because of conflicting duplicates are not in `valid`; count them once per row.
        rejected_rows = {row_no for (row_no, _, _, sev, _) in issues if sev == "error" and row_no is not None}
        counts["rejected"] = len(rejected_rows)
        counts["warnings"] = sum(1 for i in issues if i[3] == "warning")

        # Pass 2: upsert with change history.
        with con:
            for cwe_id, (row_no, rec) in valid.items():
                existing = con.execute("SELECT * FROM cwe_entries WHERE cwe_id=?", (cwe_id,)).fetchone()
                if existing is None:
                    con.execute("INSERT INTO cwe_entries(cwe_id, cwe_number, name, level, description, domain, domain_basis,"
                                " applicability, applicability_basis, first_source_id, last_source_id, last_run_id)"
                                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                                (rec["cwe_id"], rec["cwe_number"], rec["name"], rec["level"], rec["description"],
                                 rec["domain"], rec["domain_basis"], rec["applicability"], rec["applicability_basis"],
                                 source_id, source_id, run_id))
                    counts["inserted"] += 1
                    continue
                changed = [f for f in TRACKED_FIELDS if existing[f] != rec[f]]
                for f in changed:
                    con.execute("INSERT INTO cwe_change_history(cwe_id, run_id, field, old_value, new_value)"
                                " VALUES (?,?,?,?,?)", (cwe_id, run_id, f, existing[f], rec[f]))
                con.execute("UPDATE cwe_entries SET name=?, level=?, description=?, domain=?, domain_basis=?,"
                            " applicability=?, applicability_basis=?, last_source_id=?, last_run_id=? WHERE cwe_id=?",
                            (rec["name"], rec["level"], rec["description"], rec["domain"], rec["domain_basis"],
                             rec["applicability"], rec["applicability_basis"], source_id, run_id, cwe_id))
                counts["updated" if changed else "unchanged"] += 1

            # Curated detector mappings: only for CWEs present in this catalogue.
            con.execute("DELETE FROM cwe_detector_mappings")
            for cwe_id, cur_map in CURATED_DETECTORS.items():
                if con.execute("SELECT 1 FROM cwe_entries WHERE cwe_id=?", (cwe_id,)).fetchone() is None:
                    issues.append((None, cwe_id, "CURATED_CWE_ABSENT", "error",
                                   "curated mapping skipped: CWE is not in this catalogue"))
                    continue
                con.execute("INSERT INTO cwe_detector_mappings VALUES (?,?,?,?,?)",
                            (cwe_id, cur_map["detector"], cur_map["strength"], cur_map["applicability"],
                             cur_map["rationale"]))

        absent = con.execute("SELECT COUNT(*) FROM cwe_entries WHERE last_run_id<>?", (run_id,)).fetchone()[0]
        total_rows = len(rows)
        status = "COMPLETE" if not counts["rejected"] else "PARTIAL"
        if counts["rejected"] == total_rows:
            status = "FAILED"
        if absent:
            issues.append((None, None, "ABSENT_FROM_SOURCE", "warning",
                           f"{absent} stored entries were not in this file; kept, not deleted"))
            counts["warnings"] += 1
        return _finish(con, run_id, status, total_rows, counts, issues, version, origin, sha, file_name)
    finally:
        con.close()


def _has_edge_space(value: str) -> bool:
    return value != value.strip()


def _finish(con, run_id, status, total_rows, counts, issues, version, origin, sha, file_name):
    with con:
        for row_no, cwe_id, code, severity, detail in issues:
            con.execute("INSERT INTO cwe_import_issues VALUES (?,?,?,?,?,?)",
                        (run_id, row_no, cwe_id, severity, code, detail))
        con.execute("UPDATE cwe_import_runs SET status=?, total_rows=?, inserted=?, updated=?, unchanged=?,"
                    " rejected=?, warnings=? WHERE run_id=?",
                    (status, total_rows, counts["inserted"], counts["updated"], counts["unchanged"],
                     counts["rejected"], counts["warnings"], run_id))
    return {"run_id": run_id, "status": status, "total_rows": total_rows, "source_version": version,
            "version_origin": origin, "file_sha256": sha, "file_name": file_name, **counts,
            "issues": [{"row": r, "cwe_id": c, "code": k, "severity": s, "detail": d} for r, c, k, s, d in issues]}


def add_relationship(con: sqlite3.Connection, parent: str, child: str, nature: str, source_id: int) -> None:
    """Add a parent->child edge. Rejects unknown IDs, self-loops, and any edge that would create a cycle."""
    for cid in (parent, child):
        if con.execute("SELECT 1 FROM cwe_entries WHERE cwe_id=?", (cid,)).fetchone() is None:
            raise ValueError(f"{cid} is not in the catalogue")
    if parent == child:
        raise ValueError("a CWE cannot be its own parent")
    # Cycle check: is parent reachable from child by following existing child edges?
    stack, seen = [child], set()
    while stack:
        node = stack.pop()
        if node == parent:
            raise ValueError(f"edge {parent}->{child} would create a cycle")
        if node in seen:
            continue
        seen.add(node)
        stack.extend(r[0] for r in con.execute("SELECT child_cwe_id FROM cwe_relationships WHERE parent_cwe_id=?", (node,)))
    con.execute("INSERT INTO cwe_relationships VALUES (?,?,?,?)", (parent, child, nature, source_id))


def main(argv: List[str]) -> int:
    if len(argv) != 3:
        print("usage: python -m vulnforge.intel.cwe_import <catalogue.csv> <intel.db>", file=sys.stderr)
        return 2
    report = import_cwe_csv(argv[2], argv[1])
    print({k: v for k, v in report.items() if k != "issues"})
    for issue in report["issues"][:50]:
        print(issue)
    return 0 if report["status"] in ("COMPLETE", "PARTIAL") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
