"""CWE catalogue import: all 840 real entries, exact preservation, validation, audit trail, relationships, mappings."""
import csv
import sqlite3
from pathlib import Path

import pytest

from vulnforge.engine.vulnerability_registry import VULNERABILITY_CLASSES
from vulnforge.intel import cwe_import as CI
from vulnforge.intel.classify import APPLICABILITY, CURATED_DETECTORS, DOMAINS, classify_domain
from vulnforge.intel.schema import INTEL_SCHEMA_VERSION, connect

DATA = Path(__file__).resolve().parents[1] / "intel" / "data" / "cwe_software_weaknesses_v4.15.csv"
HEADER = ["CWE ID", "Name", "Level", "Description"]


def _source_rows():
    with open(DATA, encoding="utf-8-sig", newline="") as fh:
        reader = csv.reader(fh)
        next(reader)
        return [r for r in reader]


def _write(path, rows, header=HEADER):
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)
    return str(path)


@pytest.fixture(scope="module")
def full_db(tmp_path_factory):
    db = str(tmp_path_factory.mktemp("intel") / "intel.db")
    report = CI.import_cwe_csv(db, str(DATA))
    return db, report


def test_real_file_imports_all_840_entries_without_loss(full_db):
    db, report = full_db
    rows = _source_rows()
    assert len(rows) == 840
    assert report["status"] == "COMPLETE"
    assert report["total_rows"] == 840
    assert report["inserted"] == 840 and report["rejected"] == 0
    con = sqlite3.connect(db)
    assert con.execute("SELECT COUNT(*) FROM cwe_entries").fetchone()[0] == 840


def test_every_entry_preserves_id_name_level_and_description_exactly(full_db):
    db, _ = full_db
    con = sqlite3.connect(db)
    stored = {r[0]: (r[1], r[2], r[3]) for r in con.execute("SELECT cwe_id, name, level, description FROM cwe_entries")}
    for cwe_id, name, level, description in _source_rows():
        assert stored[cwe_id] == (name, level, description), cwe_id   # exact, including edge whitespace


def test_source_version_and_hash_are_recorded_with_origin(full_db):
    db, report = full_db
    con = sqlite3.connect(db)
    version, origin, sha = con.execute("SELECT source_version, version_origin, file_sha256 FROM intel_sources").fetchone()
    assert (version, origin) == ("4.15", "file-name")
    assert sha == report["file_sha256"]


def test_levels_include_pillar_and_compound_and_all_three_requested_levels(full_db):
    db, _ = full_db
    con = sqlite3.connect(db)
    levels = dict(con.execute("SELECT level, COUNT(*) FROM cwe_entries GROUP BY level").fetchall())
    assert levels == {"Base": 429, "Variant": 290, "Class": 104, "Pillar": 10, "Compound": 7}


def test_reimporting_the_same_file_is_idempotent(full_db):
    db, _ = full_db
    again = CI.import_cwe_csv(db, str(DATA))
    assert (again["inserted"], again["updated"], again["unchanged"]) == (0, 0, 840)
    con = sqlite3.connect(db)
    assert con.execute("SELECT COUNT(*) FROM cwe_entries").fetchone()[0] == 840
    assert con.execute("SELECT COUNT(*) FROM cwe_change_history").fetchone()[0] == 0


def test_classification_and_applicability_are_complete_and_constrained(full_db):
    db, _ = full_db
    con = sqlite3.connect(db)
    domains = {r[0] for r in con.execute("SELECT domain FROM cwe_entries")}
    apps = {r[0] for r in con.execute("SELECT applicability FROM cwe_entries")}
    assert domains <= set(DOMAINS) and apps <= set(APPLICABILITY)
    # Non-curated entries carry the placeholder, never a detection claim.
    bad = con.execute("SELECT COUNT(*) FROM cwe_entries WHERE applicability_basis='unreviewed-default' "
                      "AND applicability<>'MANUAL_REVIEW'").fetchone()[0]
    assert bad == 0
    curated = con.execute("SELECT COUNT(*) FROM cwe_entries WHERE applicability_basis LIKE 'curated:%'").fetchone()[0]
    assert curated == len(CURATED_DETECTORS) == 38


def test_curated_mappings_reference_real_cwes_and_real_detectors(full_db):
    db, _ = full_db
    con = sqlite3.connect(db)
    mapped = con.execute("SELECT cwe_id, detector_class_id, mapping_strength FROM cwe_detector_mappings").fetchall()
    assert len(mapped) == 38
    names = {r[0] for r in _source_rows()}
    for cwe_id, detector, strength in mapped:
        assert cwe_id in names, f"{cwe_id} is not in the catalogue"
        assert detector in VULNERABILITY_CLASSES, f"{detector} is not a registry class"
        assert strength in ("DIRECT", "PARTIAL")
    # Intentional: CWE-16 and CWE-319 are not in v4.15 and must not be mapped.
    assert not {"CWE-16", "CWE-319"} & names
    assert "CWE-16" not in {m[0] for m in mapped}


def test_classification_rules_on_known_entries():
    assert classify_domain("UNIX Symbolic Link (Symlink) Following", "")[0] == "Operating system security"
    assert classify_domain("Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection')", "")[0] == "Injection"
    assert classify_domain("Use of Hard-coded Credentials", "")[0] == "Authentication and authorization"
    assert classify_domain("Unchecked Error Condition", "")[1] == "rule:fallback"


def test_invalid_rows_are_recorded_not_silently_dropped(tmp_path):
    db = str(tmp_path / "i.db")
    bad = _write(tmp_path / "bad.csv", [
        ["CWE-1", "Good entry", "Base", "A fine description."],
        ["CWE-2", "", "Base", "Missing name."],
        ["CWE-3", "Bad level", "Quasi", "Invalid level."],
        ["CWE-4", "No description", "Base", "   "],
        ["CWE-05", "Leading zero", "Base", "Invalid id."],
        ["CWE-6", "Only three", "Base"],
        ["CWE-7", "Control\x01char", "Base", "Control character."],
    ])
    report = CI.import_cwe_csv(db, bad)
    codes = {i["code"] for i in report["issues"] if i["severity"] == "error"}
    assert {"MISSING_NAME", "INVALID_LEVEL", "MISSING_DESCRIPTION", "INVALID_ID", "FIELD_COUNT",
            "CONTROL_CHARACTER"} <= codes
    assert report["inserted"] == 1 and report["rejected"] == 6
    assert report["status"] == "PARTIAL"
    assert report["inserted"] + report["rejected"] == report["total_rows"]   # every row accounted for
    con = sqlite3.connect(db)
    assert [r[0] for r in con.execute("SELECT cwe_id FROM cwe_entries")] == ["CWE-1"]


def test_wrong_header_rejects_whole_file_and_writes_nothing(tmp_path):
    db = str(tmp_path / "h.db")
    path = _write(tmp_path / "h.csv", [["CWE-1", "x", "Base", "y"]], header=["ID", "Name", "Level", "Desc"])
    report = CI.import_cwe_csv(db, path)
    assert report["status"] == "REJECTED_FILE"
    assert sqlite3.connect(db).execute("SELECT COUNT(*) FROM cwe_entries").fetchone()[0] == 0


def test_identical_duplicate_is_kept_once_with_warning_and_conflict_is_rejected(tmp_path):
    db = str(tmp_path / "d.db")
    path = _write(tmp_path / "d.csv", [
        ["CWE-10", "Same", "Base", "Same text."],
        ["CWE-10", "Same", "Base", "Same text."],
        ["CWE-11", "First", "Base", "One version."],
        ["CWE-11", "Second", "Base", "Other version."],
    ])
    report = CI.import_cwe_csv(db, path)
    codes = [i["code"] for i in report["issues"]]
    assert "DUPLICATE_IDENTICAL" in codes and "DUPLICATE_CONFLICT" in codes
    con = sqlite3.connect(db)
    assert [r[0] for r in con.execute("SELECT cwe_id FROM cwe_entries ORDER BY cwe_id")] == ["CWE-10"]
    assert report["rejected"] == 2


def test_changed_description_is_recorded_in_history_and_absent_entries_are_kept(tmp_path):
    db = str(tmp_path / "c.db")
    rows = _source_rows()
    first = _write(tmp_path / "v1.csv", rows)
    CI.import_cwe_csv(db, first)
    changed = [list(r) for r in rows]
    target_id = next(r[0] for r in rows if r[0] != "CWE-5")   # an entry that stays in the new file
    target = next(r for r in changed if r[0] == target_id)
    target[3] = "A revised description."
    subset = [r for r in changed if r[0] != "CWE-5"]          # CWE-5 is absent from the new file
    second = _write(tmp_path / "v2.csv", subset)
    report = CI.import_cwe_csv(db, second)
    assert report["updated"] == 1 and report["inserted"] == 0
    con = sqlite3.connect(db)
    hist = con.execute("SELECT cwe_id, field, old_value, new_value FROM cwe_change_history").fetchall()
    original = next(r for r in rows if r[0] == target_id)[3]
    assert hist == [(target_id, "description", original, "A revised description.")]
    assert con.execute("SELECT description FROM cwe_entries WHERE cwe_id=?", (target_id,)).fetchone()[0] == "A revised description."
    # CWE-5 was not in the new file: it must still be stored, and reported.
    assert con.execute("SELECT COUNT(*) FROM cwe_entries WHERE cwe_id='CWE-5'").fetchone()[0] == 1
    assert any(i["code"] == "ABSENT_FROM_SOURCE" for i in report["issues"])


def test_source_version_without_filename_version_is_not_invented(tmp_path):
    path = _write(tmp_path / "catalogue.csv", [["CWE-1", "x", "Base", "y"]])
    assert CI.source_version_from_name(path) == ("UNSPECIFIED", "not-stated")
    assert CI.source_version_from_name("cwe_software_weaknesses_v4.15 (1).csv") == ("4.15", "file-name")


def test_relationships_reject_unknown_self_and_cyclic_edges(full_db, tmp_path):
    db, _ = full_db
    con = connect(db)
    source_id = con.execute("SELECT source_id FROM intel_sources").fetchone()[0]
    with con:
        CI.add_relationship(con, "CWE-693", "CWE-1021", "ChildOf", source_id)
        CI.add_relationship(con, "CWE-1021", "CWE-1004", "ChildOf", source_id)
        with pytest.raises(ValueError, match="cycle"):
            CI.add_relationship(con, "CWE-1004", "CWE-693", "ChildOf", source_id)
        with pytest.raises(ValueError, match="own parent"):
            CI.add_relationship(con, "CWE-89", "CWE-89", "ChildOf", source_id)
        with pytest.raises(ValueError, match="not in the catalogue"):
            CI.add_relationship(con, "CWE-89", "CWE-99999999", "ChildOf", source_id)
    con.close()


def test_migration_is_versioned_and_refuses_newer_schema(tmp_path):
    db = str(tmp_path / "m.db")
    con = connect(db)
    assert con.execute("PRAGMA user_version").fetchone()[0] == INTEL_SCHEMA_VERSION == 1
    con.close()
    connect(db).close()   # reopening does not re-run migrations or fail
    raw = sqlite3.connect(db)
    raw.execute(f"PRAGMA user_version={INTEL_SCHEMA_VERSION + 1}")
    raw.commit()
    raw.close()
    with pytest.raises(RuntimeError, match="newer"):
        connect(db)
