"""Intelligence database schema with explicit, versioned migrations (PRAGMA user_version)."""
import sqlite3
from typing import List

INTEL_SCHEMA_VERSION = 1

_MIGRATIONS: List[str] = [
    # v1: CWE catalogue, import audit trail, relationships, curated detector mappings
    """
    CREATE TABLE IF NOT EXISTS intel_sources (
        source_id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_name TEXT NOT NULL,
        source_version TEXT NOT NULL,
        version_origin TEXT NOT NULL,
        file_name TEXT NOT NULL,
        file_sha256 TEXT NOT NULL,
        UNIQUE(source_name, file_sha256)
    );
    CREATE TABLE IF NOT EXISTS cwe_import_runs (
        run_id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_id INTEGER NOT NULL REFERENCES intel_sources(source_id),
        imported_at TEXT NOT NULL,
        status TEXT NOT NULL,
        total_rows INTEGER NOT NULL,
        inserted INTEGER NOT NULL,
        updated INTEGER NOT NULL,
        unchanged INTEGER NOT NULL,
        rejected INTEGER NOT NULL,
        warnings INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS cwe_import_issues (
        run_id INTEGER NOT NULL REFERENCES cwe_import_runs(run_id),
        row_number INTEGER,
        cwe_id TEXT,
        severity TEXT NOT NULL,
        issue_code TEXT NOT NULL,
        detail TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS cwe_entries (
        cwe_id TEXT PRIMARY KEY,
        cwe_number INTEGER NOT NULL UNIQUE,
        name TEXT NOT NULL,
        level TEXT NOT NULL,
        description TEXT NOT NULL,
        domain TEXT NOT NULL,
        domain_basis TEXT NOT NULL,
        applicability TEXT NOT NULL,
        applicability_basis TEXT NOT NULL,
        first_source_id INTEGER NOT NULL REFERENCES intel_sources(source_id),
        last_source_id INTEGER NOT NULL REFERENCES intel_sources(source_id),
        last_run_id INTEGER NOT NULL REFERENCES cwe_import_runs(run_id)
    );
    CREATE TABLE IF NOT EXISTS cwe_change_history (
        change_id INTEGER PRIMARY KEY AUTOINCREMENT,
        cwe_id TEXT NOT NULL,
        run_id INTEGER NOT NULL REFERENCES cwe_import_runs(run_id),
        field TEXT NOT NULL,
        old_value TEXT,
        new_value TEXT
    );
    CREATE TABLE IF NOT EXISTS cwe_relationships (
        parent_cwe_id TEXT NOT NULL REFERENCES cwe_entries(cwe_id),
        child_cwe_id TEXT NOT NULL REFERENCES cwe_entries(cwe_id),
        nature TEXT NOT NULL,
        source_id INTEGER NOT NULL REFERENCES intel_sources(source_id),
        PRIMARY KEY (parent_cwe_id, child_cwe_id, nature),
        CHECK (parent_cwe_id <> child_cwe_id)
    );
    CREATE TABLE IF NOT EXISTS cwe_detector_mappings (
        cwe_id TEXT NOT NULL REFERENCES cwe_entries(cwe_id),
        detector_class_id TEXT NOT NULL,
        mapping_strength TEXT NOT NULL,
        applicability TEXT NOT NULL,
        rationale TEXT NOT NULL,
        PRIMARY KEY (cwe_id, detector_class_id)
    );
    CREATE INDEX IF NOT EXISTS idx_cwe_domain ON cwe_entries(domain);
    CREATE INDEX IF NOT EXISTS idx_cwe_level ON cwe_entries(level);
    """,
]


def migrate(con: sqlite3.Connection) -> int:
    version = int(con.execute("PRAGMA user_version").fetchone()[0])
    if version > INTEL_SCHEMA_VERSION:
        raise RuntimeError(f"Intelligence database schema {version} is newer than this build ({INTEL_SCHEMA_VERSION}).")
    for target in range(version, INTEL_SCHEMA_VERSION):
        con.executescript(_MIGRATIONS[target])
        con.execute(f"PRAGMA user_version={target + 1}")
    con.commit()
    return INTEL_SCHEMA_VERSION


def connect(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    migrate(con)
    return con
