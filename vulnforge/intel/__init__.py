"""Vulnerability intelligence (CWE catalogue first). Kept separate from scan results.

Intelligence lives in its own SQLite file (VULNFORGE_INTEL_DB_PATH, default vulnforge_intel.db) with its own
schema version. Assessment results stay in the scan store. Nothing here marks a target vulnerable.
"""
