"""Batch 2: honest implementation statuses, the complete roadmap, and truthful matrix labels."""
from __future__ import annotations

from collections import Counter
from types import SimpleNamespace

from vulnforge.core.outcomes import class_result_status
from vulnforge.engine.coverage_roadmap import ROADMAP, validate_roadmap
from vulnforge.engine.vulnerability_registry import (
    IMPLEMENTATION_STATUSES, SUPPORTED_STATUSES, VULNERABILITY_CLASSES, build_vulnerability_matrix,
    roadmap_status_for,
)

CORE_IDS = {
    "authentication_bypass", "authorization_bypass", "privilege_escalation", "bola", "bfla", "account_takeover",
    "ssrf", "command_injection", "critical_business_logic", "cross_tenant_access", "critical_file_access",
    "deserialization", "critical_upload_execution", "api_authorization", "sqli", "nosqli", "xss", "path_traversal",
    "file_upload", "xxe", "template_injection", "csrf", "cors", "jwt_oauth", "websocket_authorization",
    "mass_assignment", "sensitive_data_exposure", "race_condition", "open_redirect", "dom_xss", "cookie_session",
    "rate_limit", "api_inconsistency", "method_inconsistency", "information_disclosure", "debug_exposure",
    "error_disclosure", "security_headers", "configuration", "websocket_sse", "version_disclosure",
    "technology_disclosure", "metadata_disclosure", "minor_cookie", "minor_header", "public_documentation",
    "non_sensitive_configuration",
    # Promoted from the manual roadmap in the JSON type-confusion stage. This is the existing input-validation
    # class; JSON type confusion is its methodology, not a new class.
    "improper_input_validation",
}


def test_core_registry_has_exactly_the_47_original_classes_plus_input_validation():
    core = {k for k, v in VULNERABILITY_CLASSES.items() if v["registry_source"] == "core"}
    assert core == CORE_IDS and len(core) == 48


def test_every_class_has_a_recognized_implementation_status():
    for class_id, row in VULNERABILITY_CLASSES.items():
        assert row["implementation_status"] in IMPLEMENTATION_STATUSES, class_id


def test_supported_flag_is_derived_from_status_only():
    for class_id, row in VULNERABILITY_CLASSES.items():
        assert row["supported"] == (row["implementation_status"] in SUPPORTED_STATUSES), class_id


def test_no_blanket_support_remains():
    counts = Counter(row["implementation_status"] for row in VULNERABILITY_CLASSES.values())
    # bola, cors, open_redirect, sqli, xss (LIKELY-only), path_traversal, configuration (signature-verified),
    # authentication_bypass (identity-override probe, Batch 5), and improper_input_validation (JSON type-confusion
    # methodology: POTENTIAL/REPRODUCIBLE only, never confirmable)
    assert counts["PARTIALLY_IMPLEMENTED"] == 9
    assert counts["MANUAL_VERIFICATION_REQUIRED"] >= 15  # name/path heuristics only
    assert not any(v["supported"] for k, v in VULNERABILITY_CLASSES.items()
                   if v["implementation_status"] == "MANUAL_VERIFICATION_REQUIRED")


def test_no_planned_or_not_implemented_class_is_supported_or_confirmable():
    for class_id, row in VULNERABILITY_CLASSES.items():
        if row["implementation_status"] in {"PLANNED", "NOT_IMPLEMENTED", "MANUAL_VERIFICATION_REQUIRED"}:
            assert row["supported"] is False, class_id
            assert row["can_confirm"] is False, class_id


def test_confirmable_classes_are_exactly_the_signature_verified_set():
    confirmable = {k for k, v in VULNERABILITY_CLASSES.items() if v["can_confirm"]}
    # Batch 4 completion: path_traversal (passwd signature with control) and configuration (exact /.git/HEAD
    # signature with control) can reach VERIFIED. Other classes remain non-confirmable.
    # Batch 5 adds authentication_bypass (rendered-principal marker with a nonexistent-principal control).
    assert confirmable == {"bola", "open_redirect", "path_traversal", "configuration", "authentication_bypass"}


def test_roadmap_is_well_formed_and_maps_to_known_classes():
    assert validate_roadmap(set(VULNERABILITY_CLASSES)) == []
    assert len(ROADMAP) >= 120


def test_roadmap_items_appear_once_and_unmapped_items_are_registry_rows():
    ids = [item.item_id for item in ROADMAP]
    assert len(ids) == len(set(ids))
    for item in ROADMAP:
        if not item.mapped_to:
            assert VULNERABILITY_CLASSES[item.item_id]["registry_source"] == "roadmap"
            assert VULNERABILITY_CLASSES[item.item_id]["supported"] is False


def test_roadmap_status_follows_mapping():
    assert roadmap_status_for("idor") == VULNERABILITY_CLASSES["bola"]["implementation_status"] == "PARTIALLY_IMPLEMENTED"
    assert roadmap_status_for("blind_ssrf") == "NOT_IMPLEMENTED"
    # Batch 4: reflected_xss is mapped to the xss class, so it inherits xss status (partial, LIKELY-only).
    assert roadmap_status_for("reflected_xss") == VULNERABILITY_CLASSES["xss"]["implementation_status"] == "PARTIALLY_IMPLEMENTED"


def test_prompt_families_are_all_represented():
    families = {item.family for item in ROADMAP}
    assert families >= {"injection", "access_control", "client_side", "server_side", "authentication",
                        "cryptography", "business_logic", "api", "information_disclosure"}


def test_matrix_rows_carry_implementation_status_and_honest_labels():
    ctx = SimpleNamespace(
        test_plan=[], tests=[], hypotheses=[], findings=[], pages=[], endpoints={}, parameters={},
        technologies={}, requester=SimpleNamespace(exchanges=[]), intelligence={}, js_findings=[],
        api_inventory=[], api_documents=[],
        config=SimpleNamespace(auth_data={}, active_requested=False, profile_name="standard"),
    )
    rows = {row["class_id"]: row for row in build_vulnerability_matrix(ctx, "full")}
    assert all("implementation_status" in row for row in rows.values())
    assert rows["ssrf"]["supported"] is False and rows["ssrf"]["status"] == "MANUAL_VERIFICATION_REQUIRED"
    assert "reflected_xss" not in rows                       # mapped to xss; no separate row
    # This context is passive (active not requested), so the active reflection check is honestly SKIPPED.
    assert rows["xss"]["status"] == "SKIPPED" and rows["xss"]["can_confirm"] is False
    assert rows["blind_ssrf"]["status"] == "NOT_IMPLEMENTED"
    # Nothing passive may claim a confirmed or killed outcome.
    for row in rows.values():
        assert row["status"] not in {"CONFIRMED", "TESTED_CLEAN"} or row["class_id"] in {"bola", "open_redirect"}


def test_passive_no_indicator_is_not_reported_as_killed():
    assert class_result_status({"supported": True, "status": "PASSIVE_NO_INDICATOR", "verified": 0}) == "UNCONFIRMED"
    assert class_result_status({"supported": True, "status": "KILLED", "verified": 0}) == "KILLED"
    assert class_result_status({"supported": False, "status": "PLANNED"}) == "UNSUPPORTED"


def test_committed_coverage_matrix_matches_registry():
    from pathlib import Path
    from vulnforge.engine.coverage_roadmap import render_coverage_markdown
    path = Path(__file__).resolve().parents[2] / "docs" / "COVERAGE_MATRIX.md"
    assert path.read_text(encoding="utf-8") == render_coverage_markdown(), \
        "docs/COVERAGE_MATRIX.md is stale; regenerate with render_coverage_markdown()"
