"""Batch 1: five-state lifecycle, promotion rules, legacy mapping, and finding fingerprints."""
from __future__ import annotations

import pytest

from vulnforge.core.lifecycle import (
    LifecycleState as S, PromotionError, PromotionEvidence as E,
    cap_passive, check_promotion, legacy_for_state, state_for_legacy,
)
from vulnforge.core.identity import finding_fingerprint, normalize_endpoint, split_duplicates
from vulnforge.core.models import EvidenceItem, Finding


# --- legacy mapping ------------------------------------------------------

@pytest.mark.parametrize("legacy,expected", [
    ("CANDIDATE", S.CANDIDATE), ("REPRODUCED", S.LIKELY), ("VERIFIED", S.VERIFIED),
    ("KILLED", S.NOT_REPRODUCIBLE), ("OBSERVED", S.OBSERVATION), ("unknown-value", S.CANDIDATE),
    ("", S.CANDIDATE),
])
def test_legacy_status_maps_to_lifecycle_state(legacy, expected):
    assert state_for_legacy(legacy) is expected


def test_round_trip_for_storage_values():
    assert legacy_for_state(S.LIKELY) == "REPRODUCED"
    assert legacy_for_state(S.NOT_REPRODUCIBLE) == "KILLED"
    assert legacy_for_state(S.OBSERVATION) == "CANDIDATE"  # storage has no observation value


def test_passive_cap_never_exceeds_candidate():
    assert cap_passive(S.VERIFIED) is S.CANDIDATE
    assert cap_passive(S.LIKELY) is S.CANDIDATE
    assert cap_passive(S.OBSERVATION) is S.OBSERVATION
    assert cap_passive(S.CANDIDATE) is S.CANDIDATE


# --- promotion rules -----------------------------------------------------

def test_observation_to_candidate_needs_one_indicator():
    with pytest.raises(PromotionError):
        check_promotion(S.OBSERVATION, S.CANDIDATE, E(independent_indicators=0))
    check_promotion(S.OBSERVATION, S.CANDIDATE, E(independent_indicators=1))


def test_candidate_to_likely_needs_two_independent_indicators():
    with pytest.raises(PromotionError, match="two independent"):
        check_promotion(S.CANDIDATE, S.LIKELY, E(independent_indicators=1))
    check_promotion(S.CANDIDATE, S.LIKELY, E(independent_indicators=2))


def test_verified_requires_method_evidence_and_passing_negative_control():
    good = E(independent_indicators=2, verification_attempted=True, verification_method="bola-two-identity",
             evidence_count=3, negative_control_passed=True)
    check_promotion(S.LIKELY, S.VERIFIED, good)
    for field, value, fragment in [
        ("verification_method", "", "method"),
        ("evidence_count", 0, "evidence"),
        ("negative_control_passed", False, "negative control"),
    ]:
        kwargs = dict(good.__dict__)
        kwargs[field] = value
        with pytest.raises(PromotionError, match=fragment):
            check_promotion(S.LIKELY, S.VERIFIED, E(**kwargs))


def test_passive_observation_cannot_jump_to_verified():
    evidence = E(independent_indicators=5, verification_method="", evidence_count=5, negative_control_passed=True)
    with pytest.raises(PromotionError):
        check_promotion(S.CANDIDATE, S.VERIFIED, evidence)
    with pytest.raises(PromotionError):
        check_promotion(S.OBSERVATION, S.VERIFIED, evidence)


def test_not_reproducible_requires_recorded_failed_attempt():
    with pytest.raises(PromotionError):
        check_promotion(S.CANDIDATE, S.NOT_REPRODUCIBLE, E())
    check_promotion(S.CANDIDATE, S.NOT_REPRODUCIBLE, E(verification_attempted=True))


def test_not_reproducible_must_return_through_candidate():
    with pytest.raises(PromotionError):
        check_promotion(S.NOT_REPRODUCIBLE, S.LIKELY, E(independent_indicators=2))
    check_promotion(S.NOT_REPRODUCIBLE, S.CANDIDATE, E(independent_indicators=1))


@pytest.mark.parametrize("current,target", [
    (S.VERIFIED, S.LIKELY), (S.LIKELY, S.CANDIDATE), (S.CANDIDATE, S.OBSERVATION),
])
def test_downgrades_are_always_allowed(current, target):
    check_promotion(current, target, E())


# --- fingerprints --------------------------------------------------------

def _finding(**overrides) -> Finding:
    base = dict(title="Security header not set: X-Frame-Options", category="Security Misconfiguration",
                severity="low", description="d", endpoint="https://app.test/page",
                method="GET", source_plugin="vf2-passive-security-headers",
                evidence=[EvidenceItem(description="X-Frame-Options absent on 2/2 HTML pages")])
    base.update(overrides)
    return Finding(**base)


def test_fingerprint_ignores_run_specific_fields():
    a = _finding()
    b = _finding(description="different text", confidence=0.1, created_at=0.0)
    assert finding_fingerprint(a) == finding_fingerprint(b)


def test_fingerprint_separates_distinct_urls_and_parameters():
    assert finding_fingerprint(_finding()) != finding_fingerprint(_finding(endpoint="https://app.test/other"))
    assert finding_fingerprint(_finding(endpoint="https://a.test/p?id=1")) != finding_fingerprint(_finding(endpoint="https://a.test/p?id=2"))
    assert finding_fingerprint(_finding(parameter="id")) != finding_fingerprint(_finding(parameter="q"))
    assert finding_fingerprint(_finding(method="GET")) != finding_fingerprint(_finding(method="POST"))


def test_fingerprint_is_stable_length_and_hex():
    fp = finding_fingerprint(_finding())
    assert len(fp) == 24 and int(fp, 16) >= 0


def test_normalize_endpoint_is_case_and_fragment_insensitive():
    assert normalize_endpoint("HTTPS://App.Test/Path?x=1#frag") == "app.test/Path?x=1"
    assert normalize_endpoint("") == ""


def test_split_duplicates_uses_known_fingerprints_and_first_wins():
    one, two = _finding(), _finding(description="second copy")
    unique, dupes = split_duplicates([one, two])
    assert len(unique) == 1 and dupes == [two]
    assert unique[0].fingerprint == finding_fingerprint(one)
    unique2, dupes2 = split_duplicates([_finding()], known=[finding_fingerprint(one)])
    assert unique2 == [] and len(dupes2) == 1
