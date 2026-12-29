"""Knowledge graph provenance tests: unverified claims cannot become findings."""
import pytest

from vulnforge.campaign.knowledge import GraphError, KnowledgeGraph


def _graph():
    return KnowledgeGraph("eng-kg-1")


def test_verified_chain_produces_finding_with_provenance():
    g = _graph()
    obs = g.add_observation("GET /api/item returns stack trace", "recon", sources=[], confidence=0.3)
    hyp = g.add_hypothesis("error leak exposes internals", "web-spec", based_on=[obs.node_id])
    ev = g.add_evidence("ev/item-trace.json", "web-spec", attached_to=hyp.node_id)
    ver = g.verify(hyp.node_id, verifier="verifier", reproduced=True, evidence_ids=[ev.node_id])
    finding = g.promote_to_finding(ver.node_id, "Verbose error exposes internals", actor="reporter")
    assert finding.kind == "finding" and finding.sources == [ver.node_id]
    assert (hyp.node_id, finding.node_id, "promoted_to") in g.edges
    assert [n.node_id for n in g.findings()] == [finding.node_id]


def test_observation_cannot_become_finding_directly():
    """Unverified observations never become confirmed vulnerabilities automatically."""
    g = _graph()
    obs = g.add_observation("odd header", "recon", sources=[])
    with pytest.raises(GraphError, match="expected verification"):
        g.promote_to_finding(obs.node_id, "fake finding", actor="reporter")


def test_hypothesis_cannot_become_finding_without_verification():
    g = _graph()
    obs = g.add_observation("parameter reflected", "recon", sources=[])
    g.add_hypothesis("reflected XSS", "web-spec", based_on=[obs.node_id])
    assert g.findings() == []


def test_hypothesis_author_cannot_verify_own_hypothesis():
    g = _graph()
    obs = g.add_observation("x", "recon", sources=[])
    hyp = g.add_hypothesis("h", "web-spec", based_on=[obs.node_id])
    ev = g.add_evidence("ev", "web-spec", attached_to=hyp.node_id)
    with pytest.raises(GraphError, match="author cannot verify"):
        g.verify(hyp.node_id, verifier="web-spec", reproduced=True, evidence_ids=[ev.node_id])


def test_verification_requires_evidence():
    g = _graph()
    obs = g.add_observation("x", "recon", sources=[])
    hyp = g.add_hypothesis("h", "web-spec", based_on=[obs.node_id])
    with pytest.raises(GraphError, match="needs evidence"):
        g.verify(hyp.node_id, verifier="verifier", reproduced=True, evidence_ids=[])


def test_failed_reproduction_refutes_and_blocks_finding():
    g = _graph()
    obs = g.add_observation("x", "recon", sources=[])
    hyp = g.add_hypothesis("h", "web-spec", based_on=[obs.node_id])
    ev = g.add_evidence("ev", "web-spec", attached_to=hyp.node_id)
    ver = g.verify(hyp.node_id, verifier="verifier", reproduced=False, evidence_ids=[ev.node_id])
    with pytest.raises(GraphError, match="only a reproduced"):
        g.promote_to_finding(ver.node_id, "f", actor="reporter")
    assert g.nodes[hyp.node_id].refuted


def test_hypothesis_author_cannot_promote_to_finding():
    g = _graph()
    obs = g.add_observation("x", "recon", sources=[])
    hyp = g.add_hypothesis("h", "web-spec", based_on=[obs.node_id])
    ev = g.add_evidence("ev", "web-spec", attached_to=hyp.node_id)
    ver = g.verify(hyp.node_id, verifier="verifier", reproduced=True, evidence_ids=[ev.node_id])
    with pytest.raises(GraphError, match="cannot promote"):
        g.promote_to_finding(ver.node_id, "f", actor="web-spec")


def test_hypothesis_needs_an_observation():
    with pytest.raises(GraphError, match="at least one observation"):
        _graph().add_hypothesis("h", "web-spec", based_on=[])


def test_sources_from_another_engagement_are_refused():
    """Per-engagement isolation for the graph."""
    other = KnowledgeGraph("eng-other")
    foreign = other.add_observation("x", "recon", sources=[])
    g = _graph()
    with pytest.raises(GraphError, match="not in this engagement"):
        g.add_hypothesis("h", "web-spec", based_on=[foreign.node_id])


def test_confidence_out_of_range_is_refused():
    with pytest.raises(GraphError, match="confidence"):
        _graph().add_observation("x", "recon", sources=[], confidence=1.5)


def test_unknown_kind_is_refused():
    with pytest.raises(GraphError, match="unknown node kind"):
        _graph()._add("secret_credential", "x", "recon")
