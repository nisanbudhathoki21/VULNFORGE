"""Provenance-aware campaign knowledge graph.

Node kinds and the only promotion path between them:

    observation  -> hypothesis   (a specialist proposes an explanation)
    hypothesis   -> finding      (ONLY through a verification node by another actor)
    any          -> evidence     (evidence is attached, never promoted)

Every node records its creator, engagement, creation time and source links.
A finding cannot be created from an observation or hypothesis directly, and a
verification cannot be made by the actor that created the hypothesis. Nodes from
another engagement cannot be linked into this graph.
"""
from __future__ import annotations

import itertools
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

KINDS = frozenset({"asset", "observation", "hypothesis", "verification", "finding", "evidence"})


class GraphError(ValueError):
    """Rejected graph operation."""


@dataclass
class Node:
    node_id: str
    kind: str
    label: str
    created_by: str
    created_at: float
    confidence: float = 0.0
    sources: List[str] = field(default_factory=list)
    refuted: bool = False


class KnowledgeGraph:
    def __init__(self, engagement_id: str):
        if not engagement_id:
            raise GraphError("engagement_id is required")
        self.engagement_id = engagement_id
        self.nodes: Dict[str, Node] = {}
        self.edges: List[tuple] = []
        self._ids = itertools.count(1)

    def _add(self, kind: str, label: str, actor: str, sources: Optional[List[str]] = None,
             confidence: float = 0.0) -> Node:
        if kind not in KINDS:
            raise GraphError(f"unknown node kind {kind!r}")
        if not label or not actor:
            raise GraphError("label and actor are required")
        if not 0.0 <= confidence <= 1.0:
            raise GraphError("confidence must be between 0 and 1")
        for s in sources or []:
            if s not in self.nodes:
                raise GraphError(f"source {s!r} is not in this engagement's graph")
        node = Node(f"{kind[:3]}-{next(self._ids):04d}", kind, label, actor, time.time(),
                    confidence, list(sources or []))
        self.nodes[node.node_id] = node
        return node

    # --------------------------------------------------------------- creation
    def add_asset(self, label: str, actor: str) -> Node:
        return self._add("asset", label, actor, confidence=1.0)

    def add_observation(self, label: str, actor: str, sources: List[str], confidence: float = 0.3) -> Node:
        return self._add("observation", label, actor, sources, confidence)

    def add_hypothesis(self, label: str, actor: str, based_on: List[str], confidence: float = 0.4) -> Node:
        if not based_on:
            raise GraphError("a hypothesis must be based on at least one observation")
        return self._add("hypothesis", label, actor, based_on, confidence)

    def add_evidence(self, label: str, actor: str, attached_to: str) -> Node:
        node = self._add("evidence", label, actor, [attached_to], confidence=1.0)
        self.edges.append((attached_to, node.node_id, "has_evidence"))
        return node

    def verify(self, hypothesis_id: str, *, verifier: str, reproduced: bool, evidence_ids: List[str]) -> Node:
        hyp = self._require(hypothesis_id, "hypothesis")
        if verifier == hyp.created_by:
            raise GraphError("the hypothesis author cannot verify it")
        if not evidence_ids:
            raise GraphError("a verification needs evidence")
        for e in evidence_ids:
            self._require(e, "evidence")
        node = self._add("verification", ("reproduced" if reproduced else "not reproduced"), verifier,
                         [hypothesis_id] + evidence_ids, confidence=1.0 if reproduced else 0.0)
        if not reproduced:
            hyp.refuted = True
        return node

    def promote_to_finding(self, verification_id: str, label: str, actor: str) -> Node:
        ver = self._require(verification_id, "verification")
        if ver.label != "reproduced":
            raise GraphError("only a reproduced verification can produce a finding")
        hyp_id = ver.sources[0]
        hyp = self._require(hyp_id, "hypothesis")
        if actor == hyp.created_by:
            raise GraphError("the hypothesis author cannot promote it to a finding")
        if hyp.refuted:
            raise GraphError("a refuted hypothesis cannot become a finding")
        node = self._add("finding", label, actor, [verification_id], confidence=1.0)
        self.edges.append((hyp_id, node.node_id, "promoted_to"))
        return node

    # ----------------------------------------------------------------- queries
    def findings(self) -> List[Node]:
        return [n for n in self.nodes.values() if n.kind == "finding"]

    def _require(self, node_id: str, kind: str) -> Node:
        node = self.nodes.get(node_id)
        if node is None:
            raise GraphError(f"unknown node {node_id!r} in engagement {self.engagement_id}")
        if node.kind != kind:
            raise GraphError(f"{node_id!r} is a {node.kind}, expected {kind}")
        return node
