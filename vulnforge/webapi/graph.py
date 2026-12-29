"""Investigation relationship graph shared by the Web/API investigators.

Each edge records why one route was investigated from another (for example
same parameter name, a shared rendering sink, or a shared helper). Duplicate edges
are dropped so repeated discovery does not inflate the graph.
"""
from __future__ import annotations

from typing import Any, Dict, List


class InvestigationGraph:
    def __init__(self) -> None:
        self.edges: List[Dict[str, Any]] = []
        self._keys: set = set()

    def add(self, rel: Dict[str, Any]) -> bool:
        key = tuple(sorted((k, str(v)) for k, v in rel.items() if k != "finding"))
        if key in self._keys:
            return False
        self._keys.add(key)
        self.edges.append(rel)
        return True
