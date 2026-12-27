"""Context-aware family selection. Returns selected families and a reason for every family not selected."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .corpus import EXECUTABLE_FAMILIES, FAMILIES, is_numeric_sample

_ID_LIKE = frozenset({"id", "num", "number", "qty", "quantity", "amount", "page", "count", "item_id", "userid"})


@dataclass
class EndpointContext:
    url: str
    method: str                 # GET, POST, ...
    parameter: str
    location: str              # "query" | "json" | "form"
    sample_value: Optional[str] = None
    response_content_type: str = ""


@dataclass
class Selection:
    selected: List[str] = field(default_factory=list)
    skipped: Dict[str, str] = field(default_factory=dict)


def select_families(ctx: EndpointContext) -> Selection:
    sel = Selection()
    for family in sorted(FAMILIES):
        if family not in EXECUTABLE_FAMILIES:
            sel.skipped[family] = "no executable decision logic"
            continue
        if family == "reflected-markup":
            if ctx.method.upper() != "GET" or ctx.location != "query":
                sel.skipped[family] = "reflection probe needs a GET query parameter"
            elif "text/html" not in ctx.response_content_type.lower():
                sel.skipped[family] = "endpoint did not return text/html; no HTML context to reflect into"
            else:
                sel.selected.append(family)
        elif family == "json-type-confusion":
            if ctx.location != "json":
                sel.skipped[family] = "parameter is not a JSON body field"
            elif not (is_numeric_sample(ctx.sample_value) or ctx.parameter.lower() in _ID_LIKE):
                sel.skipped[family] = "parameter is not numeric or identifier-like"
            else:
                sel.selected.append(family)
    return sel
