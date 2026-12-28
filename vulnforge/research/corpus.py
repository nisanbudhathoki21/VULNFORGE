"""Payload families with provenance, safety metadata, deterministic variants, and expected observables.

Every payload is inert. The reflection family contains a unique canary and the markup token `<vf-probe>` with
quote characters. It never contains script. The type-confusion family sends only JSON scalar, array and object
values that are harmless to a correct parser.
"""
from __future__ import annotations

import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

PROVENANCE = "authored: VULNFORGE research engine (batch 11), no third-party payload text"
SAFETY_LOW = "LOW_READ_ONLY"


@dataclass(frozen=True)
class Transform:
    name: str
    apply: callable  # str -> str


def _pct(value: str) -> str:
    return urllib.parse.quote(value, safe="")


TRANSFORMS: Tuple[Transform, ...] = (
    Transform("identity", lambda v: v),
    Transform("percent-encoded", _pct),
    Transform("double-percent-encoded", lambda v: _pct(_pct(v))),
    Transform("uppercase-tag", lambda v: v.replace("<vf-probe>", "<VF-PROBE>")),
    # Fullwidth angle brackets: survive as text unless the server applies NFKC normalization before output.
    Transform("fullwidth-brackets", lambda v: v.replace("<", "\uff1c").replace(">", "\uff1e")),
)


def normalized(value: str) -> str:
    return unicodedata.normalize("NFKC", value)


@dataclass(frozen=True)
class Payload:
    payload_id: str
    family: str
    base_value: str
    purpose: str
    context: str
    expected_observable: str
    provenance: str = PROVENANCE
    safety: str = SAFETY_LOW
    requires_canary: bool = True
    # Encoding transforms are meaningful only for text placed in a URL or HTML. A JSON fragment is sent verbatim.
    transforms: Tuple[str, ...] = ("identity", "percent-encoded", "double-percent-encoded", "uppercase-tag",
                                   "fullwidth-brackets")


@dataclass(frozen=True)
class Variant:
    payload_id: str
    variant_id: str
    transform: str
    value: str


FAMILIES: Dict[str, List[Payload]] = {
    "reflected-markup": [
        Payload("RM-01", "reflected-markup", "<vf-probe>\"'",
                "Does an input echoed into an HTML body keep angle brackets unencoded?",
                "html-body",
                "Raw `<vf-probe>` appears in a text/html response next to the canary."),
    ],
    "json-type-confusion": [
        Payload("JT-01", "json-type-confusion", "[1]",
                "Does a numeric JSON field handle an array without a server error?", "json-number",
                "A correct service returns 4xx for an unexpected type; an unhandled exception returns 5xx.",
                transforms=("identity",)),
        Payload("JT-02", "json-type-confusion", "{\"n\":1}",
                "Does a numeric JSON field handle an object without a server error?", "json-number",
                "As JT-01.", transforms=("identity",)),
    ],
}

# Families whose decision logic is implemented in runner.py. Tests enforce that this set equals FAMILIES.
EXECUTABLE_FAMILIES = frozenset({"reflected-markup", "json-type-confusion"})

_VARIANT_CAP = 8


def generate_variants(payload: Payload) -> List[Variant]:
    """Deterministic variants. Duplicates by final value are removed, keeping the first transform that produced them."""
    seen = set()
    out: List[Variant] = []
    for t in TRANSFORMS:
        if t.name not in payload.transforms:
            continue
        value = t.apply(payload.base_value)
        if value in seen:
            continue
        seen.add(value)
        out.append(Variant(payload.payload_id, f"{payload.payload_id}/{t.name}", t.name, value))
        if len(out) >= _VARIANT_CAP:
            break
    return out


_NUMERIC = re.compile(r"^-?\d+$")


def is_numeric_sample(value: Optional[str]) -> bool:
    return bool(value is not None and _NUMERIC.fullmatch(value.strip()))
