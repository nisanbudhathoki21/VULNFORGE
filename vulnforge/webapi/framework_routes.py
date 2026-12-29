"""Conservative framework route hints from source files (static, non-executing)."""
from __future__ import annotations
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable

@dataclass(frozen=True)
class FrameworkRoute:
    framework: str
    method: str
    path: str
    file: str
    line: int
    confidence: str = "low"
    def to_dict(self): return asdict(self)

_PATTERNS = [
    ("django", re.compile(r"\bpath\s*\(\s*(['\"])([^'\"]+)\1", re.I), "ROUTE"),
    ("laravel", re.compile(r"\bRoute\s*::\s*(get|post|put|patch|delete|any)\s*\(\s*(['\"])([^'\"]+)\2", re.I), "METHOD"),
    ("wordpress", re.compile(r"\bregister_rest_route\s*\(\s*(['\"])([^'\"]+)\1\s*,\s*(['\"])([^'\"]+)\3", re.I), "WP"),
    ("spring", re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:value\s*=\s*)?(['\"])([^'\"]*)\2", re.I), "METHOD"),
    ("dotnet", re.compile(r"\[(HttpGet|HttpPost|HttpPut|HttpPatch|HttpDelete)(?:\s*\(\s*(['\"])([^'\"]*)\2\s*\))?\]", re.I), "METHOD"),
]

def analyse_framework_routes(paths: Iterable[str | Path]) -> tuple[list[FrameworkRoute], list[str]]:
    routes, unsupported = [], []
    for item in paths:
        path = Path(item)
        try: text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            unsupported.append(f"{path}: {type(exc).__name__}")
            continue
        suffix = path.suffix.lower()
        framework = {".py": "django", ".php": "laravel", ".java": "spring", ".cs": "dotnet"}.get(suffix)
        if framework is None: continue
        for kind, pattern, mode in _PATTERNS:
            if kind != framework: continue
            for m in pattern.finditer(text):
                if mode == "METHOD":
                    method = m.group(1).upper().replace("MAPPING", "")
                    raw = m.group(3) if len(m.groups()) >= 3 and m.group(3) is not None else (m.group(2) if len(m.groups()) >= 2 else "")
                elif mode == "WP":
                    method, raw = "ROUTE", m.group(2) + m.group(4)
                else:
                    method, raw = "ROUTE", m.group(2)
                raw = raw or "/"
                raw = re.sub(r"<(?:(?:int|slug|uuid|str):)?([\w]+)>", r"{\1}", raw)
                raw = re.sub(r":([A-Za-z_]\w*)", r"{\1}", raw)
                routes.append(FrameworkRoute(framework, method, raw, str(path), text.count("\n", 0, m.start()) + 1))
    return routes, unsupported
