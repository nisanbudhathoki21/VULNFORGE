"""Conservative, non-executing framework route inventory hints.

This is deliberately not a complete framework parser. It reports literal route
metadata and unresolved constructs rather than evaluating application code.
No network requests or vulnerability verdicts are produced.
"""
from __future__ import annotations
import re
import os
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

_METHODS = {"get":"GET", "post":"POST", "put":"PUT", "patch":"PATCH", "delete":"DELETE", "head":"HEAD", "options":"OPTIONS"}
_DJANGO = re.compile(r"""\bpath\s*\(\s*(['"])([^'"]+)\1""", re.I)
_LARAVEL = re.compile(r"""\bRoute\s*::\s*(get|post|put|patch|delete|any)\s*\(\s*(['"])([^'"]+)\2""", re.I)
_WORDPRESS = re.compile(r"""\bregister_rest_route\s*\(\s*(['"])([^'"]+)\1\s*,\s*(['"])([^'"]+)\3""", re.I)
_SPRING = re.compile(r"""@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:value\s*=\s*)?(['"])([^'"]*)\2""", re.I)
_DOTNET = re.compile(r"""\[(HttpGet|HttpPost|HttpPut|HttpPatch|HttpDelete)(?:\s*\(\s*(['"])([^'"]*)\2\s*\))?\]""", re.I)
_REACT_PATH = re.compile(r"""\bpath\s*:\s*(['"])([^'"]+)\1""", re.I)
_NEXT_EXPORT = re.compile(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*\(", re.I)

def _normalise(path: str) -> str:
    path = re.sub(r"<(?:(?:int|slug|uuid|str):)?([\w]+)>", r"{\1}", path)
    path = re.sub(r"\[\.\.\.([A-Za-z_]\w*)\]", r"{\1}", path)
    path = re.sub(r"\[([A-Za-z_]\w*)\]", r"{\1}", path)
    path = re.sub(r":([A-Za-z_]\w*)", r"{\1}", path)
    return path if path.startswith("/") else "/" + path

def analyse_framework_routes(paths: Iterable[str | Path]) -> tuple[list[FrameworkRoute], list[str]]:
    routes: list[FrameworkRoute] = []
    unsupported: list[str] = []
    for item in paths:
        path = Path(item)
        try: text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            unsupported.append(f"{path}: {type(exc).__name__}")
            continue
        suffix = path.suffix.lower()
        line = lambda pos: text.count("\n", 0, pos) + 1
        if suffix == ".py":
            for m in _DJANGO.finditer(text):
                routes.append(FrameworkRoute("django", "ROUTE", _normalise(m.group(2)), str(path), line(m.start())))
            if "include(" in text or "url_prefix" in text:
                unsupported.append(f"{path}: Django include/prefix resolution is not implemented")
        if suffix == ".php":
            for m in _LARAVEL.finditer(text):
                method = _METHODS.get(m.group(1).lower(), "ANY")
                routes.append(FrameworkRoute("laravel", method, _normalise(m.group(3)), str(path), line(m.start())))
            for m in _WORDPRESS.finditer(text):
                raw = m.group(2).rstrip("/") + "/" + m.group(4).lstrip("/")
                routes.append(FrameworkRoute("wordpress", "ROUTE", _normalise(raw), str(path), line(m.start())))
            if "add_rewrite_rule" in text or ("rest_api_init" in text and not _WORDPRESS.search(text)):
                unsupported.append(f"{path}: WordPress dynamic route registration needs runtime/plugin context")
        if suffix == ".java":
            for m in _SPRING.finditer(text):
                method = _METHODS.get(m.group(1).lower(), "ROUTE")
                routes.append(FrameworkRoute("spring", method, _normalise(m.group(3)), str(path), line(m.start())))
            if "@RequestMapping" in text and not _SPRING.search(text):
                unsupported.append(f"{path}: Spring composed or non-literal mapping needs semantic resolution")
        if suffix == ".cs":
            for m in _DOTNET.finditer(text):
                method = _METHODS.get(m.group(1)[4:].lower(), "ROUTE")
                routes.append(FrameworkRoute("dotnet", method, _normalise(m.group(3) or "/"), str(path), line(m.start())))
            if "[Route(" in text:
                unsupported.append(f"{path}: ASP.NET controller-level route prefixes are not combined with action routes")
        if suffix in {".js", ".jsx", ".ts", ".tsx"}:
            if path.name in {"route.js", "route.jsx", "route.ts", "route.tsx"} and "api" in path.parts:
                parts=list(path.parts); api_index=max(i for i,p in enumerate(parts) if p == "api")
                route_path="/" + "/".join(parts[api_index:-1])
                methods=[m.group(1).upper() for m in _NEXT_EXPORT.finditer(text)]
                if methods:
                    for method in sorted(set(methods)):
                        routes.append(FrameworkRoute("nextjs-app-router", method, _normalise(route_path), str(path), 1))
                else:
                    unsupported.append(f"{path}: Next.js route file has no literal exported HTTP method")
            elif "pages" in path.parts and "api" in path.parts:
                parts=list(path.parts); api_index=max(i for i,p in enumerate(parts) if p == "api")
                route_path="/" + "/".join(parts[api_index:-1])
                routes.append(FrameworkRoute("nextjs-pages-api", "HANDLER", _normalise(route_path), str(path), 1))
            for m in _REACT_PATH.finditer(text):
                raw=m.group(2)
                if raw.startswith("/") and (":" in raw or raw.startswith(("/api", "/admin", "/account", "/users"))):
                    routes.append(FrameworkRoute("react-router", "ROUTE", _normalise(raw), str(path), line(m.start())))
    unique = {(r.framework, r.method, r.path, r.file, r.line): r for r in routes}
    return sorted(unique.values(), key=lambda r: (r.framework, r.path, r.method, r.file, r.line)), sorted(set(unsupported))


_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "vendor", "dist", "build", ".next", "coverage", "__pycache__", ".tox"}
_SOURCE_SUFFIXES = {".py", ".php", ".java", ".cs", ".js", ".jsx", ".ts", ".tsx"}

def collect_source_files(root: str | Path, *, max_files: int = 1000, max_file_bytes: int = 1_000_000,
                         max_total_bytes: int = 50_000_000) -> tuple[list[Path], list[str]]:
    """Collect bounded source files under an explicit root; skip symlinks and generated/vendor trees."""
    base = Path(root).expanduser().resolve(strict=True)
    if not base.is_dir():
        raise ValueError("source-analysis root must be a directory")
    max_files = max(1, min(int(max_files), 5000))
    max_file_bytes = max(1, min(int(max_file_bytes), 2_000_000))
    max_total_bytes = max(1, min(int(max_total_bytes), 100_000_000))
    files: list[Path] = []
    notes: list[str] = []
    total = 0
    stop = False
    for current, directories, filenames in os.walk(base, topdown=True, followlinks=False):
        current_path = Path(current)
        directories[:] = sorted(d for d in directories
                                if d not in _SKIP_DIRS and not d.startswith(".")
                                and not (current_path / d).is_symlink())
        for filename in sorted(filenames):
            item = current_path / filename
            try:
                relative = item.relative_to(base)
                if item.is_symlink() or item.suffix.lower() not in _SOURCE_SUFFIXES:
                    continue
                resolved = item.resolve(strict=True)
                if not resolved.is_relative_to(base):
                    notes.append(f"{relative.as_posix()}: symlink/path escape skipped")
                    continue
                size = resolved.stat().st_size
                if size > max_file_bytes:
                    notes.append(f"{relative.as_posix()}: file-size limit skipped")
                    continue
                if len(files) >= max_files:
                    notes.append(f"source file count limit reached ({max_files})")
                    stop = True
                    break
                if total + size > max_total_bytes:
                    notes.append(f"total source byte limit reached ({max_total_bytes})")
                    stop = True
                    break
                files.append(resolved)
                total += size
            except OSError as exc:
                notes.append(f"{item.name}: {type(exc).__name__}")
        if stop:
            break
    return files, notes
