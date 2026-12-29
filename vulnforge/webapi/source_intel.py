"""Static source intelligence for web applications (never executed).

Supported inputs:

* Python (``.py``): real AST analysis. Routes come from a literal ``ROUTES`` table
  or from framework decorators (``@app.get``, ``@app.post``, ``@app.route``,
  ``@router.*``, ``@bp.*``). Flask ``<int:id>`` converters become ``{id}``.
* JavaScript and TypeScript (``.js``, ``.mjs``, ``.cjs``, ``.ts``): lexical analysis.
  Express-style ``app|router.METHOD(path, handler)`` routes, named or inline handlers.
* PHP (``.php``): lexical analysis. One route per file, superglobal inputs,
  echo sinks, and simple variable propagation.

Directories are walked recursively. Dependency folders are skipped.

Every analyser reports ``unsupported`` patterns it cannot resolve. Results are
evidence about the code, not proof of runtime behaviour.

Data-flow model: a call to a function in the same file is "unsafe" when an argument
can carry untrusted data and is not wrapped in a recognised escaping call. A
function is a raw sink when it builds HTML by interpolating a value that is not
escaped. Sanitizers are not modelled. A regex-based sanitizer can therefore look
unsafe here while the browser shows it is inert. The runtime investigator decides.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set

SKIP_DIRS = frozenset({"node_modules", "vendor", ".git", "__pycache__", ".venv", "venv", "dist", "build"})
PY_ESCAPERS = frozenset({"escape", "html_escape", "htmlspecialchars", "escape_html", "quote", "markup_escape"})


class SourceIntelError(ValueError):
    pass


@dataclass
class FunctionInfo:
    name: str
    line: int
    file: str = ""
    calls: Set[str] = field(default_factory=set)
    unsafe_calls: Set[str] = field(default_factory=set)
    owner_check: bool = False
    raw_build: bool = False
    raw_build_detail: str = ""


@dataclass
class RouteInfo:
    path: str
    handler: str
    kind: Optional[str]
    line: int
    method: str = "GET"
    framework: str = "literal"


@dataclass
class SourceModel:
    file: str
    routes: List[RouteInfo]
    functions: Dict[str, FunctionInfo]
    language: str = "python"
    unsupported: List[str] = field(default_factory=list)

    def reachable(self, name: str) -> Set[str]:
        seen: Set[str] = set()
        stack = [name]
        while stack:
            cur = stack.pop()
            if cur in seen or cur not in self.functions:
                continue
            seen.add(cur)
            stack.extend(self.functions[cur].calls)
        return seen

    def guard_status(self, handler: str) -> str:
        """'guarded' if any function on the handler's path has an owner check, else 'unguarded'."""
        if handler not in self.functions:
            return "unknown"
        if any(self.functions[f].owner_check for f in self.reachable(handler)):
            return "guarded"
        return "unguarded"

    def shared_helpers(self) -> Dict[str, List[str]]:
        """Helpers reached from two or more route handlers -> the handlers that reach them."""
        users: Dict[str, List[str]] = {}
        for r in self.routes:
            for f in self.reachable(r.handler):
                if f != r.handler:
                    users.setdefault(f, []).append(r.handler)
        return {h: sorted(set(v)) for h, v in users.items() if len(set(v)) >= 2}

    def unsafe_sinks(self, handler: str) -> List[str]:
        """Raw HTML sinks reachable from ``handler`` along paths where untrusted data is passed unescaped."""
        if handler not in self.functions:
            return []
        sinks: Set[str] = set()
        seen: Set[str] = set()
        stack = [handler]
        while stack:
            cur = stack.pop()
            if cur in seen or cur not in self.functions:
                continue
            seen.add(cur)
            info = self.functions[cur]
            if info.raw_build:
                sinks.add(cur)
            stack.extend(info.unsafe_calls)
        return sorted(sinks)

    def route_for(self, handler: str) -> Optional[RouteInfo]:
        return next((r for r in self.routes if r.handler == handler), None)


# ------------------------------------------------------------------ Python
def _call_name(call: ast.Call) -> str:
    f = call.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return ""


def _unsafe(node: ast.AST) -> bool:
    """True if the expression may carry untrusted data that is not wrapped in an escaping call."""
    if isinstance(node, ast.Constant):
        return False
    if isinstance(node, ast.Call) and _call_name(node) in PY_ESCAPERS:
        return False
    if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)):
        return True
    return any(_unsafe(c) for c in ast.iter_child_nodes(node))


def _html_literal(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return "<" in node.value
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.Constant) and isinstance(v.value, str) and "<" in v.value for v in node.values)
    if isinstance(node, ast.BinOp):
        return _html_literal(node.left) or _html_literal(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _html_literal(node.func.value)
    return False


def _raw_build(fn: ast.FunctionDef) -> str:
    """Describe the first raw HTML build in ``fn`` (empty string if none)."""
    for node in ast.walk(fn):
        if isinstance(node, ast.JoinedStr):
            if any(isinstance(v, ast.Constant) and isinstance(v.value, str) and "<" in v.value for v in node.values) \
                    and any(isinstance(v, ast.FormattedValue) and _unsafe(v.value) for v in node.values):
                return f"f-string at line {node.lineno}"
        elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            if _html_literal(node.left) or _html_literal(node.right):
                if _unsafe(node.left) or _unsafe(node.right):
                    return f"string concatenation at line {node.lineno}"
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            if _html_literal(node.func.value) and any(_unsafe(a) for a in list(node.args) + [k.value for k in node.keywords]):
                return f"str.format at line {node.lineno}"
    return ""


def _owner_check(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Compare):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Constant) and sub.value == "owner_id":
                    return True
                if isinstance(sub, ast.Attribute) and sub.attr == "owner_id":
                    return True
                if isinstance(sub, ast.Subscript) and isinstance(sub.slice, ast.Constant) and sub.slice.value == "owner_id":
                    return True
    return False


_FLASK_CONV = None


def _flask_path(path: str) -> str:
    import re
    global _FLASK_CONV
    if _FLASK_CONV is None:
        _FLASK_CONV = re.compile(r"<(?:[A-Za-z_]+:)?([A-Za-z_][A-Za-z0-9_]*)>")
    return _FLASK_CONV.sub(lambda m: "{" + m.group(1) + "}", path)


_ROUTE_RECEIVERS = frozenset({"app", "router", "bp", "api", "blueprint", "routes"})
_ROUTE_METHODS = {"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH"}


def _decorator_routes(fn: ast.FunctionDef, unsupported: List[str], file: str) -> List[RouteInfo]:
    out: List[RouteInfo] = []
    for dec in fn.decorator_list:
        if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
            continue
        recv = dec.func.value
        recv_name = recv.id if isinstance(recv, ast.Name) else ""
        attr = dec.func.attr
        if recv_name not in _ROUTE_RECEIVERS or (attr not in _ROUTE_METHODS and attr != "route"):
            continue
        if not dec.args or not isinstance(dec.args[0], ast.Constant) or not isinstance(dec.args[0].value, str):
            unsupported.append(f"{file}:{dec.lineno}: route path is not a string literal (skipped)")
            continue
        raw_path = dec.args[0].value
        methods = [_ROUTE_METHODS[attr]] if attr in _ROUTE_METHODS else ["GET"]
        for kw in dec.keywords:
            if kw.arg == "methods":
                if isinstance(kw.value, (ast.List, ast.Tuple)) and all(isinstance(e, ast.Constant) for e in kw.value.elts):
                    methods = [str(e.value).upper() for e in kw.value.elts]
                else:
                    unsupported.append(f"{file}:{dec.lineno}: methods= is not a literal list (defaulted to GET)")
        for m in methods:
            out.append(RouteInfo(path=_flask_path(raw_path), handler=fn.name, kind=None, line=dec.lineno,
                                 method=m, framework="python-decorator"))
    return out


def _literal_routes(tree: ast.Module, file: str) -> Optional[List[RouteInfo]]:
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "ROUTES" for t in node.targets):
            try:
                value = ast.literal_eval(node.value)
            except ValueError as exc:
                raise SourceIntelError(f"{file}: ROUTES must be a literal") from exc
            out = []
            for item in value:
                if not (isinstance(item, tuple) and len(item) == 3):
                    raise SourceIntelError(f"{file}: each route must be (path, handler, kind)")
                path, handler, kind = item
                out.append(RouteInfo(path=path, handler=handler, kind=kind, line=node.lineno, framework="literal"))
            return out
    return None


def _analyse_python(text: str, file: str) -> SourceModel:
    try:
        tree = ast.parse(text, filename=file)
    except SyntaxError as exc:
        raise SourceIntelError(f"{file}: syntax error at line {exc.lineno}") from exc
    unsupported: List[str] = []
    literal = _literal_routes(tree, file)
    top = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    top_names = {n.name for n in top}
    routes: List[RouteInfo] = list(literal or [])
    for fn in top:
        routes.extend(_decorator_routes(fn, unsupported, file))
    if literal is None and not routes:
        raise SourceIntelError(f"{file}: no ROUTES table or framework route decorators found")
    if any(isinstance(n, ast.Call) and _call_name(n) == "add_url_rule" for n in ast.walk(tree)):
        unsupported.append(f"{file}: add_url_rule() registrations are not resolved")
    for n in tree.body:
        if isinstance(n, ast.ClassDef) and any(
                (isinstance(b, ast.Name) and ("View" in b.id or "Resource" in b.id)) or
                (isinstance(b, ast.Attribute) and ("View" in b.attr or "Resource" in b.attr)) for b in n.bases):
            unsupported.append(f"{file}: class-based view {n.name} is not resolved")
    if any(kw.arg == "url_prefix" for n in ast.walk(tree) if isinstance(n, ast.Call) for kw in n.keywords):
        unsupported.append(f"{file}: blueprint url_prefix is not applied to routes")
    functions: Dict[str, FunctionInfo] = {}
    for fn in top:
        calls: Set[str] = set()
        unsafe_calls: Set[str] = set()
        for sub in ast.walk(fn):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id in top_names:
                calls.add(sub.func.id)
                args = list(sub.args) + [k.value for k in sub.keywords]
                if any(_unsafe(a) for a in args):
                    unsafe_calls.add(sub.func.id)
        detail = _raw_build(fn)
        functions[fn.name] = FunctionInfo(name=fn.name, line=fn.lineno, file=file, calls=calls,
                                          unsafe_calls=unsafe_calls, owner_check=_owner_check(fn),
                                          raw_build=bool(detail), raw_build_detail=detail)
    for r in routes:
        if r.handler not in functions:
            raise SourceIntelError(f"route handler {r.handler!r} is not defined in {Path(file).name}")
    return SourceModel(file=file, routes=routes, functions=functions, language="python", unsupported=unsupported)


# --------------------------------------------------------------- dispatch
def _analyse_file(p: Path) -> SourceModel:
    suffix = p.suffix.lower()
    try:
        text = p.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SourceIntelError(f"cannot read {p}") from exc
    if suffix == ".py":
        return _analyse_python(text, str(p))
    if suffix in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"):
        from . import source_js
        return source_js.analyse_text(text, str(p))
    if suffix == ".php":
        from . import source_php
        return source_php.analyse_text(text, str(p), p.name)
    raise SourceIntelError(f"unsupported source type {suffix or '(none)'}: {p.name}")


def _merge(models: List[tuple]) -> SourceModel:
    routes: List[RouteInfo] = []
    functions: Dict[str, FunctionInfo] = {}
    unsupported: List[str] = []
    for rel, m in models:
        local = set(m.functions)

        def q(name: str) -> str:
            return f"{rel}::{name}" if name in local or name.startswith("<inline") else name

        for r in m.routes:
            routes.append(RouteInfo(path=r.path, handler=q(r.handler), kind=r.kind, line=r.line,
                                    method=r.method, framework=r.framework))
        for name, f in m.functions.items():
            functions[q(name)] = FunctionInfo(name=q(name), line=f.line, file=rel,
                                              calls={q(c) for c in f.calls}, unsafe_calls={q(c) for c in f.unsafe_calls},
                                              owner_check=f.owner_check, raw_build=f.raw_build,
                                              raw_build_detail=f.raw_build_detail)
        unsupported.extend(m.unsupported)
    return SourceModel(file="", routes=routes, functions=functions, language="mixed", unsupported=unsupported)


def analyse(path: Path | str) -> SourceModel:
    """Analyse one source file, or a directory tree of supported files."""
    p = Path(path)
    if p.is_dir():
        models = []
        for f in sorted(p.rglob("*")):
            if not f.is_file() or any(part in SKIP_DIRS for part in f.relative_to(p).parts):
                continue
            if f.suffix.lower() not in (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".php"):
                continue
            rel = str(f.relative_to(p)).replace("\\", "/")
            try:
                models.append((rel, _analyse_file(f)))
            except SourceIntelError as exc:
                models.append((rel, SourceModel(file=str(f), routes=[], functions={}, unsupported=[str(exc)])))
        if not models:
            raise SourceIntelError(f"no supported source files under {p}")
        merged = _merge(models)
        merged.file = str(p)
        return merged
    model = _analyse_file(p)
    return model
