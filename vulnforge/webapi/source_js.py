"""Lexical source analysis for JavaScript and TypeScript (no parser dependency).

Supported: Express-style ``app|router|server.METHOD(path, handler)`` routes with a named
or inline handler; named functions; ``req.query|params|body|headers`` taint and locals
assigned from them; template-literal and string-concatenation HTML sinks; calls to
same-file functions with tainted arguments.

Not supported (reported as ``unsupported``): mounted routers, decorator frameworks,
file-based routing, cross-file calls, arrow functions with expression bodies used as
handlers, and any dynamic route path.
"""
from __future__ import annotations

import re
from typing import Dict, List, Tuple

from .source_intel import FunctionInfo, RouteInfo, SourceModel

ESCAPE_JS = re.compile(r"\b(escapeHtml|escape|encodeHTML|htmlEscape|DOMPurify\.sanitize|he\.encode)\s*\(")
TAINT_JS = re.compile(r"\breq\.(query|params|body|headers|cookies)\b")
ROUTE_RE = re.compile(r"\b(?:app|router|server)\.(get|post|put|delete|patch|all)\(\s*(['\"`])([^'\"`]+)\2\s*,")
FUNC_RE = re.compile(
    r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\("
    r"|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b\s*\([^)]*\)|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)")
OWNER_JS = re.compile(r"ownerId|owner_id|userId\s*===|user_id\s*===|\.ownerId\s*!==?")
UNSUPPORTED_PATTERNS = (
    (re.compile(r"\b(?:app|router|server)\.use\(\s*(?!express\.static)[A-Za-z_$][\w$]*\s*\)"), "mounted routers are not resolved"),
    (re.compile(r"@(?:Get|Post|Put|Delete|Controller)\("), "decorator-based frameworks are not resolved"),
    (re.compile(r"\b(?:app|router)\.route\("), "app.route() chains are not resolved"),
    (re.compile(r"require\(\s*['\"]\.{1,2}/"), "local modules are not followed across files"),
)


def _string_end(text: str, i: int) -> int:
    """End of the quoted string starting at ``i``. Single and double quoted strings end at a newline."""
    q = text[i]
    j = i + 1
    while j < len(text) and text[j] != q:
        if q != "`" and text[j] == "\n":
            return j
        j += 2 if text[j] == "\\" else 1
    return j


def _brace_end(text: str, open_idx: int) -> int:
    depth, i, n = 0, open_idx, len(text)
    while i < n:
        c = text[i]
        if c in "\"'`":
            i = _string_end(text, i) + 1
            continue
        if text.startswith("//", i):
            nl = text.find("\n", i)
            if nl == -1:
                return -1
            i = nl
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _paren_args(text: str, open_idx: int) -> str:
    depth, i, n = 0, open_idx, len(text)
    while i < n:
        c = text[i]
        if c in "\"'`":
            i = _string_end(text, i) + 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i]
        i += 1
    return text[open_idx + 1:]


def _tainted_names(body: str) -> set:
    tainted: set = set()
    for _ in range(3):
        for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)", body):
            rhs = m.group(2)
            if TAINT_JS.search(rhs) or any(re.search(rf"\b{re.escape(t)}\b", rhs) for t in tainted):
                tainted.add(m.group(1))
        for m in re.finditer(r"\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*([^;\n]+)", body):
            if TAINT_JS.search(m.group(2)):
                for part in m.group(1).split(","):
                    name = part.split(":")[-1].split("=")[0].strip()
                    if re.fullmatch(r"[A-Za-z_$][\w$]*", name):
                        tainted.add(name)
    return tainted


def _unsafe_expr(expr: str, tainted: set) -> bool:
    if ESCAPE_JS.search(expr):
        return False
    return bool(TAINT_JS.search(expr)) or any(re.search(rf"\b{re.escape(t)}\b", expr) for t in tainted)


def _raw_build(body: str, tainted: set, base_line: int) -> str:
    for m in re.finditer(r"`([^`]*)`", body):
        literal = m.group(1)
        text_only = re.sub(r"\$\{[^{}]*\}", "", literal)
        if "<" in text_only and any(_unsafe_expr(e, tainted) for e in re.findall(r"\$\{([^{}]*)\}", literal)):
            return f"template literal at line {base_line + body.count(chr(10), 0, m.start())}"
    for m in re.finditer(r"(?:'[^'\n]*<[^'\n]*'|\"[^\"\n]*<[^\"\n]*\")\s*\+\s*([^;\n+]+)", body):
        if _unsafe_expr(m.group(1), tainted):
            return f"string concatenation at line {base_line + body.count(chr(10), 0, m.start())}"
    return ""


def _analyse_body(name: str, body: str, line: int, file: str, funcs: Dict[str, str],
                  params: Tuple[str, ...] = ()) -> FunctionInfo:
    # Parameters of a helper are treated as untrusted. Route handlers pass req/res, which are excluded.
    tainted = _tainted_names(body) | {p for p in params if p not in ("req", "res", "next")}
    calls, unsafe_calls = set(), set()
    for other in funcs:
        if other == name:
            continue
        for m in re.finditer(rf"\b{re.escape(other)}\s*\(", body):
            calls.add(other)
            args = _paren_args(body, m.end() - 1)
            if _unsafe_expr(args, tainted):
                unsafe_calls.add(other)
    detail = _raw_build(body, tainted, line)
    return FunctionInfo(name=name, line=line, file=file, calls=calls, unsafe_calls=unsafe_calls,
                        owner_check=bool(OWNER_JS.search(body)), raw_build=bool(detail), raw_build_detail=detail)


def analyse_text(text: str, file: str) -> SourceModel:
    unsupported: List[str] = []
    bodies: Dict[str, Tuple[int, str]] = {}
    params_of: Dict[str, Tuple[str, ...]] = {}
    for m in FUNC_RE.finditer(text):
        name = m.group(1) or m.group(2)
        sig = re.search(r"\(([^)]*)\)", text[m.start():m.end() + 200])
        params_of[name] = tuple(re.findall(r"[A-Za-z_$][\w$]*", sig.group(1))) if sig else ()
        brace = text.find("{", m.end())
        if brace == -1 or ";" in text[m.end():brace]:
            unsupported.append(f"{file}: function {name} has an expression body (not analysed)")
            continue
        end = _brace_end(text, brace)
        if end == -1:
            unsupported.append(f"{file}: function {name} has unbalanced braces (not analysed)")
            continue
        bodies[name] = (text.count("\n", 0, m.start()) + 1, text[brace + 1:end])
    funcs = {k: v[1] for k, v in bodies.items()}
    routes: List[RouteInfo] = []
    functions: Dict[str, FunctionInfo] = {}
    for name, (line, body) in bodies.items():
        functions[name] = _analyse_body(name, body, line, file, funcs, params_of[name])
    for m in ROUTE_RE.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        method = m.group(1).upper() if m.group(1) != "all" else "GET"
        path = re.sub(r":([A-Za-z_][A-Za-z0-9_]*)", r"{\1}", m.group(3))
        rest = text[m.end():]
        named = re.match(r"\s*([A-Za-z_$][\w$]*)\s*\)", rest)
        if named:
            handler = named.group(1)
            if handler not in functions:
                unsupported.append(f"{file}:{line}: handler {handler} is not a function in this file")
                continue
        else:
            brace = text.find("{", m.end())
            end = _brace_end(text, brace) if brace != -1 else -1
            if end == -1 or not re.match(r"\s*(async\s*)?(function\b|\(|[A-Za-z_$][\w$]*\s*=>)", rest):
                unsupported.append(f"{file}:{line}: handler form not recognised (route skipped)")
                continue
            handler = f"<inline {method} {path}>"
            functions[handler] = _analyse_body(handler, text[brace + 1:end], line, file, funcs, ())
        routes.append(RouteInfo(path=path, handler=handler, kind=None, line=line, method=method,
                                framework="express"))
    for pat, note in UNSUPPORTED_PATTERNS:
        if pat.search(text):
            unsupported.append(f"{file}: {note}")
    if not routes:
        unsupported.append(f"{file}: no Express-style routes found")
    return SourceModel(file=file, routes=routes, functions=functions, language="javascript", unsupported=unsupported)
