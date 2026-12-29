"""Lexical source analysis for PHP (no PHP runtime or parser).

One route per file (file-based routing). Inputs are superglobal reads
(``$_GET``, ``$_POST``, ``$_REQUEST``, ``$_COOKIE``) and variables assigned from them.
An ``echo``, ``print``, or ``<?=`` expression that uses untrusted data without
``htmlspecialchars``, ``htmlentities``, ``esc_html``, or ``esc_attr`` is a raw sink.

Not supported (reported as ``unsupported``): include and require chains, variable
variables, eval, framework routing and templates, and any runtime behaviour. PHP has no
runtime validator in this lab, so PHP results are source predictions only.
"""
from __future__ import annotations

import re
from typing import Dict, List

from .source_intel import FunctionInfo, RouteInfo, SourceModel

SUPER = re.compile(r"\$_(GET|POST|REQUEST|COOKIE)\s*\[")
ASSIGN = re.compile(r"\$([A-Za-z_]\w*)\s*=\s*([^;]+);")
ECHO = re.compile(r"\b(?:echo|print)\s+([^;]+);")
SHORT_ECHO = re.compile(r"<\?=\s*(.*?)\s*\?>", re.S)
ESC = re.compile(r"\b(htmlspecialchars|htmlentities|esc_html|esc_attr)\s*\(")
FUNC = re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\(")
OWNER = re.compile(r"owner_id|\$_SESSION\[\s*['\"]user_id['\"]\s*\]")
UNSUPPORTED = (
    (re.compile(r"\b(include|require)(_once)?\b"), "include/require chains are not followed"),
    (re.compile(r"\$\$[A-Za-z_]"), "variable variables are not resolved"),
    (re.compile(r"\beval\s*\("), "eval() is not analysed"),
)


def _brace_end(text: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _unsafe(expr: str, tainted: set) -> bool:
    if ESC.search(expr):
        return False
    return bool(SUPER.search(expr)) or any(re.search(rf"\${re.escape(t)}\b", expr) for t in tainted)


def analyse_text(text: str, file: str, page_name: str) -> SourceModel:
    unsupported: List[str] = []
    helpers: Dict[str, tuple] = {}
    params: Dict[str, tuple] = {}
    spans = []
    for m in FUNC.finditer(text):
        params[m.group(1)] = tuple(re.findall(r"\$([A-Za-z_]\w*)", text[m.end():text.find(")", m.end())]))
        brace = text.find("{", m.end())
        end = _brace_end(text, brace) if brace != -1 else -1
        if end == -1:
            unsupported.append(f"{file}: function {m.group(1)} has unbalanced braces (not analysed)")
            continue
        helpers[m.group(1)] = (text.count("\n", 0, m.start()) + 1, text[brace + 1:end])
        spans.append((m.start(), end + 1))
    main = text
    for a, b in reversed(spans):
        main = main[:a] + main[b:]
    tainted: set = set()
    for _ in range(3):
        for m in ASSIGN.finditer(main):
            rhs = m.group(2)
            if SUPER.search(rhs) or any(re.search(rf"\${re.escape(t)}\b", rhs) for t in tainted):
                tainted.add(m.group(1))
    functions: Dict[str, FunctionInfo] = {}

    def make(name: str, line: int, body: str) -> FunctionInfo:
        local_taint = set(tainted) if name == "main" else set(params.get(name, ()))
        detail = ""
        for m in list(ECHO.finditer(body)) + list(SHORT_ECHO.finditer(body)):
            if _unsafe(m.group(1), local_taint):
                detail = f"echo at line {line + body.count(chr(10), 0, m.start())}"
                break
        calls, unsafe_calls = set(), set()
        for h in helpers:
            if h == name:
                continue
            for m in re.finditer(rf"\b{re.escape(h)}\s*\(", body):
                calls.add(h)
                close = body.find(")", m.end())
                if close != -1 and _unsafe(body[m.end():close], local_taint):
                    unsafe_calls.add(h)
        return FunctionInfo(name=name, line=line, file=file, calls=calls, unsafe_calls=unsafe_calls,
                            owner_check=bool(OWNER.search(body)), raw_build=bool(detail), raw_build_detail=detail)

    functions["main"] = make("main", 1, main)
    for h, (line, body) in helpers.items():
        functions[h] = make(h, line, body)
    methods = ["GET"] + (["POST"] if "$_POST" in text else [])
    routes = [RouteInfo(path="/" + page_name, handler="main", kind=None, line=1, method=mth, framework="php-file")
              for mth in methods]
    for pat, note in UNSUPPORTED:
        if pat.search(text):
            unsupported.append(f"{file}: {note}")
    return SourceModel(file=file, routes=routes, functions=functions, language="php", unsupported=unsupported)
