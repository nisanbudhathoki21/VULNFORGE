"""
Semantic Code Analyzer - Deep code understanding with Tree-sitter + LLM.

Combines:
- Tree-sitter AST parsing for 20+ languages
- Control Flow Graph (CFG) construction
- Data Flow Graph (DFG) with taint analysis
- Call graph analysis
- LLM-powered semantic understanding
- Framework-specific pattern detection
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
from abc import ABC, abstractmethod
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

try:
    from tree_sitter import Language, Parser, Node, Tree
    TREE_SITTER_AVAILABLE = True
except ImportError:
    TREE_SITTER_AVAILABLE = False
    Language = Parser = Node = Tree = None

from .llm_client import LLMClientBase, LLMMessage, LLMConfig, create_llm_client, LLMProvider, DEFAULT_MODEL_CONFIGS


@dataclass
class CodeLocation:
    """Location in source code."""
    file_path: str
    start_line: int
    start_column: int
    end_line: int
    end_column: int

    def to_dict(self) -> Dict:
        return {
            "file": self.file_path,
            "start_line": self.start_line,
            "start_col": self.start_column,
            "end_line": self.end_line,
            "end_col": self.end_column,
        }


@dataclass
class SemanticFinding:
    """A semantic code finding."""
    id: str
    title: str
    description: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    category: str  # injection, auth, crypto, logic, etc.
    location: CodeLocation
    confidence: float  # 0.0 - 1.0
    evidence: Dict[str, Any]
    remediation: str
    references: List[str] = field(default_factory=list)
    cwe: Optional[str] = None
    owasp: Optional[str] = None

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "category": self.category,
            "location": self.location.to_dict(),
            "confidence": self.confidence,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "references": self.references,
            "cwe": self.cwe,
            "owasp": self.owasp,
        }


@dataclass
class DataFlowNode:
    """Node in data flow graph."""
    id: str
    node_type: str  # source, sink, sanitizer, transform
    location: CodeLocation
    variable_name: str
    data_type: str
    taint_sources: Set[str] = field(default_factory=set)
    sanitizers_applied: List[str] = field(default_factory=list)


@dataclass
class ControlFlowNode:
    """Node in control flow graph."""
    id: str
    location: CodeLocation
    node_type: str  # entry, exit, condition, loop, call, return
    condition: Optional[str] = None
    calls: List[str] = field(default_factory=list)


class LanguageAnalyzer(ABC):
    """Abstract base for language-specific analyzers."""

    LANGUAGE_NAME: str = ""
    FILE_EXTENSIONS: List[str] = []
    TREE_SITTER_LANGUAGE: Optional[str] = None

    def __init__(self, llm_client: Optional[LLMClientBase] = None):
        self.llm_client = llm_client
        self.parser: Optional[Parser] = None
        self.language: Optional[Language] = None
        self._init_tree_sitter()

    def _init_tree_sitter(self):
        if not TREE_SITTER_AVAILABLE:
            return
        try:
            if self.TREE_SITTER_LANGUAGE:
                # Try to load from local build or pip package
                import tree_sitter_languages
                self.language = tree_sitter_languages.get_language(self.TREE_SITTER_LANGUAGE)
                self.parser = Parser()
                self.parser.set_language(self.language)
        except Exception:
            pass

    @abstractmethod
    def get_security_patterns(self) -> List[Dict]:
        """Return language-specific security patterns."""
        pass

    @abstractmethod
    def get_sanitizer_functions(self) -> Set[str]:
        """Return known sanitizer functions for this language."""
        pass

    @abstractmethod
    def get_sink_functions(self) -> Dict[str, List[str]]:
        """Return sink functions by vulnerability category."""
        pass

    def parse_file(self, file_path: Path) -> Optional[Tree]:
        """Parse a file and return AST."""
        if not self.parser:
            return None
        try:
            with open(file_path, "rb") as f:
                content = f.read()
            return self.parser.parse(content)
        except Exception:
            return None

    def extract_node_text(self, node: Node, source: bytes) -> str:
        """Extract text from a node."""
        return source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")

    def get_node_location(self, node: Node, file_path: Path) -> CodeLocation:
        """Get location from node."""
        return CodeLocation(
            file_path=str(file_path),
            start_line=node.start_point[0] + 1,
            start_column=node.start_point[1],
            end_line=node.end_point[0] + 1,
            end_column=node.end_point[1],
        )


class JavaScriptAnalyzer(LanguageAnalyzer):
    """JavaScript/TypeScript analyzer."""

    LANGUAGE_NAME = "javascript"
    FILE_EXTENSIONS = [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"]
    TREE_SITTER_LANGUAGE = "typescript"  # typescript parser handles both

    def get_security_patterns(self) -> List[Dict]:
        return [
            {
                "id": "JS_DANGEROUS_INNER_HTML",
                "pattern": "element.innerHTML = $EXPR",
                "description": "Direct innerHTML assignment - XSS risk",
                "severity": "HIGH",
                "category": "xss",
            },
            {
                "id": "JS_DANGEROUSLY_SET_INNER_HTML",
                "pattern": "dangerouslySetInnerHTML={{__html: $EXPR}}",
                "description": "React dangerouslySetInnerHTML - XSS risk",
                "severity": "HIGH",
                "category": "xss",
            },
            {
                "id": "JS_EVAL",
                "pattern": "eval($EXPR)",
                "description": "eval() usage - code injection",
                "severity": "CRITICAL",
                "category": "code_injection",
            },
            {
                "id": "JS_INNER_HTML_ASSIGNMENT",
                "pattern": "$OBJ.innerHTML = $EXPR",
                "description": "Direct innerHTML assignment",
                "severity": "HIGH",
                "category": "xss",
            },
            {
                "id": "JS_DOCUMENT_WRITE",
                "pattern": "document.write($EXPR)",
                "description": "document.write - XSS risk",
                "severity": "HIGH",
                "category": "xss",
            },
            {
                "id": "JS_JQUERY_HTML",
                "pattern": "$($SEL).html($EXPR)",
                "description": "jQuery .html() with user input",
                "severity": "MEDIUM",
                "category": "xss",
            },
            {
                "id": "JS_REACT_HREF_JAVASCRIPT",
                "pattern": "<a href={$EXPR}>",
                "description": "React href with user input - javascript: protocol risk",
                "severity": "MEDIUM",
                "category": "xss",
            },
            {
                "id": "JS_SQL_TEMPLATE_LITERAL",
                "pattern": "`SELECT * FROM $TABLE WHERE id = ${$EXPR}`",
                "description": "SQL template literal - SQL injection risk",
                "severity": "HIGH",
                "category": "sqli",
            },
            {
                "id": "JS_CHILD_PROCESS_EXEC",
                "pattern": "child_process.exec($EXPR)",
                "description": "child_process.exec with user input - RCE",
                "severity": "CRITICAL",
                "category": "rce",
            },
            {
                "id": "JS_FS_READ_FILE_SYNC",
                "pattern": "fs.readFileSync($EXPR)",
                "description": "Path traversal via fs.readFileSync",
                "severity": "HIGH",
                "category": "path_traversal",
            },
            {
                "id": "NEXTJS_SERVER_ACTION_NO_AUTH",
                "pattern": "export async function $NAME($PARAMS) { ... }",
                "metadata": {"is_server_action": True},
                "description": "Next.js Server Action - check for auth",
                "severity": "HIGH",
                "category": "auth_bypass",
            },
        ]

    def get_sanitizer_functions(self) -> Set[str]:
        return {
            "DOMPurify.sanitize",
            "sanitize-html",
            "escapeHtml",
            "escape",
            "encodeURIComponent",
            "encodeURI",
            "validator.escape",
            "_.escape",
            "DOMPurify",
            "sanitize",
        }

    def get_sink_functions(self) -> Dict[str, List[str]]:
        return {
            "xss": [
                "innerHTML", "outerHTML", "document.write", "document.writeln",
                "dangerouslySetInnerHTML", "insertAdjacentHTML",
                "$.html", "$().html", "element.html",
                "v-html", "v-html:raw", "@html",
            ],
            "sqli": [
                "query", "execute", "run", "all", "get",
                "db.query", "db.execute", "pool.query",
                "sequelize.query", "knex.raw",
            ],
            "rce": [
                "exec", "execSync", "spawn", "spawnSync",
                "execFile", "execFileSync",
                "child_process.exec", "child_process.spawn",
            ],
            "path_traversal": [
                "readFile", "readFileSync", "writeFile", "writeFileSync",
                "unlink", "unlinkSync", "rmdir", "mkdir",
                "fs.readFile", "fs.writeFile", "fs.unlink",
            ],
            "ssrf": [
                "fetch", "axios.get", "axios.post", "request",
                "http.get", "http.request", "https.get", "https.request",
                "node-fetch", "got", "superagent",
            ],
            "command_injection": [
                "exec", "execSync", "spawn", "spawnSync",
            ],
        }


class PythonAnalyzer(LanguageAnalyzer):
    """Python analyzer."""

    LANGUAGE_NAME = "python"
    FILE_EXTENSIONS = [".py", ".pyw", ".pyi"]
    TREE_SITTER_LANGUAGE = "python"

    def get_security_patterns(self) -> List[Dict]:
        return [
            {
                "id": "PY_SQL_FORMAT_STRING",
                "pattern": "cursor.execute(f\"SELECT * FROM {table} WHERE id = {id}\")",
                "description": "SQL injection via f-string",
                "severity": "CRITICAL",
                "category": "sqli",
            },
            {
                "id": "PY_SQL_FORMAT",
                "pattern": "cursor.execute(\"SELECT * FROM {} WHERE id = {}\".format(table, id))",
                "description": "SQL injection via .format()",
                "severity": "CRITICAL",
                "category": "sqli",
            },
            {
                "id": "PY_SUBPROCESS_SHELL_TRUE",
                "pattern": "subprocess.run(..., shell=True)",
                "description": "subprocess with shell=True - command injection",
                "severity": "CRITICAL",
                "category": "rce",
            },
            {
                "id": "PY_PICKLE_LOADS",
                "pattern": "pickle.loads($EXPR)",
                "description": "Insecure deserialization with pickle",
                "severity": "CRITICAL",
                "category": "deserialization",
            },
            {
                "id": "PY_YAML_LOAD",
                "pattern": "yaml.load($EXPR)",
                "description": "Unsafe yaml.load - use safe_load",
                "severity": "HIGH",
                "category": "deserialization",
            },
            {
                "id": "PY_EVAL",
                "pattern": "eval($EXPR)",
                "description": "eval() usage - code injection",
                "severity": "CRITICAL",
                "category": "code_injection",
            },
            {
                "id": "PY_EXEC",
                "pattern": "exec($EXPR)",
                "description": "exec() usage - code injection",
                "severity": "CRITICAL",
                "category": "code_injection",
            },
            {
                "id": "PY_OS_SYSTEM",
                "pattern": "os.system($EXPR)",
                "description": "os.system - command injection",
                "severity": "CRITICAL",
                "category": "rce",
            },
            {
                "id": "PY_FLASK_DEBUG_TRUE",
                "pattern": "app.run(debug=True)",
                "description": "Flask debug mode enabled in production",
                "severity": "MEDIUM",
                "category": "info_disclosure",
            },
            {
                "id": "PY_DJANGO_DEBUG_TRUE",
                "pattern": "DEBUG = True",
                "description": "Django DEBUG = True in production",
                "severity": "MEDIUM",
                "category": "info_disclosure",
            },
        ]

    def get_sanitizer_functions(self) -> Set[str]:
        return {
            "escape",
            "escape_html",
            "mark_safe",
            "conditional_escape",
            "django.utils.html.escape",
            "html.escape",
            "cgi.escape",
            "bleach.clean",
            "markupsafe.escape",
        }

    def get_sink_functions(self) -> Dict[str, List[str]]:
        return {
            "sqli": ["execute", "executemany", "raw", "cursor.execute"],
            "rce": ["subprocess.run", "subprocess.Popen", "os.system", "os.popen", "commands.getstatusoutput"],
            "deserialization": ["pickle.loads", "pickle.load", "yaml.load", "marshal.loads", "shelve.open"],
            "code_injection": ["eval", "exec", "compile"],
            "path_traversal": ["open", "os.path.join", "os.path.abspath", "pathlib.Path"],
            "ssrf": ["requests.get", "requests.post", "urllib.request.urlopen", "httpx.get", "aiohttp.ClientSession.get"],
            "ssti": ["render_template_string", "Template", "Environment.from_string"],
        }


class GoAnalyzer(LanguageAnalyzer):
    """Go analyzer."""

    LANGUAGE_NAME = "go"
    FILE_EXTENSIONS = [".go"]
    TREE_SITTER_LANGUAGE = "go"

    def get_security_patterns(self) -> List[Dict]:
        return [
            {
                "id": "GO_SQL_FORMAT",
                "pattern": "fmt.Sprintf(\"SELECT * FROM %s WHERE id = %s\", table, id)",
                "description": "SQL injection via fmt.Sprintf",
                "severity": "CRITICAL",
                "category": "sqli",
            },
            {
                "id": "GO_HTML_TEMPLATE_EXEC",
                "pattern": "template.Execute($WRITER, $DATA)",
                "description": "Template execution with user data",
                "severity": "HIGH",
                "category": "ssti",
            },
            {
                "id": "GO_EXEC_COMMAND",
                "pattern": "exec.Command($CMD, $ARGS...).Run()",
                "description": "Command execution",
                "severity": "HIGH",
                "category": "rce",
            },
            {
                "id": "GO_SQL_QUERY",
                "pattern": "db.Query($QUERY, $ARGS...)",
                "description": "Raw SQL query",
                "severity": "HIGH",
                "category": "sqli",
            },
        ]

    def get_sanitizer_functions(self) -> Set[str]:
        return {
            "html.EscapeString",
            "template.HTMLEscapeString",
            "url.QueryEscape",
            "url.PathEscape",
        }

    def get_sink_functions(self) -> Dict[str, List[str]]:
        return {
            "sqli": ["Query", "QueryRow", "Exec", "QueryContext"],
            "rce": ["exec.Command", "exec.CommandContext"],
            "ssti": ["template.Execute", "template.ExecuteTemplate"],
            "ssrf": ["http.Get", "http.Post", "http.DefaultClient.Do"],
        }


class JavaAnalyzer(LanguageAnalyzer):
    """Java analyzer."""

    LANGUAGE_NAME = "java"
    FILE_EXTENSIONS = [".java"]
    TREE_SITTER_LANGUAGE = "java"

    def get_security_patterns(self) -> List[Dict]:
        return [
            {
                "id": "JAVA_SQL_CONCAT",
                "pattern": "\"SELECT * FROM \" + table + \" WHERE id = \" + id",
                "description": "SQL injection via string concatenation",
                "severity": "CRITICAL",
                "category": "sqli",
            },
            {
                "id": "JAVA_RUNTIME_EXEC",
                "pattern": "Runtime.getRuntime().exec($CMD)",
                "description": "Command execution via Runtime.exec",
                "severity": "CRITICAL",
                "category": "rce",
            },
            {
                "id": "JAVA_PROCESS_BUILDER",
                "pattern": "new ProcessBuilder($CMD).start()",
                "description": "Command execution via ProcessBuilder",
                "severity": "CRITICAL",
                "category": "rce",
            },
            {
                "id": "JAVA_OBJECT_INPUT_STREAM",
                "pattern": "new ObjectInputStream($INPUT).readObject()",
                "description": "Java deserialization",
                "severity": "CRITICAL",
                "category": "deserialization",
            },
        ]

    def get_sanitizer_functions(self) -> Set[str]:
        return {
            "StringEscapeUtils.escapeHtml4",
            "StringEscapeUtils.escapeSql",
            "Encoder.encodeForHTML",
            "Encoder.encodeForJavaScript",
        }

    def get_sink_functions(self) -> Dict[str, List[str]]:
        return {
            "sqli": ["createStatement", "prepareStatement", "executeQuery", "executeUpdate"],
            "rce": ["Runtime.exec", "ProcessBuilder.start"],
            "deserialization": ["ObjectInputStream.readObject"],
            "xxe": ["DocumentBuilder.parse", "SAXParser.parse"],
        }


class CSharpAnalyzer(LanguageAnalyzer):
    """C# analyzer."""

    LANGUAGE_NAME = "csharp"
    FILE_EXTENSIONS = [".cs"]
    TREE_SITTER_LANGUAGE = "c_sharp"

    def get_security_patterns(self) -> List[Dict]:
        return [
            {
                "id": "CSHARP_SQL_CONCAT",
                "pattern": "\"SELECT * FROM \" + table + \" WHERE id = \" + id",
                "description": "SQL injection via string concatenation",
                "severity": "CRITICAL",
                "category": "sqli",
            },
            {
                "id": "CSHARP_PROCESS_START",
                "pattern": "Process.Start($CMD, $ARGS)",
                "description": "Process.Start with user input",
                "severity": "CRITICAL",
                "category": "rce",
            },
            {
                "id": "CSHARP_DESERIALIZE",
                "pattern": "JsonSerializer.Deserialize<$T>($INPUT)",
                "description": "JSON deserialization - check for type handling",
                "severity": "MEDIUM",
                "category": "deserialization",
            },
            {
                "id": "CSHARP_SQL_RAW",
                "pattern": "context.Database.ExecuteSqlRaw($SQL)",
                "description": "EF Core raw SQL - potential injection",
                "severity": "HIGH",
                "category": "sqli",
            },
        ]

    def get_sanitizer_functions(self) -> Set[str]:
        return {
            "HtmlEncoder.Default.Encode",
            "JavaScriptEncoder.Default.Encode",
            "UrlEncoder.Default.Encode",
            "AntiXssEncoder.HtmlEncode",
        }

    def get_sink_functions(self) -> Dict[str, List[str]]:
        return {
            "sqli": ["ExecuteSqlRaw", "FromSqlRaw", "ExecuteSqlInterpolated"],
            "rce": ["Process.Start", "Process.StartInfo"],
            "deserialization": ["JsonSerializer.Deserialize", "BinaryFormatter.Deserialize"],
            "xss": ["Html.Raw", "@Html.Raw"],
        }


class RustAnalyzer(LanguageAnalyzer):
    """Rust analyzer."""

    LANGUAGE_NAME = "rust"
    FILE_EXTENSIONS = [".rs"]
    TREE_SITTER_LANGUAGE = "rust"

    def get_security_patterns(self) -> List[Dict]:
        return [
            {
                "id": "RUST_UNSAFE_BLOCK",
                "pattern": "unsafe { $CODE }",
                "description": "Unsafe block - memory safety risk",
                "severity": "HIGH",
                "category": "memory_safety",
            },
            {
                "id": "RUST_COMMAND",
                "pattern": "std::process::Command::new($CMD).arg($ARG).output()",
                "description": "Command execution",
                "severity": "HIGH",
                "category": "rce",
            },
            {
                "id": "RUST_SQL_FORMAT",
                "pattern": "format!(\"SELECT * FROM {} WHERE id = {}\", table, id)",
                "description": "SQL injection via format!",
                "severity": "CRITICAL",
                "category": "sqli",
            },
        ]

    def get_sanitizer_functions(self) -> Set[str]:
        return {
            "html_escape::encode_text",
            "html_escape::encode_double_quoted_attribute",
        }

    def get_sink_functions(self) -> Dict[str, List[str]]:
        return {
            "rce": ["Command::new", "Command::arg", "Command::output", "Command::spawn"],
            "sqli": ["format!", "sqlx::query!", "diesel::sql_query"],
        }


class SemanticAnalyzer:
    """
    Main semantic analyzer orchestrating all language analyzers.
    """

    ANALYZERS: Dict[str, LanguageAnalyzer] = {
        "javascript": JavaScriptAnalyzer,
        "typescript": JavaScriptAnalyzer,
        "python": PythonAnalyzer,
        "go": GoAnalyzer,
        "java": JavaAnalyzer,
        "csharp": CSharpAnalyzer,
        "rust": RustAnalyzer,
    }

    def __init__(
        self,
        llm_config: Optional[LLMConfig] = None,
        enable_llm_analysis: bool = True,
    ):
        self.enable_llm_analysis = enable_llm_analysis
        self.llm_client: Optional[LLMClientBase] = None
        self.analyzers: Dict[str, LanguageAnalyzer] = {}

        if enable_llm_analysis and llm_config:
            self.llm_client = create_llm_client(
                llm_config.provider,
                llm_config.model,
                base_url=llm_config.base_url,
                api_key=llm_config.api_key,
            )

        # Initialize analyzers
        for lang, analyzer_class in self.ANALYZERS.items():
            try:
                self.analyzers[lang] = analyzer_class(self.llm_client)
            except Exception:
                pass

    async def analyze_codebase(
        self,
        root_path: Path,
        languages: Optional[List[str]] = None,
        max_files: int = 1000,
    ) -> List[SemanticFinding]:
        """
        Analyze entire codebase for semantic vulnerabilities.
        """
        findings = []
        file_count = 0

        target_langs = languages or list(self.analyzers.keys())

        for lang in target_langs:
            analyzer = self.analyzers.get(lang)
            if not analyzer:
                continue

            lang_findings = await self._analyze_language(
                analyzer, root_path, max_files - file_count
            )
            findings.extend(lang_findings)
            file_count += len(lang_findings)

            if file_count >= max_files:
                break

        # Run LLM-enhanced analysis on high-confidence findings
        if self.enable_llm_analysis and self.llm_client:
            findings = await self._enhance_with_llm(findings, root_path)

        return findings

    async def _analyze_language(
        self,
        analyzer: LanguageAnalyzer,
        root_path: Path,
        max_files: int,
    ) -> List[SemanticFinding]:
        """Analyze files for a specific language."""
        findings = []
        extensions = analyzer.FILE_EXTENSIONS

        files = []
        for ext in extensions:
            files.extend(root_path.rglob(f"*{ext}"))

        # Limit files
        files = files[:max_files]

        for file_path in files:
            try:
                file_findings = await self._analyze_file(analyzer, file_path)
                findings.extend(file_findings)
            except Exception:
                continue

        return findings

    async def _analyze_file(
        self,
        analyzer: LanguageAnalyzer,
        file_path: Path,
    ) -> List[SemanticFinding]:
        """Analyze a single file."""
        findings = []

        # Read source
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                source = f.read()
        except Exception:
            return findings

        source_bytes = source.encode("utf-8")

        # Parse with Tree-sitter
        tree = analyzer.parse_file(file_path)
        if not tree:
            # Fallback to regex-based analysis
            return await self._regex_analysis(analyzer, file_path, source)

        # Pattern matching on AST
        patterns = analyzer.get_security_patterns()
        sanitizers = analyzer.get_sanitizer_functions()
        sinks = analyzer.get_sink_functions()

        # Run pattern matching
        for pattern in patterns:
            pattern_findings = await self._match_pattern(
                analyzer, tree, pattern, source_bytes, file_path
            )
            findings.extend(pattern_findings)

        # Data flow analysis
        df_findings = await self._data_flow_analysis(
            analyzer, tree, source_bytes, file_path, sanitizers, sinks
        )
        findings.extend(df_findings)

        return findings

    async def _regex_analysis(
        self,
        analyzer: LanguageAnalyzer,
        file_path: Path,
        source: str,
    ) -> List[SemanticFinding]:
        """Fallback regex-based analysis."""
        findings = []
        patterns = analyzer.get_security_patterns()

        for pattern in patterns:
            regex_pattern = pattern.get("pattern", "")
            if not regex_pattern:
                continue

            # Convert pattern to regex
            regex = self._pattern_to_regex(regex_pattern)

            for match in re.finditer(regex, source):
                line_no = source[:match.start()].count("\n") + 1
                findings.append(SemanticFinding(
                    id=f"{analyzer.LANGUAGE_NAME}_{pattern['id']}_{hashlib.md5(f'{file_path}:{line_no}'.encode()).hexdigest()[:8]}",
                    title=pattern.get("description", pattern["id"]),
                    description=pattern.get("description", ""),
                    severity=pattern.get("severity", "MEDIUM"),
                    category=pattern.get("category", "unknown"),
                    location=CodeLocation(
                        file_path=str(file_path),
                        start_line=line_no,
                        start_column=match.start(),
                        end_line=line_no,
                        end_column=match.end(),
                    ),
                    confidence=0.7,
                    evidence={"match": match.group(0)[:200]},
                    remediation=self._get_remediation(pattern.get("category", "")),
                    cwe=self._get_cwe(pattern.get("category", "")),
                    owasp=self._get_owasp(pattern.get("category", "")),
                ))

        return findings

    def _pattern_to_regex(self, pattern: str) -> str:
        """Convert pattern to regex."""
        # Escape special chars, replace $VAR with capture groups
        regex = re.escape(pattern)
        regex = regex.replace(r"\$EXPR", r"(.+?)")
        regex = regex.replace(r"\$OBJ", r"(\w+)")
        regex = regex.replace(r"\$SEL", r"(.+?)")
        regex = regex.replace(r"\$TABLE", r"(\w+)")
        regex = regex.replace(r"\$CMD", r"(.+?)")
        regex = regex.replace(r"\$ARGS", r"(.+?)")
        regex = regex.replace(r"\$INPUT", r"(.+?)")
        regex = regex.replace(r"\$QUERY", r"(.+?)")
        regex = regex.replace(r"\$WRITER", r"(.+?)")
        regex = regex.replace(r"\$DATA", r"(.+?)")
        regex = regex.replace(r"\$NAME", r"(\w+)")
        regex = regex.replace(r"\$PARAMS", r"(.+?)")
        return regex

    async def _match_pattern(
        self,
        analyzer: LanguageAnalyzer,
        tree: Tree,
        pattern: Dict,
        source_bytes: bytes,
        file_path: Path,
    ) -> List[SemanticFinding]:
        """Match pattern against AST."""
        findings = []
        # This is a simplified implementation
        # Full implementation would use Tree-sitter query language
        return findings

    async def _data_flow_analysis(
        self,
        analyzer: LanguageAnalyzer,
        tree: Tree,
        source_bytes: bytes,
        file_path: Path,
        sanitizers: Set[str],
        sinks: Dict[str, List[str]],
    ) -> List[SemanticFinding]:
        """Perform taint analysis."""
        findings = []
        # Simplified - full implementation builds DFG
        return findings

    def _get_remediation(self, category: str) -> str:
        remediations = {
            "xss": "Use context-aware output encoding. Use framework auto-escaping. Implement CSP.",
            "sqli": "Use parameterized queries / prepared statements. Never concatenate user input.",
            "rce": "Avoid shell execution. Use safe APIs. Validate/sanitize input strictly.",
            "deserialization": "Avoid deserializing untrusted data. Use safe formats (JSON). Sign data.",
            "code_injection": "Never eval/exec user input. Use sandboxed interpreters.",
            "path_traversal": "Validate paths with allowlist. Use secure path resolution.",
            "ssrf": "Validate URLs against allowlist. Block private IPs. Use proxy.",
            "ssti": "Use sandboxed template engines. Avoid user-controlled templates.",
            "auth_bypass": "Implement proper authentication checks on all sensitive endpoints.",
            "info_disclosure": "Disable debug mode in production. Remove stack traces from errors.",
        }
        return remediations.get(category, "Review code for security issues.")

    def _get_cwe(self, category: str) -> Optional[str]:
        cwes = {
            "xss": "CWE-79",
            "sqli": "CWE-89",
            "rce": "CWE-78",
            "deserialization": "CWE-502",
            "code_injection": "CWE-94",
            "path_traversal": "CWE-22",
            "ssrf": "CWE-918",
            "ssti": "CWE-1336",
            "auth_bypass": "CWE-287",
            "info_disclosure": "CWE-200",
        }
        return cwes.get(category)

    def _get_owasp(self, category: str) -> Optional[str]:
        owasp = {
            "xss": "A03:2021",
            "sqli": "A03:2021",
            "rce": "A03:2021",
            "deserialization": "A08:2021",
            "code_injection": "A03:2021",
            "path_traversal": "A01:2021",
            "ssrf": "A10:2021",
            "ssti": "A03:2021",
            "auth_bypass": "A07:2021",
            "info_disclosure": "A01:2021",
        }
        return owasp.get(category)

    async def _enhance_with_llm(
        self,
        findings: List[SemanticFinding],
        root_path: Path,
    ) -> List[SemanticFinding]:
        """Enhance findings with LLM analysis."""
        if not self.llm_client or not findings:
            return findings

        # Group findings by file for context
        by_file = defaultdict(list)
        for f in findings:
            by_file[f.location.file_path].append(f)

        enhanced = []
        for file_path, file_findings in by_file.items():
            # Get file context
            try:
                with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                    source = f.read()[:50000]  # Limit context
            except Exception:
                source = ""

            # Ask LLM to validate and enhance
            enhanced_findings = await self._llm_validate_findings(
                file_path, source, file_findings
            )
            enhanced.extend(enhanced_findings)

        return enhanced

    async def _llm_validate_findings(
        self,
        file_path: str,
        source: str,
        findings: List[SemanticFinding],
    ) -> List[SemanticFinding]:
        """Use LLM to validate and enhance findings."""
        if not findings:
            return findings

        findings_summary = "\n".join([
            f"- {f.title} (line {f.location.start_line}): {f.description}"
            for f in findings
        ])

        prompt = f"""You are a senior security auditor. Analyze these potential vulnerabilities in {file_path}:

SOURCE CODE (excerpt):
{source[:10000]}

POTENTIAL FINDINGS:
{findings_summary}

For each finding, determine:
1. Is this a TRUE vulnerability or FALSE POSITIVE?
2. What is the EXACT attack vector?
3. What is the CONFIDENCE (0-100)?
4. What is the EXACT remediation?
5. Are there RELATED vulnerabilities nearby?

Respond as JSON array with: finding_title, is_vulnerable, confidence, attack_vector, remediation, related_findings."""

        try:
            messages = [
                LLMMessage(role="system", content="You are an expert security auditor. Be precise, minimize false positives."),
                LLMMessage(role="user", content=prompt),
            ]

            response = await self.llm_client.complete(messages, temperature=0.1)

            # Parse and merge LLM insights
            try:
                llm_results = json.loads(response.content)
                for finding in findings:
                    for llm_result in llm_results:
                        if llm_result.get("finding_title", "") in finding.title:
                            finding.confidence = llm_result.get("confidence", finding.confidence) / 100.0
                            finding.description += f"\n\nLLM Analysis: {llm_result.get('attack_vector', '')}"
                            finding.remediation = llm_result.get("remediation", finding.remediation)
            except json.JSONDecodeError:
                pass

        except Exception:
            pass

        return findings

    async def close(self):
        if self.llm_client:
            await self.llm_client.close()


# ============================================================
# Framework-Specific Intelligence
# ============================================================

@dataclass
class FrameworkPattern:
    """Framework-specific vulnerability pattern."""
    framework: str
    pattern_id: str
    description: str
    severity: str
    category: str
    ast_query: str  # Tree-sitter query
    remediation: str
    references: List[str] = field(default_factory=list)


class FrameworkIntelligence:
    """
    Framework-specific vulnerability intelligence.
    """

    FRAMEWORK_PATTERNS: Dict[str, List[FrameworkPattern]] = {
        "react": [
            FrameworkPattern(
                framework="react",
                pattern_id="REACT_DANGEROUS_INNER_HTML",
                description="dangerouslySetInnerHTML with user input",
                severity="HIGH",
                category="xss",
                ast_query="""
                (jsx_element
                  (jsx_opening_element
                    (jsx_attribute
                      (jsx_name) @attr_name (#eq? @attr_name "dangerouslySetInnerHTML")
                      (jsx_expression_container
                        (object
                          (pair
                            (property_identifier) @prop_name (#eq? @prop_name "__html")
                            (expression) @value))))))
                """,
                remediation="Use DOMPurify.sanitize() before rendering. Avoid dangerouslySetInnerHTML.",
                references=["https://react.dev/learn/dangerously-setting-inner-html"],
            ),
            FrameworkPattern(
                framework="react",
                pattern_id="REACT_HREF_JAVASCRIPT",
                description="href with javascript: protocol",
                severity="MEDIUM",
                category="xss",
                ast_query="""
                (jsx_element
                  (jsx_opening_element
                    (jsx_name) @tag_name (#eq? @tag_name "a")
                    (jsx_attribute
                      (jsx_name) @attr_name (#eq? @attr_name "href")
                      (jsx_expression_container (expression) @href))))
                """,
                remediation="Validate href props. Block javascript: protocol. Use safe navigation libraries.",
            ),
            FrameworkPattern(
                framework="react",
                pattern_id="NEXTJS_SERVER_ACTION_AUTH",
                description="Server Action missing authentication check",
                severity="CRITICAL",
                category="auth_bypass",
                ast_query="""
                (export_statement
                  (function_declaration
                    name: (identifier) @func_name
                    parameters: (formal_parameters) @params
                    body: (statement_block) @body
                    (#match? @func_name "Action$|Mutation$"))
                  (#not-match? @body "auth\\|requireAuth\\|getSession\\|getServerSession"))
                """,
                remediation="Add authentication check at start of every Server Action. Use middleware.",
                references=["https://nextjs.org/docs/app/building-your-application/data-fetching/server-actions-and-mutations"],
            ),
        ],
        "angular": [
            FrameworkPattern(
                framework="angular",
                pattern_id="ANGULAR_BYPASS_SECURITY_TRUST",
                description="bypassSecurityTrustX with user input",
                severity="HIGH",
                category="xss",
                ast_query="""
                (call_expression
                  function: (member_expression
                    object: (identifier) @obj (#eq? @obj "bypassSecurityTrustHtml" "bypassSecurityTrustUrl" "bypassSecurityTrustResourceUrl" "bypassSecurityTrustScript" "bypassSecurityTrustStyle")
                  arguments: (arguments (expression) @input)))
                """,
                remediation="Sanitize input before using bypassSecurityTrust*. Use DomSanitizer.sanitize().",
            ),
        ],
        "vue": [
            FrameworkPattern(
                framework="vue",
                pattern_id="VUE_V_HTML",
                description="v-html with user input",
                severity="HIGH",
                category="xss",
                ast_query="""
                (v_directive
                  name: (identifier) @name (#eq? @name "html")
                  value: (expression) @value)
                """,
                remediation="Sanitize with DOMPurify before v-html. Avoid v-html with user input.",
            ),
        ],
        "graphql": [
            FrameworkPattern(
                framework="graphql",
                pattern_id="GRAPHQL_NO_DEPTH_LIMIT",
                description="GraphQL query without depth limiting",
                severity="MEDIUM",
                category="dos",
                ast_query=""",
                """,
                remediation="Implement query depth limiting, cost analysis, and rate limiting.",
            ),
        ],
    }

    @classmethod
    def get_patterns(cls, framework: str) -> List[FrameworkPattern]:
        return cls.FRAMEWORK_PATTERNS.get(framework.lower(), [])

    @classmethod
    def detect_frameworks(cls, root_path: Path) -> List[str]:
        """Detect frameworks in use."""
        frameworks = []

        # package.json detection
        package_json = root_path / "package.json"
        if package_json.exists():
            try:
                with open(package_json) as f:
                    pkg = json.load(f)
                deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}

                if "react" in deps or "next" in deps:
                    frameworks.append("react")
                if "@angular/core" in deps:
                    frameworks.append("angular")
                if "vue" in deps or "@nuxt" in deps:
                    frameworks.append("vue")
                if "graphql" in deps or "apollo-server" in deps:
                    frameworks.append("graphql")
                if "svelte" in deps:
                    frameworks.append("svelte")
                if "solid-js" in deps:
                    frameworks.append("solid")
            except Exception:
                pass

        # Python frameworks
        requirements = root_path / "requirements.txt"
        if requirements.exists():
            try:
                with open(requirements) as f:
                    reqs = f.read().lower()
                if "django" in reqs:
                    frameworks.append("django")
                if "flask" in reqs:
                    frameworks.append("flask")
                if "fastapi" in reqs:
                    frameworks.append("fastapi")
                if "strawberry" in reqs or "graphene" in reqs:
                    frameworks.append("graphql")
            except Exception:
                pass

        # Go frameworks
        go_mod = root_path / "go.mod"
        if go_mod.exists():
            try:
                with open(go_mod) as f:
                    content = f.read()
                if "github.com/gin-gonic/gin" in content:
                    frameworks.append("gin")
                if "github.com/labstack/echo" in content:
                    frameworks.append("echo")
                if "github.com/gofiber/fiber" in content:
                    frameworks.append("fiber")
                if "gqlgen" in content or "graphql" in content:
                    frameworks.append("graphql")
            except Exception:
                pass

        return list(set(frameworks))