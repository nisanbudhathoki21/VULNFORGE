"""Framework-aware source analysis: Python decorators, Express-style JavaScript, PHP files, unsupported patterns."""
import shutil
import textwrap
from pathlib import Path

import pytest

from vulnforge.webapi import source_intel as si


def _write(tmp: Path, name: str, text: str) -> Path:
    p = tmp / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(text), encoding="utf-8")
    return p


def test_python_decorator_routes_with_flask_converters_and_methods(tmp_path):
    p = _write(tmp_path, "app.py", """
        from flask import Flask
        app = Flask(__name__)
        @app.route("/items/<int:item_id>", methods=["GET", "POST"])
        def item(item_id):
            return "ok"
        @app.get("/health")
        def health():
            return "ok"
    """)
    m = si.analyse(p)
    got = {(r.method, r.path, r.handler) for r in m.routes}
    assert got == {("GET", "/items/{item_id}", "item"), ("POST", "/items/{item_id}", "item"), ("GET", "/health", "health")}
    assert all(r.framework == "python-decorator" for r in m.routes)


def test_python_non_literal_route_path_is_reported_not_guessed(tmp_path):
    p = _write(tmp_path, "app.py", """
        PREFIX = "/x"
        @app.get(PREFIX + "/y")
        def handler():
            return "ok"
        @app.get("/z")
        def other():
            return "ok"
    """)
    m = si.analyse(p)
    assert [r.path for r in m.routes] == ["/z"]
    assert any("not a string literal" in u for u in m.unsupported)


def test_python_unsupported_patterns_are_listed(tmp_path):
    p = _write(tmp_path, "app.py", """
        from flask.views import MethodView
        bp = Blueprint("b", __name__, url_prefix="/v2")
        class Items(MethodView):
            def get(self):
                return "x"
        @app.get("/a")
        def a():
            return "ok"
        app.add_url_rule("/b", view_func=a)
    """)
    m = si.analyse(p)
    text = " ".join(m.unsupported)
    assert "add_url_rule" in text and "class-based view Items" in text and "url_prefix" in text


def test_python_dynamic_routes_table_is_still_refused(tmp_path):
    p = _write(tmp_path, "app.py", "ROUTES = build_routes()\n")
    with pytest.raises(si.SourceIntelError):
        si.analyse(p)


def test_python_escape_at_call_site_makes_the_path_safe(tmp_path):
    p = _write(tmp_path, "app.py", """
        import html
        def layout(title, content):
            return "<main>" + content + "</main>"
        @app.get("/safe")
        def safe(p):
            return layout("T", html.escape(p["q"]))
        @app.get("/unsafe")
        def unsafe(p):
            return layout("T", p["q"])
    """)
    m = si.analyse(p)
    assert m.unsafe_sinks("safe") == []
    assert m.unsafe_sinks("unsafe") == ["layout"]


def test_python_raw_interpolation_in_handler_is_its_own_sink(tmp_path):
    p = _write(tmp_path, "app.py", """
        @app.get("/x")
        def x(p):
            return f"<input value=\\"{p['v']}\\">"
    """)
    m = si.analyse(p)
    assert m.unsafe_sinks("x") == ["x"]
    assert "f-string" in m.functions["x"].raw_build_detail


def test_express_named_and_inline_routes_with_parameters(tmp_path):
    p = _write(tmp_path, "server.js", """
        const app = {};
        function show(req, res) { res.send('<p>' + req.query.q); }
        app.get('/search', show);
        app.get('/news/:slug', (req, res) => { res.send(`<h1>${req.params.slug}</h1>`); });
    """)
    m = si.analyse(p)
    paths = {(r.method, r.path) for r in m.routes}
    assert ("GET", "/search") in paths and ("GET", "/news/{slug}") in paths
    assert m.unsafe_sinks("show") == ["show"]
    inline = next(r for r in m.routes if r.path == "/news/{slug}").handler
    assert inline.startswith("<inline GET /news/{slug}>")
    assert m.unsafe_sinks(inline) == [inline]


def test_js_escaped_helper_call_is_safe_and_regex_literals_do_not_break_parsing(tmp_path):
    p = _write(tmp_path, "server.js", """
        function escapeHtml(s) {
          return String(s).replace(/"/g, '&quot;').replace(/&/g, '&amp;');
        }
        function page(title, body) { return `<main>${body}</main>`; }
        app.get('/safe', (req, res) => { res.send(page('T', escapeHtml(req.query.q))); });
        app.get('/bad', (req, res) => { res.send(page('T', req.query.q)); });
    """)
    m = si.analyse(p)
    assert "escapeHtml" in m.functions and "page" in m.functions
    safe = next(r for r in m.routes if r.path == "/safe").handler
    bad = next(r for r in m.routes if r.path == "/bad").handler
    assert m.unsafe_sinks(safe) == []
    assert m.unsafe_sinks(bad) == ["page"]


def test_js_taint_through_local_variable_and_concatenation(tmp_path):
    p = _write(tmp_path, "server.js", """
        app.get('/c', (req, res) => {
          const v = req.query.v;
          res.send('<input value="' + v + '">');
        });
    """)
    m = si.analyse(p)
    h = m.routes[0].handler
    assert m.unsafe_sinks(h) == [h]


def test_js_unsupported_patterns_are_reported(tmp_path):
    p = _write(tmp_path, "server.js", """
        const router = require('./routes');
        app.use(router);
        app.get('/a', (req, res) => { res.send('ok'); });
    """)
    m = si.analyse(p)
    text = " ".join(m.unsupported)
    assert "mounted routers" in text and "local modules" in text


def test_php_superglobal_echo_is_unsafe_and_escaped_echo_is_safe(tmp_path):
    bad = _write(tmp_path, "bad.php", "<?php echo $_GET['q']; ?>")
    good = _write(tmp_path, "good.php", "<?php echo htmlspecialchars($_GET['q']); ?>")
    assert si.analyse(bad).unsafe_sinks("main") == ["main"]
    assert si.analyse(good).unsafe_sinks("main") == []


def test_php_variable_propagation_and_helper_parameter(tmp_path):
    p = _write(tmp_path, "page.php", """
        <?php
        $name = $_GET['name'];
        function show($x) { echo $x; }
        show($name);
        ?>
    """)
    m = si.analyse(p)
    assert m.unsafe_sinks("main") == ["show"]


def test_php_include_and_eval_are_reported(tmp_path):
    p = _write(tmp_path, "page.php", "<?php include 'header.php'; eval($_GET['x']); ?>")
    m = si.analyse(p)
    text = " ".join(m.unsupported)
    assert "include" in text and "eval" in text


def test_directory_mode_merges_languages_and_prefixes_keys(tmp_path):
    _write(tmp_path / "site", "a.php", "<?php echo $_GET['q']; ?>")
    _write(tmp_path / "site", "node/s.js", "app.get('/n', (req, res) => { res.send(req.query.q); });")
    _write(tmp_path / "site", "node_modules/x/y.js", "app.get('/skip', () => {});")
    m = si.analyse(tmp_path / "site")
    handlers = {r.handler for r in m.routes}
    assert "a.php::main" in handlers
    assert any(h.startswith("node/s.js::<inline GET /n>") for h in handlers)
    assert not any("skip" in h for h in handlers)


def test_unknown_source_type_is_refused(tmp_path):
    p = _write(tmp_path, "notes.rb", "puts 1")
    with pytest.raises(si.SourceIntelError):
        si.analyse(p)


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed (optional)")
def test_node_lab_model_matches_its_ground_truth():
    root = Path(__file__).resolve().parents[2]
    m = si.analyse(root / "labs" / "xss" / "node_app.js")
    safe = next(r for r in m.routes if r.path == "/api/v1/safe").handler
    assert m.unsafe_sinks(safe) == []
    assert m.unsafe_sinks(next(r for r in m.routes if r.path == "/api/v1/search").handler) == ["renderPage"]
