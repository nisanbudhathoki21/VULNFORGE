"""Unit tests for the output-context analyser and candidate templates (pure, no network)."""
import pytest

from vulnforge.webapi import html_context as hc


def _at(doc, needle):
    i = doc.index(needle)
    return hc.context_at(doc, i)


def test_plain_text_reflection_is_html_text():
    assert _at("<html><body><main>vfX</main></body></html>", "vfX").kind == "html_text"


def test_double_quoted_attribute_value():
    assert _at('<input value="vfX">', "vfX").kind == "attr_dq"


def test_single_quoted_and_unquoted_attribute_values():
    assert _at("<input value='vfX'>", "vfX").kind == "attr_sq"
    assert _at("<input value=vfX>", "vfX").kind == "attr_uq"


def test_url_attribute_and_event_handler_attribute():
    assert _at('<a href="vfX">', "vfX") .kind == "attr_url"
    ctx = _at('<button onclick="vfX">', "vfX")
    assert ctx.kind == "attr_event" and ctx.attr == "onclick"


def test_index_inside_a_tag_name_position_is_attr_name():
    assert _at('<input vfX>', "vfX").kind == "attr_name"


def test_closed_tag_before_index_is_text():
    assert _at('<input value="a"> vfX', "vfX").kind == "html_text"


def test_script_string_template_and_code_contexts():
    assert _at('<script>var c = "vfX";</script>', "vfX").kind == "script_dq"
    assert _at("<script>var c = 'vfX';</script>", "vfX").kind == "script_sq"
    assert _at("<script>var c = `vfX`;</script>", "vfX").kind == "script_tpl"
    assert _at("<script>var c = vfX;</script>", "vfX").kind == "script_code"


def test_string_state_ignores_escaped_quotes():
    assert _at('<script>var c = "a\\"b vfX";</script>', "vfX").kind == "script_dq"


def test_json_script_block_is_non_executable_data():
    ctx = _at('<script type="application/json">{"q":"vfX"}</script>', "vfX")
    assert ctx.kind == "script_data" and ctx.raw_type == "application/json"


def test_rcdata_style_and_comment_contexts():
    assert _at("<textarea>vfX</textarea>", "vfX").kind == "rcdata"
    assert _at("<style>p { color: vfX; }</style>", "vfX").kind == "style"
    assert _at("<!-- note: vfX -->", "vfX").kind == "comment"


def test_unterminated_comment_is_comment_context():
    assert _at("<!-- open vfX", "vfX").kind == "comment"


def test_survival_detects_verbatim_encoded_and_removed_characters():
    nonce = "vfabc123"
    raw = hc.probe_value(nonce)
    surv = hc.reflection_survival(raw, nonce)
    assert all(surv.values())
    encoded = raw.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    surv2 = hc.reflection_survival(encoded, nonce)
    assert not surv2['"'] and not surv2["<"] and not surv2[">"] and surv2["'"]
    removed = raw.replace("<", "")
    assert not hc.reflection_survival(removed, nonce)["<"]


@pytest.mark.parametrize("kind", sorted(hc.CONTEXT_KINDS))
def test_every_context_has_a_marker_only_candidate(kind):
    cands = hc.candidates_for(hc.Context(kind, tag="textarea" if kind == "rcdata" else "", attr="onclick"))
    assert cands, kind
    forbidden = ("fetch(", "XMLHttpRequest", "document.cookie", "location", "import(", "eval(", "new Image")
    for c in cands:
        assert "F" in c
        assert not any(bad in c for bad in forbidden), c
