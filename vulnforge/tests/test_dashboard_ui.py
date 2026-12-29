"""Dashboard UI, rendered in a real browser (Chromium via Playwright).

Pipeline under test: loopback lab fixture (dynamic mode) -> `python -m vulnforge scan --lab` (real CLI) -> SQLite
store -> `uvicorn vulnforge.dashboard:app` -> Research view in Chromium. Assertions read the rendered DOM text.
Skipped only when Playwright or a Chromium build is unavailable; the skip reason is printed by pytest.
"""
import json
import os
import tempfile
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

from labs.research_fixture import create_research_server
from vulnforge.tests._optional import optional_module, unavailable

REPO = Path(__file__).resolve().parents[2]
SHOTS = Path(os.environ.get("VULNFORGE_UI_SHOTS", str(Path(tempfile.gettempdir()) / "vulnforge-ui-shots")))
# Session values the scanner sends. They must never appear in the rendered page, the page HTML, or any API response.
DASH_SECRET = "DASH-BEARER-5e1f0c-do-not-render"
DASH_SESSION = "DASH-SESSION-a7d3-do-not-render"


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_http(url, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.2)
    raise RuntimeError(f"no response from {url}")


@pytest.fixture(scope="module")
def browser_page():
    sync_api = optional_module("playwright.sync_api", "install with: pip install -e '.[dev]'")
    try:
        pw = sync_api.sync_playwright().start()
    except Exception as exc:  # pragma: no cover - environment dependent
        unavailable(f"Playwright cannot start: {exc}")
    try:
        browser = pw.chromium.launch(args=["--no-sandbox"])
    except Exception as exc:
        pw.stop()
        unavailable(f"Chromium is not installed (run `playwright install chromium`): {exc}")
    page = browser.new_page(viewport={"width": 1400, "height": 1000})
    yield page
    browser.close()
    pw.stop()


@pytest.fixture(scope="module")
def dashboard(tmp_path_factory):
    work = tmp_path_factory.mktemp("ui")
    server = create_research_server("dynamic")
    lab_port = server.server_address[1]
    try:
        scope = work / "scope.json"
        scope.write_text(json.dumps({"allowed_hosts": ["127.0.0.1"], "allowed_methods": ["GET", "HEAD", "OPTIONS", "POST"]}))
        auth = work / "auth.json"
        auth.write_text(json.dumps({"json_tests": [{"url": f"http://127.0.0.1:{lab_port}/api/item", "method": "POST",
                                                    "field": "id", "baseline": 7, "content_type": "application/json",
                                                    "stability_samples": 3, "repeat_state_changing": True}],
                                    "headers": {"Authorization": f"Bearer {DASH_SECRET}",
                                                "Cookie": f"session={DASH_SESSION}"}}))
        db = work / "ui.db"
        ring = work / "keyring" / "evidence_keyring.json"
        from vulnforge.research import keyring as K
        K.init(str(ring))                     # module-scoped fixture: its own keyring, passed explicitly to the scan
        env = {**os.environ, "PYTHONPATH": str(REPO)}
        scan = subprocess.run(
            [sys.executable, "-m", "vulnforge", "scan", f"http://127.0.0.1:{lab_port}/", "--lab", "--yes",
             "--scope", str(scope), "--auth", str(auth), "--db", str(db), "--out", str(work / "out"), "--json",
             "--keyring", str(ring)],
            cwd=REPO, env=env, capture_output=True, text=True, timeout=600)
        assert scan.returncode == 0, scan.stderr[-2000:]
        port = _free_port()
        dash = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "vulnforge.dashboard:app", "--host", "127.0.0.1", "--port", str(port)],
            cwd=REPO, env={**env, "VULNFORGE_SCAN_DB_PATH": str(db)},
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        try:
            _wait_http(f"http://127.0.0.1:{port}/api/vf/scans")
            yield {"url": f"http://127.0.0.1:{port}/", "db": db}
        finally:
            dash.terminate()
            try:
                dash.wait(timeout=15)
            except subprocess.TimeoutExpired:
                dash.kill()
    finally:
        server.shutdown()


def _select_kind(page, kind):
    """Select an object type and wait until THAT type has loaded (the first load may still be in flight)."""
    page.select_option("#research-kind-select", kind)
    page.wait_for_function(
        "k => document.getElementById('research-summary').textContent.includes('stored ' + k + ' record')",
        arg=kind, timeout=30000)
    page.wait_for_function("document.querySelectorAll('#research-table-body tr[role=button]').length > 0", timeout=30000)


def _open_research(page, url):
    page.goto(url, wait_until="domcontentloaded")
    page.locator("button.workbench-tab[data-route='research']").click()
    # Wait for the view's own first load to finish. Until then it can overwrite a type chosen by the test.
    page.wait_for_function(
        "() => /record\\(s\\) loaded|No saved scans|unavailable/.test(document.getElementById('research-summary').textContent)",
        timeout=30000)


# The JSON type-confusion test is identified by its stored reason text: the table shows test ids and statuses,
# not the methodology name.
JSON_ROW = "unhandled-input"


def test_research_view_renders_a_json_test_with_stability_and_comparisons(browser_page, dashboard):
    page = browser_page
    _open_research(page, dashboard["url"])
    _select_kind(page, "tests")
    row = page.locator("#research-table-body tr[role=button]", has_text=JSON_ROW).first
    row.click()
    panel = page.locator("#research-structured")
    panel.wait_for(state="visible", timeout=10000)
    text = panel.inner_text()
    SHOTS.mkdir(parents=True, exist_ok=True)
    panel.screenshot(path=str(SHOTS / "research-structured-test.png"))
    page.screenshot(path=str(SHOTS / "research-view-full.png"), full_page=True)
    for needle in ["Test ·", "Baseline verdict", "DYNAMIC_FIELDS", "Baseline confidence", "MODERATE",
                   "Control verdict", "Probe against control", "STATUS_CHANGED", "Pairwise comparison",
                   "Timing", "Descriptive only", "Evidence references", "Exchange identifiers",
                   "A result is INCONCLUSIVE"]:
        assert needle in text, f"missing in rendered panel: {needle!r}"
    # Verification is never shown as proven by this check.
    assert "Recorded as proven" not in text
    assert "Not verified by this check" in text


def test_rendered_panel_contains_no_sensitive_material(browser_page, dashboard):
    page = browser_page
    _open_research(page, dashboard["url"])
    _select_kind(page, "tests")
    page.locator("#research-table-body tr[role=button]", has_text=JSON_ROW).first.click()
    page.locator("#research-structured").wait_for(state="visible", timeout=10000)
    text = page.locator("#research-structured").inner_text().lower()
    for forbidden in ["lab-token", "set-cookie", "authorization:", "<script", "bearer ", "\"material\"", "password"]:
        assert forbidden not in text, f"sensitive or unsafe text rendered: {forbidden!r}"
    # No response body text reaches the panel: the lab body contains this marker, and it must not appear.
    assert "\"item\": 7" not in text


def test_differential_record_is_rendered_as_typed_differences(browser_page, dashboard):
    page = browser_page
    _open_research(page, dashboard["url"])
    _select_kind(page, "differentials")
    page.locator("#research-table-body tr[role=button]").first.click()
    panel = page.locator("#research-structured")
    panel.wait_for(state="visible", timeout=10000)
    text = panel.inner_text()
    assert "Differential ·" in text and "Typed differences" in text
    assert "Descriptive comparison" in text
    panel.screenshot(path=str(SHOTS / "research-structured-differential.png"))


def test_session_secrets_never_appear_in_rendered_text_html_or_api_responses(browser_page, dashboard):
    """Rendered text, the DOM and every object type the Research view can request are searched for the scanner's
    session secrets. (Screenshot pixels are not text-searched; the rendered text they show is what is checked.)"""
    page = browser_page
    _open_research(page, dashboard["url"])
    kinds = page.eval_on_selector_all("#research-kind-select option", "els => els.map(e => e.value)")
    assert "tests" in kinds and "differentials" in kinds
    for kind in kinds:      # wait for each kind's own load (a kind may have zero records)
        page.select_option("#research-kind-select", kind)
        page.wait_for_function(
            "k => document.getElementById('research-summary').textContent.includes('stored ' + k + ' record')",
            arg=kind, timeout=30000)
    body = page.inner_text("body")
    html = page.content()
    for secret in (DASH_SECRET, DASH_SESSION):
        assert secret not in body, "secret rendered as visible text"
        assert secret not in html, "secret present in the page HTML"

    scans = json.loads(urllib.request.urlopen(dashboard["url"] + "api/vf/scans", timeout=10).read())
    assert scans
    checked = 0
    for scan in scans:
        for kind in kinds:
            url = f"{dashboard['url']}api/vf/scans/{scan['scan_id']}/objects/{kind}?limit=500"
            raw = urllib.request.urlopen(url, timeout=10).read().decode("utf-8", "replace")
            checked += 1
            for secret in (DASH_SECRET, DASH_SESSION):
                assert secret not in raw, f"secret present in API response for {kind}"
    assert checked >= len(kinds)

