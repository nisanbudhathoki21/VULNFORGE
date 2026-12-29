"""Controlled execution validator for reflected-XSS candidates.

How it decides execution:

* The response body and headers come from the governed Requester. This module
  never sends a request for the target. It fulfils the document request with the
  recorded body and headers (so Content-Security-Policy applies exactly as the
  server sent it), and it ABORTS every other browser request. Nothing the page
  loads reaches the network.
* Candidate payloads call only ``window.__vf_hit('<nonce>')``. The hook is
  installed before any page script runs. A nonce in ``__vf_hits`` means the
  injected script actually executed. A reflected string never counts.
* Event handlers that need a trigger (mouseover, focus, and so on) and
  ``javascript:`` URLs are triggered by dispatching the event or clicking the
  element. Only elements whose attribute values contain the hook are triggered.
* Before a run, a positive and a negative control are executed on a synthetic
  document that has no connection to the target. If the harness does not
  distinguish them, the run is inconclusive.

Limitations: WebSocket and WebRTC are not routed. Browser behaviour is
Chromium's. Other engines may differ.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

HOOK_JS = (
    "window.__vf_hits=[];window.__vf_csp=[];"
    "window.__vf_hit=function(n){window.__vf_hits.push(String(n));};"
    "document.addEventListener('securitypolicyviolation',function(e){"
    "window.__vf_csp.push(String(e.violatedDirective||''));});"
)
INTERACT_JS = """
() => {
  const out = [];
  for (const el of document.querySelectorAll('*')) {
    for (const a of Array.from(el.attributes)) {
      const v = a.value || '';
      if (a.name.startsWith('on') && v.includes('__vf_hit')) {
        el.dispatchEvent(new Event(a.name.slice(2), {bubbles: true}));
        out.push('event:' + a.name);
      } else if (v.trim().toLowerCase().startsWith('javascript:') && v.includes('__vf_hit')) {
        if (el.tagName === 'A' || el.tagName === 'AREA') { el.click(); out.push('click:' + a.name); }
      }
    }
  }
  return out;
}
"""
SYNTHETIC_HOST = "http://validator.invalid/"


class BrowserUnavailable(RuntimeError):
    pass


class ExecutionValidator:
    """Use as a context manager. One Chromium instance serves a whole run, with one fresh context per probe."""

    def __init__(self) -> None:
        self._pw = None
        self._browser = None
        self.version: Optional[str] = None

    def __enter__(self) -> "ExecutionValidator":
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise BrowserUnavailable(f"playwright is not installed ({exc})") from exc
        self._pw = sync_playwright().start()
        try:
            self._browser = self._pw.chromium.launch(headless=True)
        except Exception as exc:  # launch failures vary by platform
            self._pw.stop()
            self._pw = None
            raise BrowserUnavailable(f"chromium cannot be launched: {exc}") from exc
        self.version = self._browser.version
        return self

    def __exit__(self, *exc) -> None:
        if self._browser is not None:
            self._browser.close()
        if self._pw is not None:
            self._pw.stop()
        self._browser = None
        self._pw = None

    def probe(self, *, url: str, headers: Dict[str, str], body: str, status: int = 200,
              ignore_csp: bool = False, trigger: bool = True) -> Dict[str, Any]:
        """Render ``body`` as the document at ``url`` and report what executed.

        Returns a dict with: hits (markers that ran), csp_violations, blocked_requests,
        triggered (what the trigger step fired), loaded, error.
        """
        if self._browser is None:
            raise BrowserUnavailable("validator is not started")
        result: Dict[str, Any] = {"hits": [], "csp_violations": [], "blocked_requests": [],
                                  "triggered": [], "loaded": False, "error": None,
                                  "csp_ignored": bool(ignore_csp)}
        ctx = self._browser.new_context(java_script_enabled=True, service_workers="block")
        try:
            ctx.add_init_script(HOOK_JS)
            served = {"done": False}

            def route(r, request):
                if not served["done"] and request.url == url and request.resource_type == "document":
                    served["done"] = True
                    keep = {}
                    for k, v in headers.items():
                        lk = k.lower()
                        if lk == "content-type":
                            keep[k] = v
                        if lk == "content-security-policy" and not ignore_csp:
                            keep[k] = v
                    r.fulfill(status=status, headers=keep, body=body)
                else:
                    result["blocked_requests"].append(request.url)
                    r.abort()

            ctx.route("**/*", route)
            page = ctx.new_page()
            try:
                page.goto(url, wait_until="load", timeout=8000)
                result["loaded"] = True
            except Exception as exc:
                result["error"] = f"load: {type(exc).__name__}"
            page.wait_for_timeout(120)
            if trigger and result["loaded"]:
                try:
                    result["triggered"] = page.evaluate(INTERACT_JS)
                except Exception as exc:
                    result["error"] = f"trigger: {type(exc).__name__}"
                page.wait_for_timeout(120)
            try:
                result["hits"] = list(page.evaluate("window.__vf_hits || []"))
                result["csp_violations"] = list(page.evaluate("window.__vf_csp || []"))
            except Exception as exc:
                result["error"] = result["error"] or f"read: {type(exc).__name__}"
        finally:
            ctx.close()
        return result

    def selfcheck(self) -> Dict[str, Any]:
        """Positive control must execute. Negative control (encoded markup) must not."""
        pos = self.probe(url=SYNTHETIC_HOST + "selfcheck-positive", headers={"Content-Type": "text/html"},
                         body="<!doctype html><html><body><svg/onload=\"window.__vf_hit('POSCTRL')\"></svg></body></html>")
        neg = self.probe(url=SYNTHETIC_HOST + "selfcheck-negative", headers={"Content-Type": "text/html"},
                         body="<!doctype html><html><body>&lt;svg/onload=\"window.__vf_hit('NEGCTRL')\"&gt;</body></html>")
        ok = "POSCTRL" in pos["hits"] and "NEGCTRL" not in neg["hits"] and pos["error"] is None
        return {"ok": ok, "positive_executed": "POSCTRL" in pos["hits"],
                "negative_executed": "NEGCTRL" in neg["hits"],
                "blocked_requests": len(pos["blocked_requests"]) + len(neg["blocked_requests"]),
                "browser": self.version}
