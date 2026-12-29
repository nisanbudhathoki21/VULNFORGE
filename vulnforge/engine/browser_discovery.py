"""Governed read-only Playwright discovery for JavaScript-heavy applications.

Every browser HTTP request is intercepted and re-issued through VulnForge's
central Requester. Only same-origin GET/HEAD/OPTIONS requests are allowed.
Request/response bodies are omitted by Store for module='browser-workflow'.
Observed routes are inventory candidates, never vulnerability findings.
"""
from __future__ import annotations
import os, re, stat
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urljoin

SAFE_METHODS={"GET","HEAD","OPTIONS"}
MAX_REQUESTS=60
MAX_PAGES=5
MAX_STORAGE_STATE_BYTES=5*1024*1024
HOP_HEADERS={"host","content-length","connection","proxy-connection","proxy-authorization","transfer-encoding","upgrade","keep-alive","accept-encoding"}
STRIP_RESPONSE_HEADERS={"content-length","content-encoding","transfer-encoding","connection","keep-alive"}
BINARY_TYPES=("image/","font/","audio/","video/")
BINARY_EXACT={"application/octet-stream","application/pdf","application/zip","application/gzip"}
_ID_SEGMENT=re.compile(r"^(?:\\d{2,}|[0-9a-f]{8}-[0-9a-f-]{27,})$",re.I)

def _origin(url: str):
    p=urlsplit(url)
    if p.scheme.lower() not in {"http","https"} or not p.hostname or p.username or p.password:
        raise ValueError("browser discovery accepts HTTP(S) URLs without embedded credentials")
    return p.scheme.lower(),p.hostname.lower().rstrip("."),p.port or (443 if p.scheme.lower()=="https" else 80)

def _safe_storage_state(path: str) -> str:
    if not path: return ""
    p=Path(path).expanduser()
    if not p.is_file() or p.stat().st_size>MAX_STORAGE_STATE_BYTES:
        raise ValueError("browser storage state is missing or exceeds 5 MiB")
    if os.name=="posix" and stat.S_IMODE(p.stat().st_mode)&0o077:
        raise PermissionError("browser storage state must be owner-only (chmod 600)")
    import json
    if not isinstance(json.loads(p.read_text(encoding="utf-8")),dict):
        raise ValueError("browser storage state must be a JSON object")
    return str(p)

def _path_template(url: str) -> str:
    parts=[]
    for segment in urlsplit(url).path.split("/"):
        parts.append("{id}" if _ID_SEGMENT.fullmatch(segment) else segment)
    return "/".join(parts) or "/"

class GovernedBrowserDiscovery:
    def __init__(self, requester, authorization, target: str, *, max_requests=30,max_pages=1,settle_ms=700,storage_state=""):
        self.requester=requester; self.authorization=authorization; self.target=target; self.origin=_origin(target)
        self.max_requests=max(1,min(int(max_requests),MAX_REQUESTS)); self.max_pages=max(1,min(int(max_pages),MAX_PAGES))
        self.settle_ms=max(100,min(int(settle_ms),3000)); self.storage_state=_safe_storage_state(storage_state)
        self.request_count=0; self.blocked=[]; self.exchanges=[]; self.candidates={}

    async def _route(self, route):
        request=route.request; method=str(request.method or "GET").upper(); url=str(request.url)
        resource=str(getattr(request,"resource_type","other") or "other").lower()
        async def block(reason):
            from ..core.redaction import redact_url_query_values
            self.blocked.append({"method":method,"url":redact_url_query_values(url),"resource_type":resource,"reason":reason})
            await route.abort()
        if self.request_count>=self.max_requests: await block("browser request cap reached"); return
        self.request_count+=1
        if method not in SAFE_METHODS: await block("state-changing or unsupported method blocked"); return
        if resource in {"image","font","media"}: await block("nonessential binary resource blocked"); return
        try:
            if _origin(url)!=self.origin: await block("cross-origin browser request blocked"); return
        except ValueError:
            await block("non-HTTP or credential-bearing URL blocked"); return
        allowed,reason=self.authorization.check(url,purpose="browser-discovery",method=method)
        if not allowed: await block("scope gate refused request: "+str(reason)); return
        try: raw=await request.all_headers()
        except Exception: raw={}
        headers={str(k):str(v) for k,v in (raw or {}).items() if str(k).lower() not in HOP_HEADERS}
        try:
            exchange=await self.requester.send(method,url,headers=headers,module="browser-workflow",follow_redirects=False,max_redirects=0)
        except Exception as exc:
            await block("governed requester failed: "+type(exc).__name__); return
        if not exchange.ok or not 100<=int(exchange.status or 0)<=599:
            await block("governed requester refused or failed request"); return
        response_headers={str(k):str(v) for k,v in exchange.response_headers.items() if str(k).lower() not in STRIP_RESPONSE_HEADERS}
        ctype=(exchange.header("content-type") or "").lower().split(";",1)[0].strip()
        if ctype.startswith(BINARY_TYPES) or ctype in BINARY_EXACT:
            await block("binary response not replayed"); return
        try: await route.fulfill(status=int(exchange.status),headers=response_headers,body=exchange.response_body or "")
        except Exception as exc:
            self.blocked.append({"method":method,"url":url,"resource_type":resource,"reason":"fulfil failed: "+type(exc).__name__}); return
        self.exchanges.append(exchange.exchange_id)
        if resource in {"xhr","fetch"} or "json" in ctype:
            from ..core.redaction import redact_url_query_values
            safe=redact_url_query_values(url); p=urlsplit(safe)
            item={"method":method,"url":safe,"path_template":_path_template(safe),
                  "query_parameter_names":sorted({k for k,_ in parse_qsl(p.query,keep_blank_values=True)}),
                  "resource_type":resource,"status":int(exchange.status),"content_type":ctype,
                  "exchange_id":exchange.exchange_id,"classification":"OBSERVED_ROUTE_CANDIDATE_NOT_A_FINDING"}
            key=(method,item["path_template"],tuple(item["query_parameter_names"]))
            self.candidates[key]=item

    async def run(self, paths=None):
        try: from playwright.async_api import async_playwright
        except ImportError as exc:
            raise RuntimeError("install browser support with pip install 'vulnforge[browser]' and python -m playwright install chromium") from exc
        allowed=[self.target]
        for raw in (paths or [])[:self.max_pages-1]:
            if not isinstance(raw,str) or not raw.startswith("/") or raw.startswith("//"):
                raise ValueError("browser paths must be origin-relative")
            allowed.append(urljoin(self.target,raw))
        for url in allowed:
            if _origin(url)!=self.origin: raise ValueError("browser navigation escaped target origin")
            ok,reason=self.authorization.check(url,purpose="browser-discovery-navigation",method="GET")
            if not ok: raise PermissionError("navigation refused by scope: "+str(reason))
        async with async_playwright() as pw:
            browser=await pw.chromium.launch(headless=True,args=["--disable-background-networking","--disable-component-update","--dns-prefetch-disable","--no-first-run"])
            context=None
            try:
                args={"service_workers":"block","accept_downloads":False,"ignore_https_errors":False}
                if self.storage_state: args["storage_state"]=self.storage_state
                context=await browser.new_context(**args)
                ws_router=getattr(context,"route_web_socket",None)
                if not callable(ws_router): raise RuntimeError("Playwright cannot enforce WebSocket blocking; discovery fails closed")
                async def block_ws(ws):
                    result=ws.close(code=1008,reason="VulnForge read-only browser policy")
                    if hasattr(result,"__await__"): await result
                    self.blocked.append({"method":"WEBSOCKET","url":"","resource_type":"websocket","reason":"WebSockets disabled"})
                await context.route("**/*",self._route); await ws_router("**/*",block_ws)
                page=await context.new_page(); pages=[]
                for url in allowed:
                    if self.request_count>=self.max_requests: break
                    try:
                        response=await page.goto(url,wait_until="domcontentloaded",timeout=15000)
                        await page.wait_for_timeout(self.settle_ms)
                        from ..core.redaction import redact_url_query_values
                        pages.append({"url":redact_url_query_values(url),"status":int(response.status) if response else None,"state":"OBSERVED"})
                    except Exception as exc:
                        from ..core.redaction import redact_url_query_values
                        pages.append({"url":redact_url_query_values(url),"state":"INCOMPLETE","error_type":type(exc).__name__}); break
                return {"status":"OBSERVED" if pages and all(p["state"]=="OBSERVED" for p in pages) else "INCOMPLETE",
                        "pages":pages,"request_count":self.request_count,"exchange_ids":list(self.exchanges),
                        "discovered_endpoints":sorted(self.candidates.values(),key=lambda x:(x["url"],x["method"])),
                        "blocked_requests":list(self.blocked),"bodies_persisted":False,
                        "finding_promoted":False,"security_property_verified":False}
            finally:
                if context is not None: await context.close()
                await browser.close()
