import asyncio
from types import SimpleNamespace
import pytest
from vulnforge.engine.browser_discovery import GovernedBrowserDiscovery, _origin, _path_template

class Auth:
    def __init__(self,allowed=True): self.allowed=allowed
    def check(self,url,*,purpose,method): return self.allowed,"fixture refusal"
class Requester:
    def __init__(self,exchange): self.exchange=exchange; self.calls=[]
    async def send(self,method,url,**kwargs): self.calls.append((method,url,kwargs)); return self.exchange
class Route:
    def __init__(self,request): self.request=request; self.aborted=False; self.fulfilled=None
    async def abort(self): self.aborted=True
    async def fulfill(self,**kwargs): self.fulfilled=kwargs

def test_origin_and_path_template():
    assert _origin("https://app.example.test:8443/") == ("https","app.example.test",8443)
    assert _path_template("https://app.example.test/api/users/12345") == "/api/users/{id}"
    with pytest.raises(ValueError): _origin("javascript:alert(1)")

def test_route_replays_only_via_requester_and_blocks_mutations():
    ex=SimpleNamespace(ok=True,status=200,response_headers={"content-type":"application/json"},response_body='{"email":"private@example.test"}',exchange_id="ex1",header=lambda n:"application/json")
    req=Requester(ex); runner=GovernedBrowserDiscovery(req,Auth(),"https://app.example.test/",max_requests=3)
    post=Route(SimpleNamespace(method="POST",url="https://app.example.test/api/items",resource_type="fetch",all_headers=lambda:{}))
    asyncio.run(runner._route(post)); assert post.aborted and not req.calls
    async def headers(): return {"cookie":"session-secret","accept":"application/json"}
    get=Route(SimpleNamespace(method="GET",url="https://app.example.test/api/users/12345?token=secret",resource_type="xhr",all_headers=headers))
    asyncio.run(runner._route(get))
    assert get.fulfilled and req.calls[0][2]["module"]=="browser-workflow"
    assert "secret" not in str(runner.candidates) and "private@example.test" not in str(runner.candidates)

def test_cross_origin_and_scope_denials_fail_closed():
    ex=SimpleNamespace(ok=True,status=200,response_headers={},response_body="",exchange_id="ex",header=lambda n:"")
    req=Requester(ex); runner=GovernedBrowserDiscovery(req,Auth(),"https://app.example.test/")
    route=Route(SimpleNamespace(method="GET",url="https://cdn.example.test/x.js",resource_type="script"))
    asyncio.run(runner._route(route)); assert route.aborted and not req.calls
    denied=GovernedBrowserDiscovery(req,Auth(False),"https://app.example.test/")
    route2=Route(SimpleNamespace(method="GET",url="https://app.example.test/api/me",resource_type="fetch"))
    asyncio.run(denied._route(route2)); assert route2.aborted and not req.calls
