"""Batch 11 (live slice): the JSON type-confusion family through the real Requester against the loopback fixture."""
import asyncio
from types import SimpleNamespace

import pytest

from labs.research_fixture import create_research_server
from vulnforge.core.authorization import AuthorizationContext
from vulnforge.core.profiles import get_profile
from vulnforge.http.client import Requester
from vulnforge.research import runner as R
from vulnforge.research.corpus import FAMILIES
from vulnforge.research.live import requester_sender


def _requester(port):
    auth = AuthorizationContext(allowed_hosts=["127.0.0.1"], allowed_ports=[port], allowed_methods=["GET", "POST"],
                                profile_name="lab", allow_private=True, confirmed=True)
    return Requester(auth, get_profile("lab"), timeout=3)


def _run_json(mode):
    server = create_research_server(mode)
    try:
        port = server.server_address[1]
        req = _requester(port)
        send = requester_sender(req, "research-live")
        url = f"http://127.0.0.1:{port}/api/item"
        payload = next(p for p in FAMILIES["json-type-confusion"] if p.payload_id == "JT-01")
        return asyncio.run(R.run_json_type_confusion(send, url, "id", "1", payload))
    finally:
        server.shutdown()


def test_vulnerable_lab_yields_likely_unhandled_input_with_three_requests():
    rec = _run_json("vulnerable")
    assert rec["result"] == R.RESULT_LIKELY_UNHANDLED
    assert rec["verification"] == "NOT_VERIFIED"
    assert [o["status"] for o in rec["observations"]] == [200, 200, 500]
    assert rec["budget"]["used"] == 3


def test_patched_lab_does_not_report_unhandled_input():
    rec = _run_json("patched")
    assert rec["result"] != R.RESULT_LIKELY_UNHANDLED
    assert rec["verification"] == "NOT_VERIFIED"
    assert [o["status"] for o in rec["observations"]] == [200, 200, 400]


def test_ambiguous_endpoint_is_not_a_finding():
    rec = _run_json("always500")
    assert rec["result"] != R.RESULT_LIKELY_UNHANDLED
    assert rec["verification"] == "NOT_VERIFIED"


def test_scope_refusal_is_reported_as_error_not_as_a_finding():
    # Host outside the allow-list: Requester refuses; the runner must not record an unhandled-input result.
    auth = AuthorizationContext(allowed_hosts=["10.255.255.1"], allowed_ports=[9], allowed_methods=["POST"],
                                profile_name="lab", allow_private=True, confirmed=True)
    req = Requester(auth, get_profile("lab"), timeout=1)
    send = requester_sender(req, "research-live")
    payload = next(p for p in FAMILIES["json-type-confusion"] if p.payload_id == "JT-01")
    rec = asyncio.run(R.run_json_type_confusion(send, "http://127.0.0.1:9/api/item", "id", "1", payload))
    assert rec["result"] != R.RESULT_LIKELY_UNHANDLED
    assert rec["verification"] == "NOT_VERIFIED"
    assert rec["observations"] and all(o.get("error") for o in rec["observations"])
