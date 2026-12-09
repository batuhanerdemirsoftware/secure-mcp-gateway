from __future__ import annotations

from typing import Any

import httpx
import pytest

from gateway import policy
from gateway.policy import UNAVAILABLE, Decision, PolicyClient


def client(handler: Any) -> PolicyClient:
    return PolicyClient("http://opa:8181/", http=httpx.AsyncClient(transport=httpx.MockTransport(handler)))


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(policy, "RETRY_DELAYS", (0.0, 0.0))


async def test_decision_is_parsed() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200, json={"result": {"allow": False, "approval_required": True, "reasons": ["w"], "effect": "write"}}
        )

    d = await client(handler).decide({"x": 1})
    assert d == Decision(allow=False, approval_required=True, reasons=["w"], effect="write")
    assert d.outcome == "approval_required"
    assert seen[0].url.path == "/v1/data/gateway/decision"


def test_outcomes() -> None:
    assert Decision(allow=True).outcome == "allowed"
    assert Decision(allow=False).outcome == "denied"


async def test_transient_errors_are_retried() -> None:
    calls = [0]

    def handler(_: httpx.Request) -> httpx.Response:
        calls[0] += 1
        if calls[0] < 3:
            return httpx.Response(503)
        return httpx.Response(200, json={"result": {"allow": True}})

    assert (await client(handler).decide({})).allow
    assert calls[0] == 3


async def test_fails_closed_when_opa_stays_down() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    assert await client(handler).decide({}) is UNAVAILABLE


async def test_missing_result_is_a_denial() -> None:
    """OPA answers `{}` when the policy is not loaded: that must not allow anything."""
    assert await client(lambda _: httpx.Response(200, json={})).decide({}) is UNAVAILABLE


async def test_visible_tools() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/data/gateway/visible_tools"
        return httpx.Response(200, json={"result": ["kb.get_article"]})

    assert await client(handler).visible_tools({"role": "research"}) == {"kb.get_article"}
    assert await client(lambda _: httpx.Response(500)).visible_tools({}) == set()


async def test_health() -> None:
    assert await client(lambda _: httpx.Response(200, json={})).healthy()
    assert not await client(lambda _: httpx.Response(500)).healthy()

    def down(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("x")

    assert not await client(down).healthy()
