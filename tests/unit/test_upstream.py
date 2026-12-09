from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import anyio
import httpx2
import pytest
from mcp.types import CallToolResult, ListToolsResult, TextContent, Tool

from gateway import upstream
from gateway.upstream import UpstreamConfig, UpstreamError, UpstreamPool, load_upstreams, root_cause
from tests.fakes import gateway_signer

CFG = [UpstreamConfig(name="kb", url="http://kb:8712/mcp")]


class FakeClient:
    def __init__(self, behaviour: Any) -> None:
        self.behaviour = behaviour

    async def list_tools(self) -> ListToolsResult:
        return ListToolsResult(tools=[Tool(name="get_article", input_schema={"type": "object"})])

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
        result: CallToolResult = await self.behaviour(name, arguments)
        return result


def pool(behaviour: Any, tokens: list[str] | None = None, timeout: float = 5) -> UpstreamPool:
    @asynccontextmanager
    async def connect(url: str, token: str) -> AsyncIterator[Any]:
        if tokens is not None:
            tokens.append(token)
        if isinstance(behaviour, BaseException):
            raise behaviour
        yield FakeClient(behaviour)

    return UpstreamPool(CFG, gateway_signer(), timeout=timeout, connect=connect)


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(upstream, "CONNECT_RETRY_DELAYS", (0.0, 0.0, 0.0))


def test_load_upstreams(tmp_path: Path) -> None:
    f = tmp_path / "u.yaml"
    f.write_text("upstreams:\n  - {name: kb, url: 'http://kb:1/mcp'}\n")
    assert load_upstreams(f)[0].name == "kb"
    f.write_text("")
    assert load_upstreams(f) == []
    f.write_text("upstreams:\n  - {name: 'Bad Name', url: 'http://x'}\n")
    with pytest.raises(ValueError):
        load_upstreams(f)


def test_bundled_config_is_valid() -> None:
    names = [u.name for u in load_upstreams(Path(__file__).parents[2] / "config" / "upstreams.yaml")]
    assert names == ["helpdesk", "kb", "files", "partner"]


def test_root_cause_unwraps_groups() -> None:
    inner = ConnectionRefusedError("x")
    assert root_cause(ExceptionGroup("a", [ExceptionGroup("b", [inner])])) is inner
    assert root_cause(inner) is inner


async def test_discover_and_call() -> None:
    async def ok(name: str, arguments: dict[str, Any]) -> CallToolResult:
        return CallToolResult(content=[TextContent(type="text", text=f"{name}:{arguments}")])

    tokens: list[str] = []
    p = pool(ok, tokens)
    (tool,) = await p.discover("kb")
    assert tool.qualified == "kb.get_article"
    assert tool.definition["input_schema"] == {"type": "object"}
    result = await p.call(
        server="kb",
        tool="get_article",
        arguments={"article_id": 1},
        agent="a",
        tenant="alder",
        trace_id="t",
        retry_connect=True,
    )
    assert result.content[0].text == "get_article:{'article_id': 1}"  # type: ignore[union-attr]
    assert len(set(tokens)) == 2, "every request gets its own token"


async def test_discovery_failure_is_reported() -> None:
    with pytest.raises(UpstreamError, match="discovery failed .ConnectionRefusedError"):
        await pool(ExceptionGroup("g", [ConnectionRefusedError()])).discover("kb")


async def test_connection_errors_are_retried_for_reads_only() -> None:
    attempts = [0]

    async def flaky(name: str, arguments: dict[str, Any]) -> CallToolResult:
        attempts[0] += 1
        if attempts[0] < 3:
            raise ExceptionGroup("g", [httpx2.ConnectError("refused")])
        return CallToolResult(content=[])

    await pool(flaky).call(
        server="kb", tool="t", arguments={}, agent="a", tenant="t", trace_id=None, retry_connect=True
    )
    assert attempts[0] == 3

    attempts[0] = 0
    with pytest.raises(UpstreamError, match="unreachable"):
        await pool(flaky).call(
            server="kb", tool="t", arguments={}, agent="a", tenant="t", trace_id=None, retry_connect=False
        )
    assert attempts[0] == 1, "writes are never repeated"


async def test_gives_up_after_retries() -> None:
    with pytest.raises(UpstreamError, match="unreachable"):
        await pool(OSError("down")).call(
            server="kb", tool="t", arguments={}, agent="a", tenant="t", trace_id=None, retry_connect=True
        )


async def test_protocol_errors_are_not_retried() -> None:
    async def bad(name: str, arguments: dict[str, Any]) -> CallToolResult:
        raise RuntimeError("401 Unauthorized")

    with pytest.raises(UpstreamError, match="refused the call .RuntimeError: 401"):
        await pool(bad).call(
            server="kb", tool="t", arguments={}, agent="a", tenant="t", trace_id=None, retry_connect=True
        )


async def test_timeout() -> None:
    async def slow(name: str, arguments: dict[str, Any]) -> CallToolResult:
        await anyio.sleep(1)
        return CallToolResult(content=[])

    with pytest.raises(UpstreamError, match="did not answer within 0.05 s"):
        await pool(slow, timeout=0.05).call(
            server="kb", tool="t", arguments={}, agent="a", tenant="t", trace_id=None, retry_connect=True
        )
