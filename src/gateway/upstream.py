"""The upstream MCP servers: discovery of their tools, and calls with call-bound tokens."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio
import httpx2
import yaml
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.types import CallToolResult
from pydantic import BaseModel, Field

from gateway.logging import get_logger
from gateway.signing import CallSigner

log = get_logger("gateway.upstream")

CONNECT_RETRY_DELAYS = (0.5, 1.0, 2.0)


class UpstreamConfig(BaseModel):
    """One MCP server behind the gateway."""

    name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,30}$")
    url: str = Field(pattern=r"^https?://")
    description: str = ""


def load_upstreams(path: Path) -> list[UpstreamConfig]:
    """Read config/upstreams.yaml."""
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return [UpstreamConfig.model_validate(item) for item in data.get("upstreams", [])]


@dataclass(frozen=True)
class UpstreamTool:
    """A tool as advertised by its server, under its gateway name `server.tool`."""

    server: str
    name: str
    definition: dict[str, Any]

    @property
    def qualified(self) -> str:
        """The name agents see."""
        return f"{self.server}.{self.name}"


class UpstreamError(Exception):
    """The upstream server could not be reached or answered with a protocol error."""


def root_cause(exc: BaseException) -> BaseException:
    """The first leaf of nested exception groups (the MCP client raises from task groups)."""
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    return exc


ClientFactory = Callable[[str, str], AbstractAsyncContextManager[Client]]


def http_client(url: str, token: str) -> AbstractAsyncContextManager[Client]:
    """A Streamable HTTP MCP client carrying `token` (one exchange, then closed)."""
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=10)
    return Client(streamable_http_client(url, http_client=http), mode="legacy")


class UpstreamPool:
    """Discovers tools and makes calls; every request carries a fresh gateway-signed token."""

    def __init__(
        self,
        upstreams: list[UpstreamConfig],
        signer: CallSigner,
        timeout: float = 10.0,
        connect: ClientFactory = http_client,
    ) -> None:
        self.upstreams = {u.name: u for u in upstreams}
        self.signer = signer
        self.timeout = timeout
        self.connect = connect

    async def discover(self, server: str) -> list[UpstreamTool]:
        """List one server's tools (a token for `tools/list`, no arguments)."""
        cfg = self.upstreams[server]
        token = self.signer.mint(audience=server, agent="gateway", tenant="gateway", tool="tools/list", arguments=None)
        try:
            with anyio.fail_after(self.timeout):
                async with self.connect(cfg.url, token) as client:
                    listed = await client.list_tools()
        except Exception as exc:
            raise UpstreamError(f"{server}: discovery failed ({type(root_cause(exc)).__name__})") from exc
        return [UpstreamTool(server, t.name, t.model_dump(mode="json", exclude_none=True)) for t in listed.tools]

    async def call(
        self,
        *,
        server: str,
        tool: str,
        arguments: dict[str, Any],
        agent: str,
        tenant: str,
        trace_id: str | None,
        retry_connect: bool,
    ) -> CallToolResult:
        """Run one tool call. Connection failures are retried only when `retry_connect` (reads)."""
        cfg = self.upstreams[server]
        delays = CONNECT_RETRY_DELAYS if retry_connect else ()
        for attempt in range(len(delays) + 1):
            token = self.signer.mint(
                audience=server, agent=agent, tenant=tenant, tool=tool, arguments=arguments, trace_id=trace_id
            )
            try:
                with anyio.fail_after(self.timeout):
                    async with self.connect(cfg.url, token) as client:
                        return await client.call_tool(tool, arguments)
            except Exception as exc:
                cause = root_cause(exc)
                if isinstance(cause, TimeoutError):
                    raise UpstreamError(f"{server} did not answer within {self.timeout:g} s") from exc
                if not isinstance(cause, (OSError, httpx2.ConnectError)):  # protocol errors: never retried
                    raise UpstreamError(f"{server} refused the call ({type(cause).__name__}: {cause})") from exc
                if attempt < len(delays):
                    log.warning("upstream.retry", server=server, attempt=attempt + 1, error=type(cause).__name__)
                    await anyio.sleep(delays[attempt])
                    continue
                raise UpstreamError(f"{server} is unreachable") from exc
        raise UpstreamError(f"{server} is unreachable")  # pragma: no cover - loop returns or raises
