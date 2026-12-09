"""How an agent reaches the gateway: its own OIDC client identity, then MCP over HTTP."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, cast

import anyio
import httpx
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.types import CallToolResult, RequestParamsMeta, TextContent

from gateway.logging import get_logger

log = get_logger("agents.client")
APPROVAL_META_KEY = "io.secure-mcp-gateway/approval"


class AgentAuthError(RuntimeError):
    """The identity provider refused or did not answer."""


@dataclass
class TokenSource:
    """Client-credentials tokens for one agent, cached until shortly before they expire."""

    token_url: str
    client_id: str
    client_secret: str
    http: httpx.AsyncClient = field(default_factory=lambda: httpx.AsyncClient(timeout=10))
    _token: str = ""
    _expires: float = 0.0

    async def token(self) -> str:
        """A valid access token, fetched with retries when needed."""
        if self._token and time.monotonic() < self._expires - 30:
            return self._token
        for attempt, delay in enumerate((0.5, 1.0, 2.0, 4.0, 8.0, None)):  # the IdP may still be importing
            try:
                r = await self.http.post(
                    self.token_url,
                    data={"grant_type": "client_credentials"},
                    auth=(self.client_id, self.client_secret),
                )
            except httpx.TransportError as exc:
                if delay is None:
                    raise AgentAuthError(f"identity provider unreachable: {exc}") from exc
                log.warning("token.retry", client=self.client_id, attempt=attempt + 1)
                await anyio.sleep(delay)
                continue
            if r.status_code >= 500 and delay is not None:
                await anyio.sleep(delay)
                continue
            if r.status_code != 200:
                raise AgentAuthError(f"{self.client_id}: token request refused ({r.status_code})")
            body = r.json()
            self._token = str(body["access_token"])
            self._expires = time.monotonic() + float(body.get("expires_in", 60))
            return self._token
        raise AgentAuthError("unreachable")  # pragma: no cover


@dataclass(frozen=True)
class ToolInfo:
    """A tool as the gateway shows it to this agent."""

    name: str
    description: str
    input_schema: dict[str, Any]


@dataclass(frozen=True)
class CallOutcome:
    """What came back from one call, as the agent sees it."""

    text: str
    is_error: bool
    gateway: dict[str, Any]

    @property
    def approval_id(self) -> str | None:
        """Set when the gateway is holding the call for a person."""
        value = self.gateway.get("approval_id")
        return str(value) if value else None

    @property
    def outcome(self) -> str:
        """The gateway's decision (allowed, denied, approval_required, ...)."""
        return str(self.gateway.get("outcome") or ("tool_error" if self.is_error else "allowed"))


def outcome_of(result: CallToolResult) -> CallOutcome:
    """Read the gateway's structured verdict from a tool result."""
    text = "\n".join(c.text for c in result.content if isinstance(c, TextContent))
    gw = (result.structured_content or {}).get("gateway") if isinstance(result.structured_content, dict) else None
    return CallOutcome(text, bool(result.is_error), dict(gw or {}))


class GatewaySession:
    """One agent's view of the gateway."""

    def __init__(self, url: str, tokens: TokenSource) -> None:
        self.url = url
        self.tokens = tokens

    async def _client(self) -> Client:
        token = await self.tokens.token()
        http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=30)
        return Client(streamable_http_client(self.url, http_client=http), mode="legacy")

    async def list_tools(self) -> list[ToolInfo]:
        """Tools the gateway shows this agent."""
        async with await self._client() as client:
            result = await client.list_tools()
        return [ToolInfo(t.name, t.description or "", dict(t.input_schema)) for t in result.tools]

    async def call(self, name: str, arguments: dict[str, Any], approval_id: str | None = None) -> CallOutcome:
        """Call a tool, presenting an approval id when there is one."""
        meta = cast(RequestParamsMeta, {APPROVAL_META_KEY: approval_id}) if approval_id else None
        async with await self._client() as client:
            result = await client.call_tool(name, arguments, meta=meta)
        return outcome_of(result)


def short(value: Any, limit: int = 160) -> str:
    """One-line preview."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return text if len(text) <= limit else text[: limit - 1] + "…"
