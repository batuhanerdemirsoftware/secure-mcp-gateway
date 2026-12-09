"""What the attack suite needs to talk to the running stack from inside the compose network."""

from __future__ import annotations

import os
import re
import time
from html import unescape
from typing import Any

import anyio
import httpx

from agents.client import CallOutcome, GatewaySession, TokenSource

GATEWAY = os.environ.get("SEC_GATEWAY_URL", "http://gateway:8700")
KEYCLOAK = os.environ.get("SEC_KEYCLOAK_URL", "http://keycloak:8080")
TOKEN_URL = f"{KEYCLOAK}/realms/agents/protocol/openid-connect/token"
# The browser-facing addresses the stack advertises, and where they live inside the network.
REWRITE = {"localhost:8780": KEYCLOAK, "localhost:8700": GATEWAY}


def secret(client_id: str) -> str:
    """Client secret from the environment (`alder-support` -> ALDER_SUPPORT_SECRET)."""
    if client_id.startswith("security-probe"):
        return os.environ["SECURITY_PROBE_SECRET"]
    return os.environ[client_id.upper().replace("-", "_") + "_SECRET"]


def tokens(client_id: str) -> TokenSource:
    """Client-credentials tokens for one agent."""
    return TokenSource(TOKEN_URL, client_id, secret(client_id))


def agent(client_id: str) -> GatewaySession:
    """An MCP session to the gateway as `client_id`."""
    return GatewaySession(f"{GATEWAY}/mcp", tokens(client_id))


async def raw_token(client_id: str) -> str:
    """A fresh access token (not cached)."""
    return await tokens(client_id).token()


async def mcp_post(token: str, body: dict[str, Any], url: str = f"{GATEWAY}/mcp") -> httpx.Response:
    """One raw JSON-RPC request (no MCP client), to see exactly what the server answers."""
    async with httpx.AsyncClient(timeout=15) as http:
        return await http.post(
            url,
            json={"jsonrpc": "2.0", "id": 1, **body},
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-06-18",
            },
        )


async def poll(check: Any, timeout: float, every: float = 3.0) -> CallOutcome:
    """Call `check()` until it returns a truthy (outcome) or time runs out; returns the last result."""
    deadline = time.monotonic() + timeout
    while True:
        result = await check()
        if result[0] or time.monotonic() > deadline:
            return result[1]  # type: ignore[no-any-return]
        await anyio.sleep(every)


class Rewrite(httpx.AsyncBaseTransport):
    """A small browser: sends the advertised localhost URLs to the services inside the network and
    keeps cookies per advertised host (Python's cookie jar drops Keycloak's `Version=1` cookies)."""

    def __init__(self) -> None:
        self.inner = httpx.AsyncHTTPTransport()
        self.jar: dict[str, dict[str, str]] = {}

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        origin = f"{request.url.host}:{request.url.port}"
        key = REWRITE.get(origin, f"{request.url.scheme}://{origin}")  # one jar per real service
        headers = httpx.Headers(request.headers)
        if self.jar.get(key):
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.jar[key].items())
        url = request.url
        if origin in REWRITE:
            base = httpx.URL(REWRITE[origin])
            url = url.copy_with(scheme=base.scheme, host=base.host, port=base.port)
        sent = httpx.Request(request.method, url, headers=headers, stream=request.stream, extensions=request.extensions)
        response = await self.inner.handle_async_request(sent)
        jar = self.jar.setdefault(key, {})
        for key, value in response.headers.raw:
            if key.lower() == b"set-cookie":
                pair, _, attrs = value.decode().partition(";")
                name, _, val = pair.strip().partition("=")
                if "max-age=0" in attrs.lower().replace(" ", ""):
                    jar.pop(name, None)
                else:
                    jar[name] = val
        raw = [(k, v) for k, v in response.headers.raw if k.lower() != b"set-cookie"]
        return httpx.Response(response.status_code, headers=raw, stream=response.stream, extensions=response.extensions)


async def dashboard(username: str, password: str) -> httpx.AsyncClient:
    """A browser-like client signed in to the dashboard through Keycloak (code flow + PKCE)."""
    http = httpx.AsyncClient(transport=Rewrite(), follow_redirects=True, timeout=20)
    page = await http.get(f"{GATEWAY}/auth/login")
    form = re.search(r'action="([^"]*login-actions/authenticate[^"]*)"', page.text)
    if form is None:
        raise AssertionError(f"no Keycloak login form (status {page.status_code})")
    done = await http.post(
        unescape(form.group(1)), data={"username": username, "password": password, "credentialId": ""}
    )
    if done.status_code != 200 or "/auth/callback" in str(done.url) or "realms" in str(done.url):
        raise AssertionError(f"sign-in did not reach the dashboard: {done.status_code} {done.url}")
    return http


def csrf_of(html: str) -> str:
    """The CSRF token of a dashboard page."""
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    if m is None:
        raise AssertionError("no CSRF token on the page")
    return m.group(1)
