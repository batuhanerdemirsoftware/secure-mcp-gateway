"""Test doubles: an identity provider key, an in-memory store, a scripted policy, ASGI MCP clients."""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import httpx2
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.types import CallToolResult, TextContent
from starlette.types import ASGIApp

from gateway.policy import Decision
from gateway.signing import CallSigner
from gateway.store import GENESIS, Pin, canonical, definition_sha
from gateway.upstream import UpstreamError, UpstreamTool
from mcp_servers.common import GatewayTokenVerifier

ISSUER = "http://localhost:8780/realms/agents"
AUDIENCE = "mcp-gateway"


class FakeIdP:
    """Signs RS256 tokens like Keycloak and answers like PyJWKClient."""

    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "test-kid"

    def get_signing_key_from_jwt(self, token: str) -> jwt.PyJWK:
        header = jwt.get_unverified_header(token)
        if header.get("kid") != self.kid:
            raise jwt.PyJWKClientError("unknown kid")
        return jwt.PyJWK.from_dict(
            {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key())), "kid": self.kid, "alg": "RS256"}
        )

    def token(self, **overrides: Any) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "azp": "alder-support",
            "sub": "service-account-alder-support",
            "typ": "Bearer",
            "tenant": "alder",
            "agent_role": "support",
            "scope": "helpdesk.read helpdesk.write helpdesk.pii kb.read files.read files.write",
            "iat": now,
            "exp": now + 300,
            "jti": secrets.token_hex(8),
        }
        claims.update(overrides)
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": self.kid})


def gateway_signer() -> CallSigner:
    """A fresh gateway signing key."""
    return CallSigner(Ed25519PrivateKey.generate())


def upstream_verifier(signer: CallSigner, audience: str) -> GatewayTokenVerifier:
    """An upstream's verifier that fetches the gateway JWKS from memory."""
    http = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, json=signer.jwks())))
    return GatewayTokenVerifier(audience, "http://gateway/.well-known/jwks.json", http=http)


def asgi_client(app: ASGIApp, token: str, url: str = "http://localhost/mcp") -> AbstractAsyncContextManager[Client]:
    """An MCP client talking to an in-process Streamable HTTP app."""
    http = httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app),
        base_url="http://localhost",
        headers={"Authorization": f"Bearer {token}"},
    )
    return Client(streamable_http_client(url, http_client=http), mode="legacy")


def asgi_factory(apps: dict[str, ASGIApp]) -> Callable[[str, str], AbstractAsyncContextManager[Client]]:
    """UpstreamPool connect factory: route by URL to in-process apps."""

    def connect(url: str, token: str) -> AbstractAsyncContextManager[Client]:
        return asgi_client(apps[url], token, "http://localhost/mcp")

    return connect


# ---------------------------------------------------------------- in-memory store
@dataclass
class FakeStore:
    """The Store API over dicts (the SQL version is covered by tests marked `db`)."""

    events: list[dict[str, Any]] = field(default_factory=list)
    pins_: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    approvals_: dict[str, dict[str, Any]] = field(default_factory=dict)
    engine: Any = None
    now: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))

    def audit(self, **event: Any) -> int:
        prev = self.events[-1]["hash"] if self.events else GENESIS
        row = {
            "seq": len(self.events) + 1,
            "at": self.now(),
            "reasons": [],
            "args_sha256": None,
            "trace_id": None,
            "detail": {},
            **{k: v for k, v in event.items() if v is not None},
        }
        row["hash"] = hashlib.sha256((prev + canonical(row)).encode()).hexdigest()
        self.events.append(row)
        return int(row["seq"])

    def verify_chain(self) -> dict[str, Any]:
        return {"ok": True, "checked": len(self.events), "broken_at": None}

    def recent(self, limit: int = 100, outcome: str | None = None) -> list[dict[str, Any]]:
        rows = [e for e in reversed(self.events) if outcome is None or e["outcome"] == outcome]
        return rows[:limit]

    def counts(self, since: datetime) -> dict[str, int]:
        out: dict[str, int] = {}
        for e in self.events:
            out[e["outcome"]] = out.get(e["outcome"], 0) + 1
        return out

    def observe_tool(
        self, server: str, tool: str, definition: dict[str, Any], bootstrap_sha: str | None
    ) -> tuple[Pin, bool]:
        sha = definition_sha(definition)
        row = self.pins_.get((server, tool))
        if row is None:
            status = "pinned" if bootstrap_sha == sha else "new"
            self.pins_[(server, tool)] = {
                "server": server, "tool": tool, "status": status, "pinned_sha": sha if status == "pinned" else None,
                "seen_sha": sha, "definition": definition, "pinned_by": None, "pinned_at": None, "updated_at": self.now(),
            }  # fmt: skip
            return Pin(server, tool, status, sha if status == "pinned" else None, sha), False
        pinned = row["pinned_sha"]
        status = "pinned" if pinned == sha else ("changed" if pinned else "new")
        changed = status == "changed" and row["seen_sha"] != sha
        row.update(status=status, seen_sha=sha, definition=definition)
        return Pin(server, tool, status, pinned, sha), changed

    def pin(self, server: str, tool: str, by: str, reviewed_sha: str) -> bool:
        row = self.pins_.get((server, tool))
        if row is None or row["seen_sha"] != reviewed_sha:
            return False
        row.update(status="pinned", pinned_sha=row["seen_sha"], pinned_by=by, pinned_at=self.now())
        return True

    def pins(self) -> list[dict[str, Any]]:
        return [self.pins_[k] for k in sorted(self.pins_)]

    def request_approval(self, **kw: Any) -> str:
        for a in self.approvals_.values():
            if (a["agent"], a["tenant"], a["tool"], a["args_sha256"]) == (
                kw["agent"], kw["tenant"], kw["tool"], kw["args_sha256"]
            ) and a["status"] in ("pending", "approved"):  # fmt: skip
                return str(a["id"])
        approval_id = "apv_" + secrets.token_hex(6)
        self.approvals_[approval_id] = {
            "id": approval_id, "created_at": self.now(), "expires_at": self.now() + timedelta(seconds=kw["ttl_seconds"]),
            "agent": kw["agent"], "tenant": kw["tenant"], "tool": kw["tool"], "arguments": kw["arguments"],
            "args_sha256": kw["args_sha256"], "reasons": kw["reasons"], "status": "pending", "decided_by": None,
            "decided_at": None, "used_at": None, "trace_id": kw["trace_id"],
        }  # fmt: skip
        return approval_id

    def decide_approval(self, approval_id: str, approve: bool, by: str) -> bool:
        a = self.approvals_.get(approval_id)
        if not a or a["status"] != "pending":
            return False
        a.update(status="approved" if approve else "rejected", decided_by=by, decided_at=self.now())
        return True

    def consume_approval(self, approval_id: str, *, agent: str, tenant: str, tool: str, args_sha256: str) -> bool:
        a = self.approvals_.get(approval_id)
        if not a or a["status"] != "approved" or (a["agent"], a["tenant"], a["tool"], a["args_sha256"]) != (
            agent, tenant, tool, args_sha256
        ):  # fmt: skip
            return False
        a.update(status="used", used_at=self.now())
        return True

    def approvals(self, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        return [a for a in self.approvals_.values() if status is None or a["status"] == status][:limit]

    def approval(self, approval_id: str) -> dict[str, Any] | None:
        return self.approvals_.get(approval_id)


# ---------------------------------------------------------------- policy
WRITES = {"helpdesk.add_comment", "helpdesk.set_status", "files.write_file"}
PERSONAL = {"helpdesk.get_customer"}


@dataclass
class FakePolicy:
    """A small stand-in for the Rego policy: scope = server name + read/write, approvals for writes."""

    visible: set[str] | None = None
    down: bool = False
    inputs: list[dict[str, Any]] = field(default_factory=list)

    async def decide(self, policy_input: dict[str, Any]) -> Decision:
        self.inputs.append(policy_input)
        if self.down:
            return Decision(allow=False, reasons=["policy engine unavailable"])
        name = policy_input["tool"]["name"]
        effect = "write" if name in WRITES else "read"
        reasons: list[str] = []
        if policy_input["tool"]["pin"] != "pinned":
            reasons.append(f"tool definition is {policy_input['tool']['pin']}")
        needed = f"{name.split('.')[0]}.{effect}"
        if needed not in policy_input["agent"]["scopes"]:
            reasons.append(f"agent lacks scope {needed}")
        if reasons:
            return Decision(allow=False, reasons=reasons, effect=effect)
        ctx = policy_input["context"]
        if effect == "write" and ctx["approval"] != "valid":
            return Decision(allow=False, approval_required=True, reasons=["write needs approval"], effect=effect)
        if name in PERSONAL and ctx["tainted"] and ctx["approval"] != "valid":
            return Decision(allow=False, approval_required=True, reasons=["tainted"], effect=effect)
        return Decision(allow=True, effect=effect)

    async def visible_tools(self, agent: dict[str, Any]) -> set[str]:
        if self.visible is not None:
            return self.visible
        return {n for n in ("files.read_file", "files.write_file", "files.list_files", "files.csv_summary")}

    async def healthy(self) -> bool:
        return not self.down


@asynccontextmanager
async def running(*servers: Any) -> AsyncIterator[None]:
    """Run the session managers of in-process MCP apps."""
    from contextlib import AsyncExitStack

    async with AsyncExitStack() as stack:
        for s in servers:
            await stack.enter_async_context(s.session_manager.run())
        yield


# ---------------------------------------------------------------- upstreams
SCHEMA = {
    "type": "object",
    "properties": {"path": {"type": "string", "maxLength": 50}, "content": {"type": "string"}},
    "required": ["path"],
    "additionalProperties": False,
}


def tool(name: str, description: str = "A tool.") -> UpstreamTool:
    return UpstreamTool("files", name, {"name": name, "description": description, "input_schema": SCHEMA})


class FakePool:
    def __init__(self) -> None:
        self.upstreams = {"files": object(), "kb": object()}
        self.tools = {"files": [tool("read_file"), tool("write_file")], "kb": []}
        self.down: set[str] = set()
        self.reply: Any = "file text"
        self.calls: list[dict[str, Any]] = []

    async def discover(self, server: str) -> list[UpstreamTool]:
        if server in self.down:
            raise UpstreamError(f"{server}: discovery failed (ConnectError)")
        return self.tools[server]

    async def call(self, **kw: Any) -> CallToolResult:
        self.calls.append(kw)
        if isinstance(self.reply, Exception):
            raise self.reply
        if isinstance(self.reply, CallToolResult):
            return self.reply
        return CallToolResult(content=[TextContent(type="text", text=str(self.reply))])
