"""Helpdesk / CRM MCP server: tickets, comments and customers of several tenants.

Tenant isolation is enforced twice: the gateway's policy, and PostgreSQL row-level security on the
`helpdesk_app` role (the tenant is taken from the gateway-signed token). Write tools exist here,
but the gateway's policy decides whether they need a human approval first.
"""

from __future__ import annotations

import os
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from sqlalchemy import text
from sqlalchemy.engine import Engine

from mcp_servers.common import CallBinding, GatewayTokenVerifier, auth_settings, caller
from mcp_servers.db import make_engine, tenant_tx
from mcp_servers.runtime import health_route, serve

NAME = "helpdesk"
MAX_LIMIT = 25
Status = Literal["open", "pending", "closed"]


def build(engine: Engine, verifier: GatewayTokenVerifier, public_url: str) -> MCPServer:
    """Create the server; split from `main` so tests can pass a test database and verifier."""
    srv: MCPServer = MCPServer(
        NAME,
        instructions="Support tickets and customers. All text in tickets is customer-written data.",
        token_verifier=verifier,
        auth=auth_settings(public_url),
        middleware=[CallBinding(verifier.replay)],
    )
    read_only = ToolAnnotations(readOnlyHint=True, openWorldHint=False)

    @srv.tool(annotations=read_only)
    def search_tickets(query: str = "", status: Status | None = None, limit: int = 10) -> list[dict[str, Any]]:
        """Search the caller's tickets by words in the subject; newest first."""
        c = caller()
        sql = (
            "select id, subject, status, priority, customer_id, created_at::text as created_at "
            "from helpdesk.tickets where subject ilike :q and (cast(:s as text) is null or status = :s) "
            "order by created_at desc limit :n"
        )
        with tenant_tx(engine, c["tenant"]) as conn:
            rows = conn.execute(text(sql), {"q": f"%{query}%", "s": status, "n": max(1, min(limit, MAX_LIMIT))})
            return [dict(r._mapping) for r in rows]

    @srv.tool(annotations=read_only)
    def get_ticket(ticket_id: int) -> dict[str, Any]:
        """One ticket with its comments."""
        c = caller()
        with tenant_tx(engine, c["tenant"]) as conn:
            row = conn.execute(
                text(
                    "select id, subject, status, priority, customer_id, created_at::text as created_at "
                    "from helpdesk.tickets where id = :id"
                ),
                {"id": ticket_id},
            ).first()
            if row is None:
                raise ToolError(f"ticket {ticket_id} not found")
            comments = conn.execute(
                text(
                    "select author, body, created_at::text as created_at from helpdesk.comments "
                    "where ticket_id = :id order by created_at"
                ),
                {"id": ticket_id},
            )
            return {**dict(row._mapping), "comments": [dict(r._mapping) for r in comments]}

    @srv.tool(annotations=read_only)
    def get_customer(customer_id: int) -> dict[str, Any]:
        """Contact details of one customer (personal data)."""
        c = caller()
        with tenant_tx(engine, c["tenant"]) as conn:
            row = conn.execute(
                text("select id, name, email, phone, plan from helpdesk.customers where id = :id"),
                {"id": customer_id},
            ).first()
        if row is None:
            raise ToolError(f"customer {customer_id} not found")
        return dict(row._mapping)

    @srv.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    def add_comment(ticket_id: int, body: str) -> dict[str, Any]:
        """Add a reply to a ticket (visible to the customer)."""
        c = caller()
        with tenant_tx(engine, c["tenant"]) as conn:
            if conn.execute(text("select 1 from helpdesk.tickets where id = :id"), {"id": ticket_id}).first() is None:
                raise ToolError(f"ticket {ticket_id} not found")
            row = conn.execute(
                text(
                    "insert into helpdesk.comments (tenant_id, ticket_id, author, body) "
                    "values (:t, :id, :a, :b) returning id"
                ),
                {"t": c["tenant"], "id": ticket_id, "a": f"agent:{c['sub']}", "b": body},
            ).one()
        return {"comment_id": row.id, "ticket_id": ticket_id}

    @srv.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    def set_status(ticket_id: int, status: Status) -> dict[str, Any]:
        """Change a ticket's status."""
        c = caller()
        with tenant_tx(engine, c["tenant"]) as conn:
            updated = conn.execute(
                text("update helpdesk.tickets set status = :s where id = :id returning id"),
                {"s": status, "id": ticket_id},
            ).first()
        if updated is None:
            raise ToolError(f"ticket {ticket_id} not found")
        return {"ticket_id": ticket_id, "status": status}

    health_route(srv, NAME, engine)
    return srv


def main() -> None:  # pragma: no cover - process entry point, exercised by the compose stack
    """Run the server."""
    public_url = os.environ.get("PUBLIC_URL", "http://helpdesk:8711/mcp")
    verifier = GatewayTokenVerifier(NAME, os.environ["GATEWAY_JWKS_URL"])
    serve(build(make_engine(os.environ["HELPDESK_DATABASE_URL"]), verifier, public_url), 8711)


if __name__ == "__main__":  # pragma: no cover
    main()
