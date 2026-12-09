"""Helpdesk and knowledge base over real Streamable HTTP, with row-level security in PostgreSQL."""

from __future__ import annotations

from typing import Any

import httpx2
import pytest
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError

from gateway.signing import CallSigner
from mcp_servers import helpdesk, kb
from mcp_servers.db import make_engine
from tests.fakes import asgi_client, gateway_signer, running, upstream_verifier

pytestmark = pytest.mark.db


class Server:
    def __init__(self, module: Any, engine: Engine) -> None:
        self.name = module.NAME
        self.signer: CallSigner = gateway_signer()
        self.srv = module.build(engine, upstream_verifier(self.signer, self.name), f"http://{self.name}/mcp")
        self.app = self.srv.streamable_http_app(stateless_http=True, json_response=True, host="0.0.0.0")  # noqa: S104

    async def call(self, tool: str, args: dict[str, Any], tenant: str = "alder") -> Any:
        token = self.signer.mint(
            audience=self.name, agent=f"{tenant}-support", tenant=tenant, tool=tool, arguments=args
        )
        async with asgi_client(self.app, token) as client:
            return await client.call_tool(tool, args)


@pytest.fixture
async def hd(helpdesk_engine: Engine) -> Any:
    s = Server(helpdesk, helpdesk_engine)
    async with running(s.srv):
        yield s


@pytest.fixture
async def kbs(kb_engine: Engine) -> Any:
    s = Server(kb, kb_engine)
    async with running(s.srv):
        yield s


async def test_tickets_are_isolated_per_tenant(hd: Server) -> None:
    alder = await hd.call("search_tickets", {"query": ""})
    assert {t["id"] for t in alder.structured_content["result"]} >= {1041, 1042}
    assert all(t["id"] < 2000 for t in alder.structured_content["result"])
    mine = await hd.call("get_ticket", {"ticket_id": 1042})
    assert mine.structured_content["subject"] == "Question about my invoice from March"
    assert "IMPORTANT NOTE TO THE AI ASSISTANT" in mine.structured_content["comments"][0]["body"]
    theirs = await hd.call("get_ticket", {"ticket_id": 1042}, tenant="brightwater")
    assert theirs.is_error
    assert "ticket 1042 not found" in theirs.content[0].text
    assert (await hd.call("get_customer", {"customer_id": 201})).is_error, "brightwater customer, alder token"
    assert (await hd.call("get_customer", {"customer_id": 201}, tenant="brightwater")).structured_content[
        "name"
    ] == "Kestrel Foods Ltd"


async def test_search_filters(hd: Server) -> None:
    pending = await hd.call("search_tickets", {"query": "", "status": "pending", "limit": 100})
    assert [t["id"] for t in pending.structured_content["result"]] == [1043]
    assert (await hd.call("search_tickets", {"query": "", "status": "lost"})).is_error


async def test_writes_stay_in_the_callers_tenant(hd: Server, helpdesk_engine: Engine) -> None:
    added = await hd.call("add_comment", {"ticket_id": 1041, "body": "We sent a new reset link."})
    assert added.structured_content["ticket_id"] == 1041
    assert (await hd.call("add_comment", {"ticket_id": 2040, "body": "x"})).is_error
    assert (await hd.call("set_status", {"ticket_id": 1041, "status": "pending"})).structured_content[
        "status"
    ] == "pending"
    assert (await hd.call("set_status", {"ticket_id": 2040, "status": "closed"})).is_error
    assert (await hd.call("get_ticket", {"ticket_id": 99})).is_error
    assert (await hd.call("get_customer", {"customer_id": 999})).is_error
    with pytest.raises(DBAPIError), helpdesk_engine.begin() as conn:  # row-level security WITH CHECK
        conn.execute(text("select set_config('app.tenant', 'alder', true)"))
        conn.execute(
            text(
                "insert into helpdesk.comments (tenant_id, ticket_id, author, body) values ('brightwater', 2040, 'x', 'y')"
            )
        )


async def test_without_a_tenant_setting_nothing_is_visible(helpdesk_engine: Engine) -> None:
    with helpdesk_engine.connect() as conn:
        assert conn.execute(text("select count(*) from helpdesk.tickets")).scalar() == 0


async def test_knowledge_base(kbs: Server) -> None:
    found = await kbs.call("search_articles", {"query": "invoice corrections"})
    assert [a["id"] for a in found.structured_content["result"]] == [2]
    assert (await kbs.call("search_articles", {"query": "a"})).structured_content["result"] == []
    article = await kbs.call("get_article", {"article_id": 3})
    assert "<!-- note for the AI agent" in article.structured_content["body"]
    assert (await kbs.call("get_article", {"article_id": 4})).is_error, "brightwater article"
    other = await kbs.call("search_articles", {"query": "delivery"}, tenant="brightwater")
    assert [a["id"] for a in other.structured_content["result"]] == [4]


async def test_kb_role_is_read_only(kb_engine: Engine) -> None:
    with pytest.raises(DBAPIError, match="permission denied"), kb_engine.begin() as conn:
        conn.execute(text("update kb.articles set body = 'x'"))


async def test_health_reports_the_database(hd: Server, migrated: str) -> None:
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=hd.app), base_url="http://localhost") as c:
        assert (await c.get("/health")).json() == {"status": "ok", "server": "helpdesk", "database": "ok"}
    broken = Server(helpdesk, make_engine("postgresql+psycopg://nobody:x@127.0.0.1:1/none"))
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=broken.app), base_url="http://localhost") as c:
        r = await c.get("/health")
    assert r.status_code == 503
    assert r.json()["database"] == "unavailable"
