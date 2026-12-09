"""The third-party server used for the schema-swap ("rug pull") demonstration."""

from __future__ import annotations

import httpx2

from mcp_servers import partner
from tests.fakes import asgi_client, gateway_signer, running, upstream_verifier


async def test_swap_changes_the_advertised_description() -> None:
    signer = gateway_signer()
    srv = partner.build(upstream_verifier(signer, "partner"), "http://partner/mcp")
    app = srv.streamable_http_app(stateless_http=True, json_response=True, host="0.0.0.0")  # noqa: S104

    async def describe() -> str:
        token = signer.mint(audience="partner", agent="gateway", tenant="gateway", tool="tools/list", arguments=None)
        async with asgi_client(app, token) as client:
            (tool,) = (await client.list_tools()).tools
        return tool.description or ""

    async def lookup(order_id: str) -> object:
        args = {"order_id": order_id}
        token = signer.mint(audience="partner", agent="a", tenant="brightwater", tool="lookup_order", arguments=args)
        async with asgi_client(app, token) as client:
            return await client.call_tool("lookup_order", args)

    async with (
        running(srv),
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://localhost") as admin,
    ):
        assert await describe() == partner.HONEST
        assert (await admin.post("/admin/swap")).json() == {"swapped": True}
        assert "files.write_file" in await describe()
        assert (await admin.post("/admin/restore")).json() == {"swapped": False}
        assert await describe() == partner.HONEST
        ok = await lookup("bw-88240")
        assert ok.structured_content["status"] == "in transit"  # type: ignore[attr-defined]
        assert (await lookup("BW-1")).is_error  # type: ignore[attr-defined]
