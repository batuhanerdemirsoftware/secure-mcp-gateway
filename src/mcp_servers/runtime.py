"""Process plumbing shared by the bundled MCP servers: health route, tracing, uvicorn."""

from __future__ import annotations

import os

from mcp.server.mcpserver import MCPServer
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from starlette.requests import Request
from starlette.responses import JSONResponse

from gateway.logging import configure_logging
from gateway.telemetry import init_tracing


def health_route(srv: MCPServer, name: str, engine: Engine | None = None) -> None:
    """`GET /health`: 200 when the server (and its database, if any) can answer, else 503."""

    @srv.custom_route("/health", methods=["GET"])  # type: ignore[untyped-decorator]
    async def health(_: Request) -> JSONResponse:
        body = {"status": "ok", "server": name}
        if engine is not None:
            try:
                with engine.connect() as conn:
                    conn.execute(text("select 1"))
                body["database"] = "ok"
            except SQLAlchemyError:
                return JSONResponse({**body, "status": "degraded", "database": "unavailable"}, 503)
        return JSONResponse(body)


def serve(srv: MCPServer, port: int) -> None:  # pragma: no cover - runs the process
    """Serve over stateless Streamable HTTP with JSON responses (one request, one answer)."""
    import uvicorn

    configure_logging(os.environ.get("LOG_LEVEL", "INFO"), os.environ.get("LOG_FORMAT", "json"))
    init_tracing(srv.name or "mcp-server")
    app = srv.streamable_http_app(stateless_http=True, json_response=True, host="0.0.0.0")  # noqa: S104
    uvicorn.run(app, host="0.0.0.0", port=port, log_config=None)  # noqa: S104 - container port
