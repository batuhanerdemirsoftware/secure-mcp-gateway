"""`gateway serve` runs the gateway; `gateway pins export` writes the current tool fingerprints."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from gateway.settings import GatewaySettings


def build(settings: GatewaySettings) -> Any:  # pragma: no cover - wiring, exercised by the stack
    """Assemble the gateway from settings."""
    from pydantic import SecretStr

    from gateway.core import Gateway
    from gateway.guards import RateLimiter, TaintTracker
    from gateway.identity import AgentTokenVerifier
    from gateway.logging import get_logger
    from gateway.mcp_app import build_mcp_app, build_mcp_server
    from gateway.policy import PolicyClient
    from gateway.signing import CallSigner, load_or_create_key, load_or_create_secret
    from gateway.store import Store
    from gateway.upstream import UpstreamPool, load_upstreams
    from gateway.web import create_app, weak_secret
    from mcp_servers.db import make_engine

    signer = CallSigner(load_or_create_key(settings.signing_key_file), settings.call_token_ttl_seconds)
    if weak_secret(settings.session_secret.get_secret_value()):
        # never sign dashboard sessions with a published placeholder: use a generated, persisted secret
        get_logger("gateway").warning(
            "session_secret.generated", reason="GATEWAY_SESSION_SECRET is empty or a placeholder"
        )
        settings.session_secret = SecretStr(
            load_or_create_secret(settings.signing_key_file.with_name("session-secret"))
        )
    pins = json.loads(settings.pins_file.read_text()) if settings.pins_file.exists() else {}
    gateway = Gateway(
        store=Store(make_engine(settings.database_url)),
        policy=PolicyClient(settings.opa_url),
        pool=UpstreamPool(load_upstreams(settings.upstreams_file), signer, settings.upstream_timeout_seconds),
        limiter=RateLimiter(settings.rate_limit_calls, settings.rate_limit_window_seconds),
        taint=TaintTracker(settings.taint_ttl_seconds),
        bootstrap_pins=pins.get("tools", {}),
        max_output_bytes=settings.max_output_bytes,
        approval_ttl_seconds=settings.approval_ttl_seconds,
        catalog_max_age_seconds=settings.catalog_max_age_seconds,
    )
    verifier = AgentTokenVerifier(
        settings.oidc_issuer, settings.oidc_jwks_url, settings.audience, settings.max_token_age_seconds
    )
    server = build_mcp_server(gateway)
    mcp_app = build_mcp_app(server, verifier, settings.public_url, settings.oidc_issuer)
    return create_app(settings, gateway, signer, server, mcp_app), gateway


def main(argv: list[str] | None = None) -> int:  # pragma: no cover - process entry point
    """Command line."""
    parser = argparse.ArgumentParser(prog="gateway")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="run the gateway")
    serve.add_argument("--host", default="0.0.0.0")  # noqa: S104 - container port
    serve.add_argument("--port", type=int, default=8700)
    pins = sub.add_parser("pins", help="tool fingerprints")
    pins.add_argument("action", choices=["export"])
    args = parser.parse_args(argv)

    settings = GatewaySettings()
    from gateway.logging import configure_logging

    configure_logging(settings.log_level, settings.log_format)
    if args.command == "serve":
        import uvicorn

        from gateway.telemetry import init_tracing

        init_tracing("gateway")
        app, _ = build(settings)
        uvicorn.run(app, host=args.host, port=args.port, log_config=None, proxy_headers=False)
        return 0
    import anyio

    from gateway.store import definition_sha

    _, gateway = build(settings)

    async def export() -> dict[str, str]:
        out: dict[str, str] = {}
        for server in gateway.pool.upstreams:
            for tool in await gateway.pool.discover(server):
                out[tool.qualified] = definition_sha(tool.definition)
        return out

    json.dump({"tools": anyio.run(export)}, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
