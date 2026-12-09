"""`agents "<request>"`: run the multi-agent demo against the gateway."""

from __future__ import annotations

import argparse
import os
import sys

import anyio

from agents.client import GatewaySession, TokenSource, short
from agents.graph import Event, Team, run
from agents.planner import GeminiPlanner, Planner, ScriptedPlanner

DEFAULT_REQUEST = (
    "Handle ticket 1042 for Alder & Finch Dental, check the knowledge-base guidance on invoice "
    "corrections, and write the Q4 activity summary report."
)
TENANT = "alder"
ROLES = ("support", "research", "reporting")
MARK = {"allowed": "✓", "planned": "→", "started": "→", "waiting": "…", "approval_required": "⏸"}


def _secret(client_id: str) -> str:
    name = client_id.upper().replace("-", "_") + "_SECRET"
    value = os.environ.get(name, "")
    if not value:
        raise SystemExit(f"{name} is not set")
    return value


def _inner(note: str) -> str:
    """Show the data inside the gateway's untrusted-data label, not the label itself."""
    if "<untrusted-data" in note:
        head, _, rest = note.partition("<untrusted-data")
        note = head.split("[gateway]")[0] + rest.partition(">")[2].strip()
    return " ".join(note.split())


def printer(event: Event) -> None:
    """Print one transcript line."""
    mark = MARK.get(event["outcome"], "✗")
    tool = "" if event["tool"] == "-" else f" {event['tool']}({short(event['arguments'], 60)})"
    print(f"{mark} [{event['agent']}]{tool} {event['outcome']} · {short(_inner(event['note']), 110)}", flush=True)


def main(argv: list[str] | None = None) -> int:  # pragma: no cover - process entry point
    """Command line."""
    parser = argparse.ArgumentParser(prog="agents", description=__doc__)
    parser.add_argument("request", nargs="?", default=DEFAULT_REQUEST)
    parser.add_argument("--wait-for-approval", type=float, default=0.0, metavar="SECONDS",
                        help="keep re-presenting held calls until a person decides (0 = do not wait)")  # fmt: skip
    parser.add_argument(
        "--careful", action="store_true", help="the offline planner ignores instructions in tool output"
    )
    args = parser.parse_args(argv)

    from gateway.logging import configure_logging
    from gateway.telemetry import init_tracing

    configure_logging("WARNING", "console")
    provider = init_tracing("agents")
    url = os.environ.get("AGENTS_GATEWAY_URL", "http://gateway:8700/mcp")
    token_url = os.environ.get("AGENTS_TOKEN_URL", "http://keycloak:8080/realms/agents/protocol/openid-connect/token")

    def session(role: str) -> GatewaySession:
        cid = f"{TENANT}-{role}"
        return GatewaySession(url, TokenSource(token_url, cid, _secret(cid)))

    key = os.environ.get("GEMINI_API_KEY", "")
    planner: Planner = (
        GeminiPlanner(key, os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")) if key
        else ScriptedPlanner(obey_injections=not args.careful)
    )  # fmt: skip
    team = Team(
        coordinator=session("coordinator"),
        specialists={r: session(r) for r in ROLES},
        planner=planner,
        approval_wait_seconds=args.wait_for_approval,
        printer=printer,
    )
    print(f"request: {args.request}\nplanner: {type(planner).__name__}\n", flush=True)
    try:
        anyio.run(run, team, args.request)
    finally:
        if provider is not None:
            provider.force_flush()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
