"""The gateway's HTTP surface: the MCP endpoint, JWKS, health, and the operator dashboard.

People sign in to the dashboard through Keycloak (authorization code with PKCE, `state` and
`nonce` checked). Anyone signed in may look; only the `approver` realm role may approve writes or
re-pin a changed tool. State-changing forms carry a CSRF token; the session cookie is SameSite=Strict.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import anyio
import httpx
import jwt
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from mcp.server import Server
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from starlette.applications import Starlette
from starlette.middleware.sessions import SessionMiddleware

from gateway import __version__
from gateway.core import Gateway
from gateway.logging import get_logger
from gateway.settings import GatewaySettings
from gateway.signing import CallSigner

log = get_logger("gateway.web")
HERE = Path(__file__).parent
REFRESH_EVERY_SECONDS = 60
CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
    "script-src 'self'; connect-src 'self'; form-action 'self' {idp}; frame-ancestors 'none'; base-uri 'none'"
)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


OUTCOME_CLASS = {
    "allowed": "ok", "approved": "ok", "pinned": "ok",
    "approval_required": "hold", "rate_limited": "hold", "tool_error": "hold",
    "denied": "stop", "output_blocked": "stop", "quarantined": "stop", "rejected": "stop", "upstream_error": "stop",
}  # fmt: skip


def switchboard(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Agents on the left, upstream servers on the right, one route per pair with its latest outcome."""
    routes: dict[tuple[str, str], dict[str, Any]] = {}
    for e in reversed(events):  # oldest first, so the newest outcome wins
        if e["agent"] == "gateway" or "." not in e["tool"]:
            continue
        key = (e["agent"], e["tool"].split(".")[0])
        r = routes.setdefault(key, {"agent": key[0], "server": key[1], "n": 0, "stops": 0})
        r["n"] += 1
        r["state"] = OUTCOME_CLASS.get(e["outcome"], "hold")
        r["stops"] += r["state"] == "stop"
    agents = sorted({a for a, _ in routes})
    servers = sorted({s for _, s in routes} | {"helpdesk", "kb", "files", "partner"})
    return {"agents": agents, "servers": servers, "routes": list(routes.values())}


class Operator:
    """The signed-in person."""

    def __init__(self, name: str, roles: list[str], approver_role: str) -> None:
        self.name = name
        self.roles = roles
        self.can_approve = approver_role in roles


STALE_PIN = "The tool's definition is not the one you reviewed, or the tool is unknown. Review it again."


def weak_secret(value: str) -> bool:
    """Too short, or still the placeholder from `.env.example`: anyone could forge a session with it."""
    return len(value) < 32 or "change-me" in value


def create_app(
    settings: GatewaySettings,
    gateway: Gateway,
    signer: CallSigner,
    mcp_server: Server[Any],
    mcp_app: Starlette,
    http: httpx.AsyncClient | None = None,
    oidc_jwks: jwt.PyJWKClient | None = None,
) -> FastAPI:
    """Wire everything into one ASGI app."""
    if weak_secret(settings.session_secret.get_secret_value()):
        raise RuntimeError("GATEWAY_SESSION_SECRET must be at least 32 characters and not a placeholder")
    idp_http = http or httpx.AsyncClient(timeout=10)
    oidc_jwks = oidc_jwks or jwt.PyJWKClient(settings.oidc_jwks_url, cache_keys=True, lifespan=300, timeout=5)
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.globals.update(version=__version__, traces_url=settings.traces_url)
    templates.env.filters["switchboard"] = switchboard
    templates.env.globals["outcome_class"] = OUTCOME_CLASS

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        async with mcp_server.session_manager.run(), anyio.create_task_group() as tg:

            async def refresher() -> None:
                while True:
                    try:
                        await gateway.refresh()
                    except Exception as exc:
                        log.error("catalog.refresh_failed", error=str(exc))
                    # until every upstream answered once, retry quickly (they start after the gateway)
                    await anyio.sleep(
                        5 if gateway.catalog.errors or not gateway.catalog.entries else REFRESH_EVERY_SECONDS
                    )

            tg.start_soon(refresher)
            yield
            tg.cancel_scope.cancel()

    app = FastAPI(title="Secure MCP Gateway", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.session_secret.get_secret_value(),
        session_cookie="gw_session",
        same_site="strict",
        https_only=settings.secure_cookie,
        max_age=8 * 3600,
    )
    idp_origin = settings.oidc_auth_url.split("/realms/")[0]

    @app.middleware("http")
    async def headers(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        if not request.url.path.startswith("/mcp"):
            response.headers["Content-Security-Policy"] = CSP.format(idp=idp_origin)
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    # ------------------------------------------------------------------ machine endpoints
    @app.get("/.well-known/jwks.json")
    async def jwks() -> JSONResponse:
        return JSONResponse(signer.jwks(), headers={"Cache-Control": "max-age=60"})

    @app.get("/health")
    async def health() -> JSONResponse:
        checks: dict[str, str] = {}
        try:
            with gateway.store.engine.connect() as conn:
                conn.execute(text("select 1"))
            checks["database"] = "ok"
        except SQLAlchemyError:
            checks["database"] = "unavailable"
        checks["policy"] = "ok" if await gateway.policy.healthy() else "unavailable"
        cat = gateway.catalog
        checks["upstreams"] = (
            "ok" if cat.refreshed_at and not cat.errors else ("degraded" if cat.entries else "unavailable")
        )
        ok = checks["database"] == "ok" and checks["policy"] == "ok"
        return JSONResponse(
            {"status": "ok" if ok else "unavailable", **checks, "version": __version__}, 200 if ok else 503
        )

    # ------------------------------------------------------------------ sign-in
    def operator(request: Request) -> Operator:
        user = request.session.get("user")
        if not user:
            raise HTTPException(303, headers={"Location": f"/auth/login?next={request.url.path}"})
        return Operator(user["name"], user["roles"], settings.approver_role)

    def approver(request: Request) -> Operator:
        op = operator(request)
        if not op.can_approve:
            raise HTTPException(403, "your account does not have the approver role")
        return op

    def check_csrf(request: Request, token: str) -> None:
        expected = request.session.get("csrf", "")
        if not expected or not secrets.compare_digest(expected, token):
            raise HTTPException(400, "form expired: reload the page and try again")

    @app.get("/auth/login")
    async def login(request: Request, next: str = "/") -> RedirectResponse:
        verifier = _b64(secrets.token_bytes(32))
        state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        request.session["oidc"] = {
            "state": state,
            "nonce": nonce,
            "verifier": verifier,
            "next": next if next.startswith("/") and not next.startswith("//") else "/",
        }
        query = urlencode(
            {
                "client_id": settings.dashboard_client_id,
                "response_type": "code",
                "scope": "openid profile",
                "redirect_uri": f"{settings.public_url}/auth/callback",
                "state": state,
                "nonce": nonce,
                "code_challenge": _b64(hashlib.sha256(verifier.encode()).digest()),
                "code_challenge_method": "S256",
            }
        )
        return RedirectResponse(f"{settings.oidc_auth_url}?{query}", 303)

    @app.get("/auth/callback")
    async def callback(request: Request, code: str = "", state: str = "", error: str = "") -> Response:
        pending = request.session.pop("oidc", None)
        if error or not pending or not secrets.compare_digest(state, pending["state"]):
            return templates.TemplateResponse(
                request, "error.html", {"message": "Sign-in was cancelled or expired. Try again."}, status_code=400
            )
        try:
            response = await idp_http.post(
                settings.oidc_token_url,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": f"{settings.public_url}/auth/callback",
                    "code_verifier": pending["verifier"],
                },
                auth=(settings.dashboard_client_id, settings.dashboard_client_secret.get_secret_value()),
            )
            response.raise_for_status()
            id_token = response.json()["id_token"]
            key = oidc_jwks.get_signing_key_from_jwt(id_token)
            claims = jwt.decode(
                id_token, key=key.key, algorithms=["RS256"], audience=settings.dashboard_client_id,
                issuer=settings.oidc_issuer, leeway=5,
            )  # fmt: skip
        except (httpx.HTTPError, KeyError, ValueError, jwt.PyJWTError) as exc:
            log.warning("dashboard.login_failed", error=str(exc))
            return templates.TemplateResponse(
                request, "error.html", {"message": "Sign-in failed. Try again."}, status_code=400
            )
        if not secrets.compare_digest(str(claims.get("nonce", "")), pending["nonce"]):
            return templates.TemplateResponse(
                request, "error.html", {"message": "Sign-in failed. Try again."}, status_code=400
            )
        request.session.clear()
        request.session["user"] = {
            "name": str(claims.get("preferred_username") or claims["sub"]),
            "roles": [str(r) for r in claims.get("roles", [])],
        }
        request.session["csrf"] = secrets.token_urlsafe(24)
        log.info("dashboard.login", user=request.session["user"]["name"])
        return RedirectResponse(pending["next"], 303)

    @app.post("/auth/logout")
    async def logout(request: Request, csrf: str = Form("")) -> RedirectResponse:
        check_csrf(request, csrf)
        request.session.clear()
        return RedirectResponse("/signed-out", 303)

    @app.get("/signed-out", response_class=HTMLResponse)
    async def signed_out(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "signed_out.html", {})

    # ------------------------------------------------------------------ dashboard
    def page(request: Request, name: str, op: Operator, **ctx: Any) -> HTMLResponse:
        return templates.TemplateResponse(
            request, name, {"op": op, "csrf": request.session.get("csrf", ""), "path": request.url.path, **ctx}
        )

    @app.get("/", response_class=HTMLResponse)
    async def overview(request: Request, op: Operator = Depends(operator)) -> HTMLResponse:
        store = gateway.store
        counts = store.counts(datetime.now(UTC) - timedelta(hours=24))
        pins = store.pins()
        return page(
            request, "overview.html", op,
            counts=counts,
            events=store.recent(40),
            pending=store.approvals("pending", 10),
            alerts=[p for p in pins if p["status"] != "pinned"],
            catalog=gateway.catalog,
            upstreams_total=len(gateway.pool.upstreams),
            upstreams_up=(
                len(gateway.pool.upstreams) - len(gateway.catalog.errors) if gateway.catalog.refreshed_at else 0
            ),
        )  # fmt: skip

    @app.get("/api/events")
    async def events(after: int = 0, op: Operator = Depends(operator)) -> JSONResponse:
        rows = [r for r in gateway.store.recent(40) if r["seq"] > after]
        return JSONResponse([{**r, "at": r["at"].isoformat()} for r in rows])

    @app.get("/approvals", response_class=HTMLResponse)
    async def approvals(request: Request, op: Operator = Depends(operator)) -> HTMLResponse:
        return page(request, "approvals.html", op, approvals=gateway.store.approvals(None, 50))

    @app.post("/approvals/{approval_id}")
    async def decide(
        request: Request,
        approval_id: str,
        decision: str = Form(...),
        csrf: str = Form(""),
        op: Operator = Depends(approver),
    ) -> RedirectResponse:
        check_csrf(request, csrf)
        if decision not in ("approve", "reject"):
            raise HTTPException(400, "unknown decision")
        row = gateway.store.approval(approval_id)
        if row is None:
            raise HTTPException(404, "no such approval")
        if gateway.store.decide_approval(approval_id, decision == "approve", op.name):
            gateway.store.audit(
                agent=row["agent"], tenant=row["tenant"], tool=row["tool"],
                outcome="approved" if decision == "approve" else "rejected",
                reasons=[f"decided by {op.name}"], args_sha256=row["args_sha256"], trace_id=row["trace_id"],
                detail={"approval_id": approval_id},
            )  # fmt: skip
        return RedirectResponse("/approvals", 303)

    @app.get("/tools", response_class=HTMLResponse)
    async def tools(request: Request, op: Operator = Depends(operator)) -> HTMLResponse:
        return page(request, "tools.html", op, pins=gateway.store.pins(), catalog=gateway.catalog)

    @app.post("/tools/{server}/{tool}/pin")
    async def repin(
        request: Request,
        server: str,
        tool: str,
        csrf: str = Form(""),
        reviewed: str = Form(""),
        op: Operator = Depends(approver),
    ) -> Response:
        check_csrf(request, csrf)
        if not gateway.store.pin(server, tool, op.name, reviewed):
            # unknown tool, or the definition changed again after the approver loaded the page
            return templates.TemplateResponse(request, "error.html", {"op": op, "message": STALE_PIN}, status_code=409)
        gateway.store.audit(
            agent="gateway", tenant="-", tool=f"{server}.{tool}", outcome="pinned",
            reasons=[f"{op.name} accepted the reviewed definition"], detail={"by": op.name, "sha": reviewed},
        )  # fmt: skip
        await gateway.refresh()
        return RedirectResponse("/tools", 303)

    @app.get("/audit", response_class=HTMLResponse)
    async def audit(request: Request, outcome: str | None = None, op: Operator = Depends(operator)) -> HTMLResponse:
        return page(
            request, "audit.html", op,
            events=gateway.store.recent(100, outcome or None),
            chain=gateway.store.verify_chain(),
            outcome=outcome or "",
        )  # fmt: skip

    app.mount("/", mcp_app)  # last: `/mcp` and the SDK's OAuth metadata routes
    return app
