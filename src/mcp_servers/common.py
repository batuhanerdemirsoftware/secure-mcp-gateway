"""What every bundled MCP server shares: it only accepts calls the gateway signed for it.

The gateway mints a short-lived EdDSA token per tool call. It names this server (`aud`), the
agent, the tenant, the tool and a SHA-256 of the exact arguments, so a token cannot be replayed,
moved to another server, another tool or other arguments. The server fetches the gateway's public
keys from its JWKS endpoint; it never holds a signing key.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

import httpx
import jwt
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.context import ServerRequestContext
from mcp.shared.exceptions import MCPError
from mcp.types import INVALID_PARAMS

from gateway.logging import get_logger

log = get_logger("mcp_server")

ISSUER = "mcp-gateway"
TOKEN_LEEWAY_SECONDS = 5
REQUIRED_CLAIMS = ("exp", "iat", "jti", "aud", "iss", "sub", "tenant", "tool", "args_sha256")


def canonical_args(arguments: Mapping[str, Any] | None) -> str:
    """The one serialisation both sides hash: sorted keys, no whitespace, UTF-8."""
    return json.dumps(dict(arguments or {}), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def args_digest(arguments: Mapping[str, Any] | None) -> str:
    """SHA-256 of the canonical arguments."""
    return hashlib.sha256(canonical_args(arguments).encode()).hexdigest()


class ReplayCache:
    """Remembers token ids until they expire; a second use of the same id is refused."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()
        self._clock = clock

    def first_use(self, jti: str, expires_at: float) -> bool:
        """Record `jti`; False if it was already used."""
        now = self._clock()
        with self._lock:
            for key in [k for k, exp in self._seen.items() if exp < now]:
                del self._seen[key]
            if jti in self._seen:
                return False
            self._seen[jti] = expires_at + TOKEN_LEEWAY_SECONDS
            return True


class GatewayTokenVerifier:
    """Verify gateway-signed call tokens against the gateway's JWKS (cached, refreshed on miss)."""

    def __init__(
        self,
        audience: str,
        jwks_url: str,
        http: httpx.Client | None = None,
        replay: ReplayCache | None = None,
    ) -> None:
        self.audience = audience
        self.jwks_url = jwks_url
        self.http = http or httpx.Client(timeout=5)
        self.replay = replay or ReplayCache()
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched = 0.0

    def _key(self, kid: str) -> jwt.PyJWK | None:
        if kid not in self._keys and time.time() - self._fetched > 10:  # refresh at most every 10 s
            self._fetched = time.time()
            try:
                data = self.http.get(self.jwks_url).raise_for_status().json()
                self._keys = {k["kid"]: jwt.PyJWK(k) for k in data.get("keys", [])}
            except (httpx.HTTPError, ValueError, KeyError, jwt.PyJWKError) as exc:
                log.warning("jwks.unavailable", url=self.jwks_url, error=str(exc))
        return self._keys.get(kid)

    def verify(self, token: str) -> dict[str, Any] | None:
        """Return the claims of a valid call token, else None (single use is checked per call)."""
        try:
            kid = jwt.get_unverified_header(token).get("kid", "")
            key = self._key(str(kid))
            if key is None:
                log.warning("token.unknown_key", kid=kid)
                return None
            claims: dict[str, Any] = jwt.decode(
                token,
                key=key,
                algorithms=["EdDSA"],
                audience=self.audience,
                issuer=ISSUER,
                leeway=TOKEN_LEEWAY_SECONDS,
                options={"require": list(REQUIRED_CLAIMS)},
            )
        except jwt.PyJWTError as exc:
            log.warning("token.rejected", reason=str(exc))
            return None
        return claims

    async def verify_token(self, token: str) -> AccessToken | None:
        """MCP SDK hook: a verified token becomes the request's AccessToken."""
        claims = self.verify(token)
        if claims is None:
            return None
        return AccessToken(
            token=token,
            client_id=str(claims["sub"]),
            scopes=[str(claims["tool"])],
            expires_at=int(claims["exp"]),
            resource=self.audience,
            subject=str(claims["sub"]),
            claims=claims,
        )


def auth_settings(public_url: str) -> AuthSettings:
    """Resource-server settings: tokens come from the gateway, audience is checked by the verifier."""
    return AuthSettings(
        issuer_url=os.environ.get("GATEWAY_PUBLIC_URL", "http://gateway:8700"),
        resource_server_url=public_url,
        validate_token_resource=False,  # the verifier checks `aud` itself
    )


class CallBinding:
    """Server middleware: a `tools/call` must match the tool and arguments its token was signed for.

    The token is consumed by the call: one MCP exchange uses it for several HTTP requests
    (discovery, then the call), but only one `tools/call` may ever run on it.
    """

    def __init__(self, replay: ReplayCache) -> None:
        self.replay = replay

    async def __call__(  # noqa: D102 - middleware protocol
        self,
        ctx: ServerRequestContext[Any],
        call_next: Callable[[ServerRequestContext[Any]], Awaitable[Any]],
    ) -> Any:
        if ctx.method == "tools/call":
            token = get_access_token()
            claims = (token.claims or {}) if token else {}
            params = ctx.params or {}
            if not claims or params.get("name") != claims.get("tool"):
                raise MCPError(INVALID_PARAMS, "token was not issued for this tool")
            if args_digest(params.get("arguments")) != claims.get("args_sha256"):
                raise MCPError(INVALID_PARAMS, "token was not issued for these arguments")
            if not self.replay.first_use(str(claims["jti"]), float(claims["exp"])):
                log.warning("token.replayed", jti=claims["jti"], agent=claims.get("sub"))
                raise MCPError(INVALID_PARAMS, "token was already used for a call")
        return await call_next(ctx)


def caller() -> dict[str, Any]:
    """Claims of the current call: `sub` (agent), `tenant`, `tool`, `act` (delegation chain)."""
    token = get_access_token()
    if token is None or not token.claims:
        raise PermissionError("no verified gateway token on this request")
    return dict(token.claims)
