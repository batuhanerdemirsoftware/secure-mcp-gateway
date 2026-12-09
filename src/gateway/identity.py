"""Agent identity: OAuth 2.1 access tokens from Keycloak, checked on every MCP request.

Each agent is its own OIDC client (client-credentials grant). Its token must be signed by the realm,
issued for the audience `mcp-gateway`, unexpired, recent, of type Bearer, and carry the agent's
tenant. The client id (`azp`) is the agent's identity; its scopes are what it was granted, and the
policy decides per call what those scopes allow.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

import jwt
from mcp.server.auth.provider import AccessToken

from gateway.logging import get_logger

log = get_logger("gateway.identity")
JWKS_REFETCH_SECONDS = 10.0


@dataclass(frozen=True)
class Agent:
    """The verified caller."""

    client_id: str
    tenant: str
    role: str
    scopes: frozenset[str]
    token_id: str
    expires_at: int
    claims: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)


class AgentTokenVerifier:
    """Verify Keycloak access tokens (RS256 via the realm's JWKS)."""

    def __init__(
        self,
        issuer: str,
        jwks_url: str,
        audience: str,
        max_age_seconds: int = 900,
        jwks: jwt.PyJWKClient | None = None,
    ) -> None:
        self.issuer = issuer
        self.audience = audience
        self.max_age = max_age_seconds
        self.jwks = jwks or jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=300, timeout=5)
        self._known_kids: set[str | None] = set()
        self._unknown_kid_at = -JWKS_REFETCH_SECONDS

    def agent(self, token: str) -> Agent | None:
        """The agent behind `token`, or None (and a log line saying why)."""
        try:
            if jwt.get_unverified_header(token).get("kid") not in self._known_kids:
                # an unknown key id makes the JWKS client refetch: allow that at most every few seconds
                now = time.monotonic()
                if now - self._unknown_kid_at < JWKS_REFETCH_SECONDS:
                    log.warning("agent_token.rejected", reason="unknown signing key (refetch throttled)")
                    return None
                self._unknown_kid_at = now
            key = self.jwks.get_signing_key_from_jwt(token)
            self._known_kids.add(key.key_id)
            claims: dict[str, Any] = jwt.decode(
                token,
                key=key.key,
                algorithms=["RS256"],
                audience=self.audience,
                issuer=self.issuer,
                leeway=5,
                options={"require": ["exp", "iat", "iss", "aud", "azp", "jti"]},
            )
        except (jwt.PyJWTError, jwt.PyJWKClientError) as exc:
            log.warning("agent_token.rejected", reason=str(exc))
            return None
        problem = self._problem(claims)
        if problem:
            log.warning("agent_token.rejected", reason=problem, client=claims.get("azp"))
            return None
        return Agent(
            client_id=str(claims["azp"]),
            tenant=str(claims["tenant"]),
            role=str(claims.get("agent_role", "")),
            scopes=frozenset(str(claims.get("scope", "")).split()),
            token_id=str(claims["jti"]),
            expires_at=int(claims["exp"]),
            claims=claims,
        )

    def _problem(self, claims: dict[str, Any]) -> str | None:
        if claims.get("typ") != "Bearer":
            return f"token type {claims.get('typ')!r} is not an access token"
        if time.time() - float(claims["iat"]) > self.max_age:
            return "token is older than the maximum age"
        tenant = claims.get("tenant")
        if not isinstance(tenant, str) or not tenant.isidentifier():
            return "token has no valid tenant claim"
        return None

    async def verify_token(self, token: str) -> AccessToken | None:
        """MCP SDK hook: the agent becomes the request's AccessToken."""
        agent = self.agent(token)
        if agent is None:
            return None
        return AccessToken(
            token=token,
            client_id=agent.client_id,
            scopes=sorted(agent.scopes),
            expires_at=agent.expires_at,
            resource=self.audience,
            subject=agent.client_id,
            claims={**agent.claims, "tenant": agent.tenant},
        )


def agent_from_access_token(token: AccessToken) -> Agent:
    """Rebuild the Agent from the SDK's request context."""
    claims = token.claims or {}
    return Agent(
        client_id=token.client_id,
        tenant=str(claims.get("tenant", "")),
        role=str(claims.get("agent_role", "")),
        scopes=frozenset(token.scopes),
        token_id=str(claims.get("jti", "")),
        expires_at=int(token.expires_at or 0),
        claims=claims,
    )
