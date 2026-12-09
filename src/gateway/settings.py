"""Gateway configuration, from environment variables (see .env.example)."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class GatewaySettings(BaseSettings):
    """Every knob of the gateway; defaults match the compose stack."""

    model_config = SettingsConfigDict(env_prefix="GATEWAY_", extra="ignore")

    public_url: str = "http://localhost:8700"
    # Agents' access tokens: issued by Keycloak for the audience `mcp-gateway`.
    oidc_issuer: str = "http://localhost:8780/realms/agents"
    oidc_jwks_url: str = "http://keycloak:8080/realms/agents/protocol/openid-connect/certs"
    oidc_token_url: str = "http://keycloak:8080/realms/agents/protocol/openid-connect/token"  # noqa: S105 - a URL, not a secret
    oidc_auth_url: str = "http://localhost:8780/realms/agents/protocol/openid-connect/auth"
    audience: str = "mcp-gateway"
    max_token_age_seconds: int = 900

    database_url: str = "postgresql+psycopg://gateway_app:change-me@db:5432/gateway"
    opa_url: str = "http://opa:8181"
    upstreams_file: Path = Path("config/upstreams.yaml")
    pins_file: Path = Path("config/pins.json")
    signing_key_file: Path = Path("/keys/gateway-ed25519.pem")

    call_token_ttl_seconds: int = 60
    upstream_timeout_seconds: float = 10.0
    max_output_bytes: int = 16 * 1024
    rate_limit_calls: int = 30
    rate_limit_window_seconds: int = 60
    approval_ttl_seconds: int = 900
    taint_ttl_seconds: int = 600
    catalog_max_age_seconds: float = 30.0  # re-list upstream tools (and compare pins) at least this often

    # Dashboard: people sign in through Keycloak (authorization code + PKCE).
    dashboard_client_id: str = "gateway-dashboard"
    dashboard_client_secret: SecretStr = SecretStr("")
    session_secret: SecretStr = SecretStr("")
    secure_cookie: bool = False
    approver_role: str = "approver"
    traces_url: str = "http://localhost:16686/trace/{trace_id}"  # Jaeger UI; empty hides the links

    log_level: str = "INFO"
    log_format: str = Field(default="json", pattern="^(json|console)$")
