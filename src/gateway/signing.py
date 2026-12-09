"""The gateway's own signing key: short-lived, call-bound tokens for the upstream MCP servers.

Agents' tokens never travel past the gateway. For each allowed call the gateway signs a token for
exactly one server (`aud`), one tool and one argument digest, valid for a minute. Upstream servers
verify it with the public key from `/.well-known/jwks.json`.
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import time
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mcp_servers.common import ISSUER, args_digest


def load_or_create_secret(path: Path) -> str:
    """A random secret kept next to the signing key (mode 0600), created on first start."""
    if path.exists():
        return path.read_text().strip()
    secret = secrets.token_urlsafe(48)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(secret)
    return secret


def load_or_create_key(path: Path) -> Ed25519PrivateKey:
    """Load the PEM key, or create one (mode 0600) on first start."""
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 private key")
        return key
    key = Ed25519PrivateKey.generate()
    path.parent.mkdir(parents=True, exist_ok=True)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    return key


class CallSigner:
    """Mint call tokens and publish the matching JWKS."""

    def __init__(self, key: Ed25519PrivateKey, ttl_seconds: int = 60) -> None:
        self.key = key
        self.ttl = ttl_seconds
        raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.x = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        self.kid = hashlib.sha256(raw).hexdigest()[:16]

    def jwks(self) -> dict[str, Any]:
        """Public key set for the upstream servers."""
        return {"keys": [{"kty": "OKP", "crv": "Ed25519", "x": self.x, "kid": self.kid, "alg": "EdDSA", "use": "sig"}]}

    def mint(
        self,
        *,
        audience: str,
        agent: str,
        tenant: str,
        tool: str,
        arguments: dict[str, Any] | None,
        trace_id: str | None = None,
    ) -> str:
        """A token for one call of `tool` with exactly `arguments` on server `audience`."""
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": audience,
            "sub": agent,
            "tenant": tenant,
            "tool": tool,
            "args_sha256": args_digest(arguments),
            "iat": now,
            "exp": now + self.ttl,
            "jti": secrets.token_urlsafe(16),
        }
        if trace_id:
            claims["trace_id"] = trace_id
        return jwt.encode(claims, self.key, algorithm="EdDSA", headers={"kid": self.kid})
