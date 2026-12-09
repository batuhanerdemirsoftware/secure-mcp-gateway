"""Gateway call tokens (Ed25519) and the upstream side that verifies them."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from gateway.signing import CallSigner, load_or_create_key, load_or_create_secret
from mcp_servers.common import ISSUER, GatewayTokenVerifier, ReplayCache, args_digest, canonical_args
from tests.fakes import gateway_signer, upstream_verifier


def test_key_is_created_once_with_private_mode(tmp_path: Path) -> None:
    path = tmp_path / "keys" / "gw.pem"
    first = load_or_create_key(path)
    assert path.stat().st_mode & 0o777 == 0o600
    again = load_or_create_key(path)
    raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
    assert first.public_key().public_bytes(*raw) == again.public_key().public_bytes(*raw)


def test_wrong_key_type_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "ec.pem"
    key = ec.generate_private_key(ec.SECP256R1())
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    with pytest.raises(ValueError, match="not an Ed25519"):
        load_or_create_key(path)


def test_canonical_arguments_ignore_key_order() -> None:
    assert canonical_args({"b": 1, "a": "é"}) == '{"a":"é","b":1}'
    assert args_digest({"a": 1, "b": 2}) == args_digest({"b": 2, "a": 1})
    assert args_digest(None) == args_digest({})


def _mint(signer: CallSigner, **kw: Any) -> str:
    base: dict[str, Any] = {"audience": "files", "agent": "alder-research", "tenant": "alder", "tool": "read_file"}
    base.update(kw)
    return signer.mint(arguments={"path": "reports/a.csv"}, **base)


def test_valid_call_token_verifies_with_bound_claims() -> None:
    signer = gateway_signer()
    claims = upstream_verifier(signer, "files").verify(_mint(signer, trace_id="abc"))
    assert claims is not None
    assert claims["iss"] == ISSUER
    assert claims["tool"] == "read_file"
    assert claims["args_sha256"] == args_digest({"path": "reports/a.csv"})
    assert claims["trace_id"] == "abc"
    assert claims["exp"] - claims["iat"] == 60


def test_token_for_another_server_is_rejected() -> None:
    signer = gateway_signer()
    assert upstream_verifier(signer, "helpdesk").verify(_mint(signer)) is None


def test_expired_token_is_rejected() -> None:
    signer = CallSigner(gateway_signer().key, ttl_seconds=-30)
    assert upstream_verifier(signer, "files").verify(_mint(signer)) is None


def test_token_from_another_key_is_rejected() -> None:
    real, rogue = gateway_signer(), gateway_signer()
    token = _mint(rogue)
    assert upstream_verifier(real, "files").verify(token) is None


def test_forged_header_without_signature_is_rejected() -> None:
    signer = gateway_signer()
    header, payload, _ = _mint(signer).split(".")
    assert upstream_verifier(signer, "files").verify(f"{header}.{payload}.") is None
    assert upstream_verifier(signer, "files").verify("not-a-jwt") is None


def test_missing_claim_is_rejected() -> None:
    signer = gateway_signer()
    now = int(time.time())
    token = jwt.encode(
        {"iss": ISSUER, "aud": "files", "sub": "x", "iat": now, "exp": now + 60, "jti": "j"},
        signer.key,
        algorithm="EdDSA",
        headers={"kid": signer.kid},
    )
    assert upstream_verifier(signer, "files").verify(token) is None


def test_jwks_outage_means_no_valid_tokens() -> None:
    signer = gateway_signer()
    http = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(503)))
    verifier = GatewayTokenVerifier("files", "http://gateway/jwks", http=http)
    assert verifier.verify(_mint(signer)) is None


async def test_verify_token_builds_access_token() -> None:
    signer = gateway_signer()
    verifier = upstream_verifier(signer, "files")
    access = await verifier.verify_token(_mint(signer))
    assert access is not None
    assert access.client_id == "alder-research"
    assert access.scopes == ["read_file"]
    assert await verifier.verify_token("garbage") is None


def test_replay_cache_single_use_and_expiry() -> None:
    now = [1000.0]
    cache = ReplayCache(clock=lambda: now[0])
    assert cache.first_use("a", 1010)
    assert not cache.first_use("a", 1010)
    now[0] = 2000.0
    assert cache.first_use("b", 2010)
    assert cache.first_use("a", 2010), "expired ids are forgotten"


def test_jwks_document_shape() -> None:
    signer = gateway_signer()
    (key,) = signer.jwks()["keys"]
    assert key["kty"] == "OKP"
    assert key["kid"] == signer.kid
    assert "d" not in key, "never publish the private part"


def test_generated_session_secret_persists_with_private_mode(tmp_path: Path) -> None:
    path = tmp_path / "keys" / "session-secret"
    first = load_or_create_secret(path)
    assert len(first) >= 32
    assert path.stat().st_mode & 0o777 == 0o600
    assert load_or_create_secret(path) == first
