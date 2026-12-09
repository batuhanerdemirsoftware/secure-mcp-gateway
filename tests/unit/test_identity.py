"""Agent access tokens (Keycloak, RS256)."""

from __future__ import annotations

import time
from typing import Any

import jwt
import pytest

from gateway.identity import AgentTokenVerifier, agent_from_access_token
from tests.fakes import AUDIENCE, ISSUER, FakeIdP


def verifier(idp: FakeIdP, max_age: int = 900) -> AgentTokenVerifier:
    return AgentTokenVerifier(ISSUER, "unused", AUDIENCE, max_age, jwks=idp)  # type: ignore[arg-type]


def test_valid_token_gives_the_agent(idp: FakeIdP) -> None:
    agent = verifier(idp).agent(idp.token())
    assert agent is not None
    assert agent.client_id == "alder-support"
    assert agent.tenant == "alder"
    assert agent.role == "support"
    assert "helpdesk.read" in agent.scopes


@pytest.mark.parametrize(
    "overrides",
    [
        {"aud": "another-service"},
        {"iss": "http://evil.example/realms/agents"},
        {"exp": int(time.time()) - 60},
        {"azp": None},
        {"jti": None},
        {"typ": "ID"},
        {"typ": "Refresh"},
        {"tenant": None},
        {"tenant": "alder; drop table"},
        {"iat": int(time.time()) - 5000},
    ],
)
def test_bad_tokens_are_rejected(idp: FakeIdP, overrides: dict[str, Any]) -> None:
    assert verifier(idp).agent(idp.token(**overrides)) is None


def test_hs256_token_signed_with_public_key_is_rejected(idp: FakeIdP) -> None:
    token = jwt.encode(
        {"iss": ISSUER, "aud": AUDIENCE},
        "a-shared-secret-of-at-least-32-bytes!",
        algorithm="HS256",
        headers={"kid": idp.kid},
    )
    assert verifier(idp).agent(token) is None


def test_unknown_key_is_rejected(idp: FakeIdP) -> None:
    other = FakeIdP()
    other.kid = "other"
    assert verifier(idp).agent(other.token()) is None


async def test_access_token_round_trip(idp: FakeIdP) -> None:
    v = verifier(idp)
    access = await v.verify_token(idp.token())
    assert access is not None
    agent = agent_from_access_token(access)
    assert agent.client_id == "alder-support"
    assert agent.tenant == "alder"
    assert agent.role == "support"
    assert await v.verify_token("nope") is None
