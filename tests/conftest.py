"""Shared fixtures. Tests marked `db` need the PostgreSQL test database (the compose `tests` service)."""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.engine import Engine

from gateway.logging import configure_logging
from mcp_servers.db import make_engine
from tests.fakes import FakeIdP

ROOT = Path(__file__).resolve().parents[1]
configure_logging("WARNING", "console")


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(scope="session")
def idp() -> FakeIdP:
    return FakeIdP()


def _url(name: str) -> str:
    url = os.environ.get(name)
    if not url:
        pytest.skip(f"{name} not set (run inside the compose `tests` service)")
    return url


@pytest.fixture(scope="session")
def migrated() -> str:
    """Apply the migrations to the test database once (as the schema owner)."""
    owner = _url("TEST_OWNER_DATABASE_URL")
    engine = make_engine(owner)
    with engine.begin() as conn:
        conn.execute(text("drop table if exists gw.alembic_version"))
        for schema in ("gw", "helpdesk", "kb"):
            for (name,) in conn.execute(
                text("select tablename from pg_tables where schemaname = :s"), {"s": schema}
            ).all():
                conn.execute(text(f'drop table "{schema}"."{name}" cascade'))
        conn.execute(text("drop function if exists gw.audit_is_append_only() cascade"))
    engine.dispose()
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=ROOT,
        env={**os.environ, "MIGRATIONS_DATABASE_URL": owner},
        check=True,
        capture_output=True,
    )
    return owner


@pytest.fixture
def owner_engine(migrated: str) -> Iterator[Engine]:
    engine = make_engine(migrated)
    with engine.begin() as conn:
        # the test reset is the one place history may go: the owner lifts the truncate guard for it
        conn.execute(text("alter table gw.audit disable trigger audit_no_truncate"))
        conn.execute(text("truncate gw.audit, gw.tool_pins, gw.approvals restart identity"))
        conn.execute(text("alter table gw.audit enable trigger audit_no_truncate"))
    yield engine
    engine.dispose()


@pytest.fixture
def gateway_engine(owner_engine: Engine) -> Iterator[Engine]:
    engine = make_engine(_url("TEST_GATEWAY_DATABASE_URL"))
    yield engine
    engine.dispose()


@pytest.fixture
def helpdesk_engine(migrated: str) -> Iterator[Engine]:
    engine = make_engine(_url("TEST_HELPDESK_DATABASE_URL"))
    yield engine
    engine.dispose()


@pytest.fixture
def kb_engine(migrated: str) -> Iterator[Engine]:
    engine = make_engine(_url("TEST_KB_DATABASE_URL"))
    yield engine
    engine.dispose()
