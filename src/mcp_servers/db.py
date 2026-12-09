"""Database access for the bundled MCP servers: every transaction is pinned to one tenant.

PostgreSQL row-level security reads `app.tenant`; it is set with `set_config(..., true)`, which is
local to the transaction, so a pooled connection never carries one tenant's setting into the next
request. The tenant comes from the gateway-signed token, never from tool arguments.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Connection, create_engine, text
from sqlalchemy.engine import Engine


def make_engine(url: str) -> Engine:
    """A small pool with pre-ping, so a restarted database does not fail the first call."""
    return create_engine(url, pool_size=5, max_overflow=5, pool_pre_ping=True)


@contextmanager
def tenant_tx(engine: Engine, tenant: str) -> Iterator[Connection]:
    """One transaction in which row-level security sees only `tenant`."""
    with engine.begin() as conn:
        conn.execute(text("select set_config('app.tenant', :t, true)"), {"t": tenant})
        yield conn
