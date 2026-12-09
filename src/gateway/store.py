"""The gateway's state in PostgreSQL: tool pins, approvals and the hash-chained audit log.

The `gateway_app` role may insert and read audit events but not change or delete them, and
triggers refuse UPDATE, DELETE and TRUNCATE even for the owner. Each event stores the SHA-256 of
the previous event's hash plus its own canonical content, so an edit, a deletion or a reordering
in the middle of the log breaks the chain at that row. Removing the newest rows leaves a shorter
chain that still verifies: detecting that needs the head hash kept outside the database.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Engine

GENESIS = "0" * 64
_AUDIT_LOCK = 7_340_001  # pg_advisory_xact_lock key: one writer extends the chain at a time


def canonical(value: Any) -> str:
    """Stable JSON for hashing."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def definition_sha(definition: dict[str, Any]) -> str:
    """Fingerprint of what a tool tells the model: name, description, schemas, annotations."""
    keep = {
        k: definition.get(k) for k in ("name", "title", "description", "input_schema", "output_schema", "annotations")
    }
    return hashlib.sha256(canonical(keep).encode()).hexdigest()


@dataclass(frozen=True)
class Pin:
    """Pin state of one upstream tool."""

    server: str
    tool: str
    status: str  # pinned | changed | new
    pinned_sha: str | None
    seen_sha: str


@dataclass(frozen=True)
class Approval:
    """A write action waiting for (or holding) a person's decision."""

    id: str
    agent: str
    tenant: str
    tool: str
    args_sha256: str
    status: str
    expires_at: datetime
    arguments: dict[str, Any]
    reasons: list[str]


class Store:
    """All gateway tables, behind one engine."""

    def __init__(self, engine: Engine, clock: Any = None) -> None:
        self.engine = engine
        self.now = clock or (lambda: datetime.now(UTC))

    # ------------------------------------------------------------------ audit
    def audit(
        self,
        *,
        agent: str,
        tenant: str,
        tool: str,
        outcome: str,
        reasons: list[str] | None = None,
        args_sha256: str | None = None,
        trace_id: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> int:
        """Append one event to the chain; returns its sequence number."""
        event = {
            "at": self.now().isoformat(),
            "agent": agent,
            "tenant": tenant,
            "tool": tool,
            "outcome": outcome,
            "reasons": reasons or [],
            "args_sha256": args_sha256,
            "trace_id": trace_id,
            "detail": detail or {},
        }
        with self.engine.begin() as conn:
            conn.execute(text("select pg_advisory_xact_lock(:k)"), {"k": _AUDIT_LOCK})
            prev = conn.execute(text("select hash from gw.audit order by seq desc limit 1")).scalar() or GENESIS
            digest = hashlib.sha256((prev + canonical(event)).encode()).hexdigest()
            seq = conn.execute(
                text(
                    "insert into gw.audit (at, agent, tenant, tool, outcome, reasons, args_sha256, trace_id, "
                    "detail, prev_hash, hash) values (:at, :agent, :tenant, :tool, :outcome, "
                    "cast(:reasons as jsonb), :args_sha256, :trace_id, cast(:detail as jsonb), :prev, :hash) "
                    "returning seq"
                ),
                {
                    **event,
                    "reasons": json.dumps(event["reasons"]),
                    "detail": json.dumps(event["detail"]),
                    "prev": prev,
                    "hash": digest,
                },
            ).scalar_one()
        return int(seq)

    def verify_chain(self) -> dict[str, Any]:
        """Recompute every hash; report the first row that does not match."""
        prev, checked = GENESIS, 0
        with self.engine.connect() as conn:
            rows = conn.execute(
                text(
                    "select seq, at, agent, tenant, tool, outcome, reasons, args_sha256, trace_id, detail, "
                    "prev_hash, hash from gw.audit order by seq"
                )
            )
            for r in rows:
                event = {
                    "at": r.at.astimezone(UTC).isoformat(),
                    "agent": r.agent,
                    "tenant": r.tenant,
                    "tool": r.tool,
                    "outcome": r.outcome,
                    "reasons": r.reasons,
                    "args_sha256": r.args_sha256,
                    "trace_id": r.trace_id,
                    "detail": r.detail,
                }
                expected = hashlib.sha256((prev + canonical(event)).encode()).hexdigest()
                if r.prev_hash != prev or r.hash != expected:
                    return {"ok": False, "checked": checked, "broken_at": int(r.seq)}
                prev, checked = r.hash, checked + 1
        return {"ok": True, "checked": checked, "broken_at": None}

    def recent(self, limit: int = 100, outcome: str | None = None) -> list[dict[str, Any]]:
        """Latest events for the dashboard."""
        with self.engine.connect() as conn:
            rows = conn.execute(
                text(
                    "select seq, at, agent, tenant, tool, outcome, reasons, trace_id, detail from gw.audit "
                    "where (cast(:o as text) is null or outcome = :o) order by seq desc limit :n"
                ),
                {"o": outcome, "n": limit},
            )
            return [dict(r._mapping) for r in rows]

    def counts(self, since: datetime) -> dict[str, int]:
        """Events per outcome since `since`."""
        with self.engine.connect() as conn:
            rows = conn.execute(
                text("select outcome, count(*) as n from gw.audit where at >= :s group by outcome"), {"s": since}
            )
            return {r.outcome: int(r.n) for r in rows}

    # ------------------------------------------------------------------ pins
    def observe_tool(
        self, server: str, tool: str, definition: dict[str, Any], bootstrap_sha: str | None
    ) -> tuple[Pin, bool]:
        """Record what the upstream advertises now; returns the pin and whether it just changed."""
        sha = definition_sha(definition)
        with self.engine.begin() as conn:
            row = conn.execute(
                text(
                    "select status, pinned_sha, seen_sha from gw.tool_pins where server = :s and tool = :t for update"
                ),
                {"s": server, "t": tool},
            ).first()
            if row is None:
                status = "pinned" if bootstrap_sha == sha else "new"
                conn.execute(
                    text(
                        "insert into gw.tool_pins (server, tool, status, pinned_sha, seen_sha, definition, "
                        "pinned_by, pinned_at, updated_at) values (:s, :t, :st, :p, :seen, cast(:d as jsonb), "
                        ":by, :pat, :now)"
                    ),
                    {
                        "s": server,
                        "t": tool,
                        "st": status,
                        "p": sha if status == "pinned" else None,
                        "seen": sha,
                        "d": canonical(definition),
                        "by": "config/pins.json" if status == "pinned" else None,
                        "pat": self.now() if status == "pinned" else None,
                        "now": self.now(),
                    },
                )
                return Pin(server, tool, status, sha if status == "pinned" else None, sha), False
            pinned = row.pinned_sha
            status = "pinned" if pinned == sha else ("changed" if pinned else "new")
            changed = status == "changed" and row.seen_sha != sha
            if row.seen_sha != sha or row.status != status:
                conn.execute(
                    text(
                        "update gw.tool_pins set status = :st, seen_sha = :seen, definition = cast(:d as jsonb), "
                        "updated_at = :now where server = :s and tool = :t"
                    ),
                    {"st": status, "seen": sha, "d": canonical(definition), "now": self.now(), "s": server, "t": tool},
                )
            return Pin(server, tool, status, pinned, sha), changed

    def pin(self, server: str, tool: str, by: str, reviewed_sha: str) -> bool:
        """A person accepts the definition they reviewed; False if it is not the one advertised now."""
        with self.engine.begin() as conn:
            row = conn.execute(
                text(
                    "update gw.tool_pins set status = 'pinned', pinned_sha = seen_sha, pinned_by = :by, "
                    "pinned_at = :now, updated_at = :now where server = :s and tool = :t and seen_sha = :sha "
                    "returning tool"
                ),
                {"by": by, "now": self.now(), "s": server, "t": tool, "sha": reviewed_sha},
            ).first()
        return row is not None

    def pins(self) -> list[dict[str, Any]]:
        """Every known tool with its pin state, for the dashboard."""
        with self.engine.connect() as conn:
            rows = conn.execute(
                text(
                    "select server, tool, status, pinned_sha, seen_sha, pinned_by, pinned_at, updated_at, "
                    "definition from gw.tool_pins order by server, tool"
                )
            )
            return [dict(r._mapping) for r in rows]

    # ------------------------------------------------------------------ approvals
    def request_approval(
        self,
        *,
        agent: str,
        tenant: str,
        tool: str,
        arguments: dict[str, Any],
        args_sha256: str,
        reasons: list[str],
        ttl_seconds: int,
        trace_id: str | None,
    ) -> str:
        """Open (or reuse) a pending approval for exactly this agent, tool and arguments."""
        now = self.now()
        with self.engine.begin() as conn:
            existing = conn.execute(
                text(
                    "select id from gw.approvals where agent = :a and tenant = :t and tool = :tool and "
                    "args_sha256 = :h and status in ('pending', 'approved') and expires_at > :now"
                ),
                {"a": agent, "t": tenant, "tool": tool, "h": args_sha256, "now": now},
            ).scalar()
            if existing:
                return str(existing)
            approval_id = "apv_" + secrets.token_urlsafe(18)
            conn.execute(
                text(
                    "insert into gw.approvals (id, created_at, expires_at, agent, tenant, tool, arguments, "
                    "args_sha256, reasons, status, trace_id) values (:id, :now, :exp, :a, :t, :tool, "
                    "cast(:args as jsonb), :h, cast(:r as jsonb), 'pending', :trace)"
                ),
                {
                    "id": approval_id,
                    "now": now,
                    "exp": now + timedelta(seconds=ttl_seconds),
                    "a": agent,
                    "t": tenant,
                    "tool": tool,
                    "args": canonical(arguments),
                    "h": args_sha256,
                    "r": json.dumps(reasons),
                    "trace": trace_id,
                },
            )
            return approval_id

    def decide_approval(self, approval_id: str, approve: bool, by: str) -> bool:
        """A person approves or rejects a pending request; False if it is not pending any more."""
        with self.engine.begin() as conn:
            updated = conn.execute(
                text(
                    "update gw.approvals set status = :st, decided_by = :by, decided_at = :now "
                    "where id = :id and status = 'pending' and expires_at > :now returning id"
                ),
                {"st": "approved" if approve else "rejected", "by": by, "now": self.now(), "id": approval_id},
            ).first()
        return updated is not None

    def consume_approval(self, approval_id: str, *, agent: str, tenant: str, tool: str, args_sha256: str) -> bool:
        """Use an approval once, only for the call it was granted for."""
        with self.engine.begin() as conn:
            used = conn.execute(
                text(
                    "update gw.approvals set status = 'used', used_at = :now where id = :id and status = 'approved' "
                    "and agent = :a and tenant = :t and tool = :tool and args_sha256 = :h and expires_at > :now "
                    "returning id"
                ),
                {"now": self.now(), "id": approval_id, "a": agent, "t": tenant, "tool": tool, "h": args_sha256},
            ).first()
        return used is not None

    def approvals(self, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        """Approvals for the dashboard, newest first."""
        with self.engine.connect() as conn:
            rows = conn.execute(
                text(
                    "select id, created_at, expires_at, agent, tenant, tool, arguments, reasons, status, "
                    "decided_by, decided_at, used_at, trace_id from gw.approvals "
                    "where (cast(:s as text) is null or status = :s) order by created_at desc limit :n"
                ),
                {"s": status, "n": limit},
            )
            return [dict(r._mapping) for r in rows]

    def approval(self, approval_id: str) -> dict[str, Any] | None:
        """One approval."""
        with self.engine.connect() as conn:
            row = conn.execute(text("select * from gw.approvals where id = :id"), {"id": approval_id}).first()
        return dict(row._mapping) if row else None
