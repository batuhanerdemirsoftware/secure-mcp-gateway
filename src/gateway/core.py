"""The call pipeline: everything that happens between an agent's `tools/call` and the upstream.

1. rate limit per agent
2. the tool must exist and its definition must match its pin
3. arguments must match the pinned input schema (no extra keys)
4. the policy decides: allow, deny, or ask a person (approval)
5. the upstream gets a token valid for this call only
6. the result is size-checked, scanned for injected instructions, labelled as untrusted
7. every outcome is written to the hash-chained audit log, with the trace id
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

import anyio
import jsonschema
from mcp.types import CallToolResult, TextContent

from gateway.guards import RateLimiter, TaintTracker, inspect_output, label_untrusted
from gateway.identity import Agent
from gateway.logging import get_logger
from gateway.policy import Decision, PolicyClient
from gateway.store import Pin, Store
from gateway.telemetry import current_trace_id, tracer
from gateway.upstream import UpstreamError, UpstreamPool, UpstreamTool
from mcp_servers.common import args_digest

log = get_logger("gateway.core")
_tracer = tracer("gateway")

APPROVAL_META_KEY = "io.secure-mcp-gateway/approval"


@dataclass
class Entry:
    """A tool in the gateway's catalog."""

    tool: UpstreamTool
    pin: Pin


@dataclass
class Catalog:
    """Tools of every upstream, refreshed on a timer and on demand."""

    entries: dict[str, Entry] = field(default_factory=dict)
    refreshed_at: float = 0.0
    errors: dict[str, str] = field(default_factory=dict)


def _text_of(result: CallToolResult) -> str:
    parts = [c.text for c in result.content if isinstance(c, TextContent)]
    if not parts and result.structured_content is not None:
        parts.append(json.dumps(result.structured_content, ensure_ascii=False))
    return "\n".join(parts)


def _error(message: str, **structured: Any) -> CallToolResult:
    return CallToolResult(
        content=[TextContent(type="text", text=message)],
        is_error=True,
        structured_content={"gateway": structured} if structured else None,
    )


class Gateway:
    """Policy enforcement point between agents and upstream MCP servers."""

    def __init__(
        self,
        *,
        store: Store,
        policy: PolicyClient,
        pool: UpstreamPool,
        limiter: RateLimiter,
        taint: TaintTracker,
        bootstrap_pins: dict[str, str],
        max_output_bytes: int,
        approval_ttl_seconds: int,
        catalog_max_age_seconds: float = 30.0,
        clock: Any = time.monotonic,
    ) -> None:
        self.store = store
        self.policy = policy
        self.pool = pool
        self.limiter = limiter
        self.taint = taint
        self.bootstrap_pins = bootstrap_pins
        self.max_output_bytes = max_output_bytes
        self.approval_ttl = approval_ttl_seconds
        self.catalog_max_age = catalog_max_age_seconds
        self._refresh_lock = anyio.Lock()
        self.clock = clock
        self.catalog = Catalog()

    # ------------------------------------------------------------------ catalog
    async def refresh(self) -> Catalog:
        """Re-list every upstream's tools and compare them with their pins."""
        entries: dict[str, Entry] = {}
        errors: dict[str, str] = {}
        for server in self.pool.upstreams:
            try:
                tools = await self.pool.discover(server)
            except UpstreamError as exc:
                errors[server] = str(exc)
                log.warning("catalog.upstream_unavailable", server=server, error=str(exc))
                # keep what we knew: a flaky server must not make its pinned tools disappear
                entries.update({k: v for k, v in self.catalog.entries.items() if v.tool.server == server})
                continue
            for t in tools:
                pin, changed = self.store.observe_tool(
                    server, t.name, t.definition, self.bootstrap_pins.get(t.qualified)
                )
                entries[t.qualified] = Entry(t, pin)
                if changed:
                    log.error("tool.definition_changed", tool=t.qualified)
                    self.store.audit(
                        agent="gateway",
                        tenant="-",
                        tool=t.qualified,
                        outcome="quarantined",
                        reasons=[
                            "the tool's definition changed since it was pinned; "
                            "calls are refused until a person re-pins it"
                        ],
                        detail={"pinned_sha": pin.pinned_sha, "seen_sha": pin.seen_sha},
                    )
        self.catalog = Catalog(entries, self.clock(), errors)
        return self.catalog

    async def _fresh_catalog(self) -> Catalog:
        if self.clock() - self.catalog.refreshed_at > self.catalog_max_age:
            async with self._refresh_lock:  # one discovery at a time; waiting calls reuse its result
                if self.clock() - self.catalog.refreshed_at > self.catalog_max_age:
                    await self.refresh()
        return self.catalog

    @staticmethod
    def policy_agent(agent: Agent) -> dict[str, Any]:
        """The agent as the policy sees it."""
        return {
            "client_id": agent.client_id,
            "tenant": agent.tenant,
            "role": agent.role,
            "scopes": sorted(agent.scopes),
        }

    async def list_tools(self, agent: Agent) -> list[UpstreamTool]:
        """Pinned tools this agent may use, under their gateway names."""
        catalog = await self._fresh_catalog()
        visible = await self.policy.visible_tools(self.policy_agent(agent))
        return [e.tool for name, e in sorted(catalog.entries.items()) if name in visible and e.pin.status == "pinned"]

    # ------------------------------------------------------------------ calls
    async def call(
        self, agent: Agent, name: str, arguments: dict[str, Any] | None, meta: dict[str, Any] | None = None
    ) -> CallToolResult:
        """Run the pipeline for one call; never raises to the agent."""
        args = dict(arguments or {})
        digest = args_digest(args)
        with _tracer.start_as_current_span(
            "gateway.call", attributes={"gen_ai.tool.name": name, "agent": agent.client_id}
        ) as span:
            trace_id = current_trace_id()

            def audit(outcome: str, reasons: list[str], **detail: Any) -> None:
                span.set_attribute("gateway.outcome", outcome)
                self.store.audit(
                    agent=agent.client_id, tenant=agent.tenant, tool=name, outcome=outcome,
                    reasons=reasons, args_sha256=digest, trace_id=trace_id, detail=detail,
                )  # fmt: skip
                log.info("call", agent=agent.client_id, tool=name, outcome=outcome, reasons=reasons)

            allowed, wait = self.limiter.allow(agent.client_id)
            if not allowed:
                reason = f"rate limit: retry in {wait:g} s"
                audit("rate_limited", [reason])
                return _error(f"Denied by the gateway: {reason}.", outcome="rate_limited", retry_after=wait)

            entry = (await self._fresh_catalog()).entries.get(name)
            pin_state = entry.pin.status if entry else "unknown"
            if entry is not None and entry.pin.status == "pinned":
                problem = self._schema_problem(entry, args)
                if problem:
                    audit("denied", [problem])
                    return _error(f"Denied by the gateway: {problem}.", outcome="denied", reasons=[problem])

            approval_id = str((meta or {}).get(APPROVAL_META_KEY) or "")
            approval_state = "none"
            if approval_id:
                row = self.store.approval(approval_id)
                bound = (
                    row is not None and row["agent"] == agent.client_id and row["tenant"] == agent.tenant
                    and row["tool"] == name and row["args_sha256"] == digest
                )  # fmt: skip
                if bound and row is not None and row["status"] == "approved":
                    approval_state = "valid"
                elif bound and row is not None and row["status"] == "pending":
                    approval_state = "pending"
                else:
                    approval_state = "invalid"
            tainted_by = self.taint.source(agent.client_id)
            decision = await self.policy.decide(
                {
                    "agent": self.policy_agent(agent),
                    "tool": {"name": name, "server": name.split(".")[0], "pin": pin_state},
                    "arguments": args,
                    "context": {
                        "tainted": tainted_by is not None,
                        "tainted_by": tainted_by,
                        "approval": approval_state,
                    },
                }
            )
            if decision.approval_required:
                return self._ask_for_approval(agent, name, args, digest, decision, trace_id, audit, approval_state)
            if not decision.allow or entry is None:
                reasons = decision.reasons or ["not allowed"]
                audit("denied", reasons, tainted_by=tainted_by)
                return _error("Denied by the gateway: " + "; ".join(reasons) + ".", outcome="denied", reasons=reasons)
            if approval_state == "valid" and not self.store.consume_approval(
                approval_id, agent=agent.client_id, tenant=agent.tenant, tool=name, args_sha256=digest
            ):
                audit("denied", ["approval was already used or expired"])
                return _error("Denied by the gateway: approval was already used or expired.", outcome="denied")
            return await self._forward(agent, entry, args, decision, trace_id, audit, approval_id or None)

    def _schema_problem(self, entry: Entry, args: dict[str, Any]) -> str | None:
        schema = entry.tool.definition.get("input_schema") or {"type": "object"}
        extra = sorted(set(args) - set(schema.get("properties", {})))
        if extra:
            return f"unexpected argument(s) {', '.join(extra)}"
        try:
            jsonschema.validate(args, schema, cls=jsonschema.Draft202012Validator)
        except jsonschema.ValidationError as exc:
            where = ".".join(str(p) for p in exc.absolute_path) or "arguments"
            return f"invalid {where}: {exc.message[:160]}"
        return None

    def _ask_for_approval(
        self, agent: Agent, name: str, args: dict[str, Any], digest: str, decision: Decision,
        trace_id: str | None, audit: Any, approval_state: str,
    ) -> CallToolResult:  # fmt: skip
        approval_id = self.store.request_approval(
            agent=agent.client_id, tenant=agent.tenant, tool=name, arguments=args, args_sha256=digest,
            reasons=decision.reasons, ttl_seconds=self.approval_ttl, trace_id=trace_id,
        )  # fmt: skip
        if approval_state == "pending":
            # the agent is polling an approval nobody has decided yet: one audit entry per request, not per poll
            log.info("approval_still_pending", agent=agent.client_id, tool=name, approval_id=approval_id)
        else:
            audit("approval_required", decision.reasons, approval_id=approval_id, presented_approval=approval_state)
        return _error(
            f"Waiting for a person: {'; '.join(decision.reasons)}. Approval {approval_id} is pending in the "
            "gateway dashboard; call again with the same arguments and this approval id once it is approved.",
            outcome="approval_required",
            approval_id=approval_id,
            reasons=decision.reasons,
        )

    async def _forward(
        self, agent: Agent, entry: Entry, args: dict[str, Any], decision: Decision,
        trace_id: str | None, audit: Any, approval_id: str | None,
    ) -> CallToolResult:  # fmt: skip
        tool = entry.tool
        try:
            result = await self.pool.call(
                server=tool.server, tool=tool.name, arguments=args, agent=agent.client_id,
                tenant=agent.tenant, trace_id=trace_id, retry_connect=decision.effect == "read",
            )  # fmt: skip
        except UpstreamError as exc:
            audit("upstream_error", [str(exc)], approval_id=approval_id)
            return _error(f"The tool is unavailable: {exc}.", outcome="upstream_error")
        text = _text_of(result)
        found = inspect_output(text, self.max_output_bytes, own_name=tool.name)
        if found.too_large:
            reason = f"output of {found.size:,} bytes is above the limit of {self.max_output_bytes:,}"
            audit("output_blocked", [reason], approval_id=approval_id)
            return _error(
                f"Blocked by the gateway: {reason}. Ask for less (filters, a smaller limit).", outcome="output_blocked"
            )
        if found.signals:
            self.taint.mark(agent.client_id, tool.qualified)
        audit(
            "tool_error" if result.is_error else "allowed",
            decision.reasons,
            bytes=found.size,
            injection_signals=found.signals,
            approval_id=approval_id,
        )
        return CallToolResult(
            content=[TextContent(type="text", text=label_untrusted(tool.qualified, text, found.signals))],
            is_error=result.is_error,
        )
