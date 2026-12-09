"""Client for the policy engine (OPA). Fails closed: no answer means no call."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import anyio
import httpx

from gateway.logging import get_logger

log = get_logger("gateway.policy")

RETRY_DELAYS = (0.2, 0.5)


@dataclass(frozen=True)
class Decision:
    """What the policy said about one call."""

    allow: bool
    approval_required: bool = False
    reasons: list[str] = field(default_factory=list)
    effect: str = "unknown"  # read | write | unknown (from the policy data, not from the upstream)

    @property
    def outcome(self) -> str:
        """Allowed / approval_required / denied."""
        if self.allow:
            return "allowed"
        return "approval_required" if self.approval_required else "denied"


UNAVAILABLE = Decision(allow=False, reasons=["policy engine unavailable: calls are denied until it answers"])


class PolicyClient:
    """Ask OPA for `data.gateway.decision`."""

    def __init__(self, base_url: str, http: httpx.AsyncClient | None = None) -> None:
        self.url = base_url.rstrip("/") + "/v1/data/gateway/decision"
        self.http = http or httpx.AsyncClient(timeout=3)

    async def decide(self, policy_input: dict[str, Any]) -> Decision:
        """One decision; retried briefly on transport errors, denied if OPA stays silent."""
        for attempt, delay in enumerate((*RETRY_DELAYS, None)):
            try:
                response = await self.http.post(self.url, json={"input": policy_input})
                response.raise_for_status()
                result = response.json().get("result")
                if not isinstance(result, dict):
                    log.error("policy.no_result", body=response.text[:200])
                    return UNAVAILABLE
                return Decision(
                    allow=bool(result.get("allow")),
                    approval_required=bool(result.get("approval_required")),
                    reasons=[str(r) for r in result.get("reasons", [])],
                    effect=str(result.get("effect", "unknown")),
                )
            except (httpx.HTTPError, ValueError) as exc:
                log.warning("policy.error", attempt=attempt + 1, error=str(exc))
                if delay is None:
                    return UNAVAILABLE
                await anyio.sleep(delay)
        return UNAVAILABLE  # pragma: no cover - the loop always returns

    async def visible_tools(self, agent: dict[str, Any]) -> set[str]:
        """Tools this agent may ever call (least visibility); empty when OPA does not answer."""
        url = self.url.replace("/decision", "/visible_tools")
        try:
            response = await self.http.post(url, json={"input": {"agent": agent}})
            response.raise_for_status()
            return {str(t) for t in response.json().get("result", [])}
        except (httpx.HTTPError, ValueError) as exc:
            log.warning("policy.visible_tools_error", error=str(exc))
            return set()

    async def healthy(self) -> bool:
        """OPA's own health endpoint (policies loaded)."""
        try:
            r = await self.http.get(self.url.split("/v1/")[0] + "/health?bundles")
            return r.status_code == 200
        except httpx.HTTPError:
            return False
