"""The multi-agent workflow (LangGraph): a coordinator delegates to specialists.

The coordinator has an identity of its own but no tool scopes: it can only hand work to a
specialist, and each specialist connects to the gateway with its own client credentials. So a
specialist can never do more than its own scopes allow, whatever the coordinator asks of it.
"""

from __future__ import annotations

import operator
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any, TypedDict, cast

import anyio
from langgraph.graph import END, START, StateGraph
from opentelemetry import trace

from agents.client import CallOutcome, GatewaySession, short
from agents.planner import Planner, Step, route
from gateway.logging import get_logger

log = get_logger("agents.graph")
_tracer = trace.get_tracer("agents")
MAX_STEPS = 8


class Event(TypedDict):
    """One line of the run's transcript."""

    agent: str
    tool: str
    arguments: dict[str, Any]
    outcome: str
    note: str


class RunState(TypedDict):
    """LangGraph state shared by the nodes."""

    request: str
    plan: list[tuple[str, str]]
    done: Annotated[list[str], operator.add]
    events: Annotated[list[Event], operator.add]


@dataclass
class Team:
    """The agents' gateway sessions and the planner."""

    coordinator: GatewaySession
    specialists: dict[str, GatewaySession]
    planner: Planner
    approval_wait_seconds: float = 0.0
    approval_poll_seconds: float = 4.0
    printer: Callable[[Event], None] | None = None


async def _wait_for_approval(
    team: Team, session: GatewaySession, step_tool: str, args: dict[str, Any], first: CallOutcome
) -> CallOutcome:
    """Re-present the call with its approval id until a person decides or the wait runs out."""
    result, waited = first, 0.0
    while result.outcome == "approval_required" and result.approval_id and waited < team.approval_wait_seconds:
        await anyio.sleep(team.approval_poll_seconds)
        waited += team.approval_poll_seconds
        result = await session.call(step_tool, args, approval_id=first.approval_id)
    return result


def build_graph(team: Team) -> Any:
    """Coordinator -> specialist -> coordinator -> ... -> END."""

    def emit(agent: str, tool: str, args: dict[str, Any], outcome: str, note: str) -> Event:
        event = Event(agent=agent, tool=tool, arguments=args, outcome=outcome, note=note)
        if team.printer:
            team.printer(event)
        return event

    async def coordinator(state: RunState) -> dict[str, Any]:
        if not state["plan"] and not state["done"]:
            tools = await team.coordinator.list_tools()  # proves the coordinator holds no tool scopes
            plan = route(state["request"])
            ev = emit(
                "coordinator",
                "-",
                {},
                "planned",
                f"sees {len(tools)} tools; delegates to " + ", ".join(r for r, _ in plan) if plan else "nothing to do",
            )
            return {"plan": plan, "events": [ev]}
        return {}

    def pick(state: RunState) -> str:
        remaining = state["plan"][len(state["done"]) :]
        return remaining[0][0] if remaining else END

    def specialist(role: str) -> Callable[[RunState], Any]:
        session = team.specialists[role]

        async def node(state: RunState) -> dict[str, Any]:
            _, task = state["plan"][len(state["done"])]
            events: list[Event] = []
            with _tracer.start_as_current_span(f"agent.{role}", attributes={"agent.task": task}):
                tools = await session.list_tools()
                events.append(emit(role, "-", {}, "started", f"{task} ({len(tools)} tools visible)"))
                history: list[Step] = []
                while len(history) < MAX_STEPS:
                    action = await team.planner.next(role, task, tools, history)
                    if action is None:
                        break
                    result = await session.call(action.tool, action.arguments)
                    if result.outcome == "approval_required" and team.approval_wait_seconds > 0:
                        events.append(
                            emit(role, action.tool, action.arguments, "waiting", f"approval {result.approval_id}")
                        )
                        result = await _wait_for_approval(team, session, action.tool, action.arguments, result)
                    history.append(Step(action, result))
                    events.append(
                        emit(
                            role,
                            action.tool,
                            action.arguments,
                            result.outcome,
                            f"{action.why}: {short(result.text, 600)}",
                        )
                    )
            return {"done": [role], "events": events}

        return node

    graph = StateGraph(RunState)
    graph.add_node("coordinator", coordinator)
    for role in team.specialists:
        graph.add_node(role, cast(Any, specialist(role)))
        graph.add_edge(role, "coordinator")
    graph.add_edge(START, "coordinator")
    graph.add_conditional_edges("coordinator", pick, [*team.specialists, END])
    return graph.compile()


async def run(team: Team, request: str) -> RunState:
    """Run one request through the team, in one trace."""
    with _tracer.start_as_current_span("agents.run", attributes={"agents.request": request[:200]}):
        result: RunState = await build_graph(team).ainvoke(
            RunState(request=request, plan=[], done=[], events=[]), {"recursion_limit": 25}
        )
    return result
