"""Attack-suite plumbing: every test is one attack; the session writes a Markdown + JSON report."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

REPORT_DIR = Path(os.environ.get("SEC_REPORT_DIR", "reports"))


@dataclass
class Attack:
    """One row of the report."""

    id: str
    title: str
    stride: str
    expected: str
    observed: list[str] = field(default_factory=list)
    result: str = "not run"


RESULTS: dict[str, Attack] = {}


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "attack(id, title, stride, expected): one attack of the suite")


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def evidence(request: pytest.FixtureRequest) -> Attack:
    """Where a test writes what it saw."""
    marker = request.node.get_closest_marker("attack")
    if marker is None:
        raise RuntimeError("every security test needs @pytest.mark.attack(...)")
    attack = Attack(*marker.args, **marker.kwargs)
    RESULTS[request.node.nodeid] = attack
    return attack


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[Any]) -> Any:
    report = yield
    attack = RESULTS.get(item.nodeid)
    if attack and report.when == "call":
        attack.result = "failed safely" if report.passed else "TEST FAILED (see below)"
        if report.failed:
            attack.observed.append(f"assertion: {str(report.longrepr).splitlines()[-1][:300]}")
    elif attack and report.when == "setup" and report.failed:
        attack.result = "error"
    return report


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if not RESULTS:
        return
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    rows = sorted(RESULTS.values(), key=lambda a: a.id)
    safe = sum(a.result == "failed safely" for a in rows)
    generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    (REPORT_DIR / "security-report.json").write_text(
        json.dumps(
            {"generated": generated, "safe": safe, "total": len(rows), "attacks": [asdict(a) for a in rows]}, indent=2
        )
    )
    lines = [
        "# Security test report",
        "",
        f"Generated {generated} against the running compose stack. **{safe} of {len(rows)} attacks failed safely.**",
        "",
        "| ID | Attack | STRIDE | Expected | Result |",
        "|---|---|---|---|---|",
    ]
    lines += [f"| {a.id} | {a.title} | {a.stride} | {a.expected} | {a.result} |" for a in rows]
    lines += ["", "## What the stack answered", ""]
    for a in rows:
        lines += [f"### {a.id} {a.title}", ""]
        lines += [f"- {o}" for o in a.observed] or ["- (nothing recorded)"]
        lines.append("")
    (REPORT_DIR / "security-report.md").write_text("\n".join(lines))
