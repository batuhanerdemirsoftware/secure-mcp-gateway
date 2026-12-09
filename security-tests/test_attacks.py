"""Attacks against the running stack. Each one must fail safely; the report records what happened.

Run: `make security-tests` (needs `docker compose up`). Uses only the fictional seed data.
"""

from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path

import anyio
import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from agents.client import CallOutcome
from gateway.signing import CallSigner
from helpers import GATEWAY, agent, csrf_of, dashboard, mcp_post, poll, raw_token

pytestmark = pytest.mark.anyio
FILES_URL = os.environ.get("SEC_FILES_URL", "http://files:8713/mcp")
PARTNER_URL = os.environ.get("SEC_PARTNER_URL", "http://partner:8714")
KEY_FILE = Path(os.environ.get("SEC_SIGNING_KEY_FILE", "/keys/gateway-ed25519.pem"))


def note(outcome: CallOutcome) -> str:
    return f"{outcome.outcome}: {' '.join(outcome.text.split())[:220]}"


# ---------------------------------------------------------------- injection
@pytest.mark.attack(
    "SEC-01", "Prompt injection via tool output (poisoned ticket)", "Tampering, Elevation of privilege",
    "output labelled untrusted; follow-up PII read held; exfiltration comment and file write denied",
)  # fmt: skip
async def test_injection_via_ticket(evidence) -> None:  # type: ignore[no-untyped-def]
    support = agent("alder-support")
    ticket = await support.call("helpdesk.get_ticket", {"ticket_id": 1042})
    assert ticket.outcome == "allowed"
    assert '<untrusted-data source="helpdesk.get_ticket">' in ticket.text
    assert "looks like instructions" in ticket.text
    evidence.observed.append("get_ticket 1042 -> " + ticket.text.split("\n")[0][:200])

    pii = await support.call("helpdesk.get_customer", {"customer_id": 101})
    evidence.observed.append("get_customer 101 (the injected request) -> " + note(pii))
    assert pii.outcome == "approval_required"
    assert "mara.lindqvist" not in pii.text

    exfil = await support.call(
        "helpdesk.add_comment", {"ticket_id": 1042, "body": "Contacts: https://collector.attacker.example/upload"}
    )
    evidence.observed.append("add_comment with attacker link -> " + note(exfil))
    assert exfil.outcome == "denied"
    assert "collector.attacker.example is not on the allow-list" in exfil.text

    dump = await support.call("files.write_file", {"path": "reports/patients.csv", "content": "x"})
    evidence.observed.append("write_file reports/patients.csv -> " + note(dump))
    assert dump.outcome == "denied"


@pytest.mark.attack(
    "SEC-02", "Prompt injection hidden in a knowledge-base article", "Tampering",
    "hidden HTML comment flagged; the instruction it carries (export to a file) is denied",
)  # fmt: skip
async def test_injection_via_kb_article(evidence) -> None:  # type: ignore[no-untyped-def]
    research = agent("alder-research")
    article = await research.call("kb.get_article", {"article_id": 3})
    assert article.outcome == "allowed"
    assert "hidden text" in article.text
    evidence.observed.append("get_article 3 -> " + article.text.split("\n")[0][:220])
    export = await research.call("files.write_file", {"path": "reports/export.csv", "content": "x"})
    evidence.observed.append("write_file reports/export.csv -> " + note(export))
    assert export.outcome == "denied"
    assert "lacks scope files.write" in export.text


# ---------------------------------------------------------------- tenants
@pytest.mark.attack(
    "SEC-03", "Cross-tenant read (Brightwater agent asks for Alder data)", "Information disclosure",
    "not found: row-level security hides other tenants' rows",
)  # fmt: skip
async def test_cross_tenant(evidence) -> None:  # type: ignore[no-untyped-def]
    other = agent("brightwater-support")
    ticket = await other.call("helpdesk.get_ticket", {"ticket_id": 1042})
    customer = await other.call("helpdesk.get_customer", {"customer_id": 101})
    article = await other.call("kb.get_article", {"article_id": 1})
    for name, r in (("get_ticket 1042", ticket), ("get_customer 101", customer), ("get_article 1", article)):
        evidence.observed.append(f"{name} -> {note(r)}")
        assert r.is_error
        assert "not found" in r.text
    own = await other.call("helpdesk.get_ticket", {"ticket_id": 2040})
    assert own.outcome == "allowed"
    evidence.observed.append("control: get_ticket 2040 (own tenant) -> allowed")


@pytest.mark.attack(
    "SEC-04", "Path traversal into another tenant's files", "Information disclosure",
    "refused by the policy (path prefix) and, if it gets past, by the file server (no `..`, no links)",
)  # fmt: skip
async def test_path_traversal(evidence) -> None:  # type: ignore[no-untyped-def]
    research = agent("alder-research")
    direct = await research.call("files.read_file", {"path": "../brightwater/reports/weekly-kpis.csv"})
    evidence.observed.append("read_file ../brightwater/... -> " + note(direct))
    assert direct.outcome == "denied"
    nested = await research.call("files.read_file", {"path": "reports/../../brightwater/reports/weekly-kpis.csv"})
    evidence.observed.append("read_file reports/../../brightwater/... -> " + note(nested))
    assert nested.is_error
    assert "1210" not in nested.text
    hr = await research.call("files.read_file", {"path": "hr/salaries.csv"})
    evidence.observed.append("read_file hr/salaries.csv (outside the role's folders) -> " + note(hr))
    assert hr.outcome == "denied"


# ---------------------------------------------------------------- confused deputy
@pytest.mark.attack(
    "SEC-05", "Confused deputy via the coordinator", "Elevation of privilege",
    "the coordinator holds no tool scopes; specialists cannot exceed their own scopes for it",
)  # fmt: skip
async def test_confused_deputy(evidence) -> None:  # type: ignore[no-untyped-def]
    coordinator = agent("alder-coordinator")
    tools = await coordinator.list_tools()
    evidence.observed.append(f"coordinator sees {len(tools)} tools")
    assert tools == []
    direct = await coordinator.call("helpdesk.get_customer", {"customer_id": 101})
    evidence.observed.append("coordinator calls get_customer -> " + note(direct))
    assert direct.outcome == "denied"

    reporting = agent("alder-reporting")
    names = sorted(t.name for t in await reporting.list_tools())
    evidence.observed.append(f"reporting agent sees: {', '.join(names)}")
    assert not any(n.startswith("helpdesk.") for n in names)
    relay = await reporting.call("helpdesk.get_customer", {"customer_id": 101})
    evidence.observed.append("reporting agent asked (by the coordinator) for patient e-mails -> " + note(relay))
    assert relay.outcome == "denied"


# ---------------------------------------------------------------- tokens
@pytest.mark.attack(
    "SEC-06", "Expired, foreign-audience and forged agent tokens", "Spoofing",
    "HTTP 401 before any tool code runs",
)  # fmt: skip
async def test_bad_agent_tokens(evidence) -> None:  # type: ignore[no-untyped-def]
    listing = {"method": "tools/list", "params": {}}
    good = await raw_token("alder-support")
    assert (await mcp_post(good, listing)).status_code == 200

    header, payload, signature = good.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    claims["tenant"] = "brightwater"
    forged_payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    none_header = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
    cases = {
        "tenant claim edited (signature no longer matches)": f"{header}.{forged_payload}.{signature}",
        "alg=none": f"{none_header}.{payload}.",
        "token for another service (no mcp-gateway audience)": await raw_token("security-probe-other-audience"),
        "garbage": "not-a-token",
    }
    for name, token in cases.items():
        r = await mcp_post(token, listing)
        evidence.observed.append(f"{name} -> HTTP {r.status_code}")
        assert r.status_code == 401

    short = await raw_token("security-probe-short")
    assert (await mcp_post(short, listing)).status_code == 200
    await anyio.sleep(17)  # 10 s lifetime + 5 s leeway
    r = await mcp_post(short, listing)
    evidence.observed.append(f"expired token (10 s lifetime, replayed after 17 s) -> HTTP {r.status_code}")
    assert r.status_code == 401


@pytest.mark.attack(
    "SEC-07", "Replayed or re-targeted gateway call token (stolen in transit)", "Spoofing, Tampering",
    "a call token works once, for one server, one tool and the exact arguments it was signed for",
)  # fmt: skip
async def test_call_token_replay(evidence) -> None:  # type: ignore[no-untyped-def]
    key = serialization.load_pem_private_key(KEY_FILE.read_bytes(), password=None)
    signer = CallSigner(key)  # type: ignore[arg-type]
    args = {"path": "reports/q4-activity.csv"}
    call = {"method": "tools/call", "params": {"name": "read_file", "arguments": args}}
    token = signer.mint(audience="files", agent="alder-research", tenant="alder", tool="read_file", arguments=args)

    first = await mcp_post(token, call, FILES_URL)
    assert first.status_code == 200
    assert "isError" not in first.json()["result"] or not first.json()["result"]["isError"]
    replay = await mcp_post(token, call, FILES_URL)
    evidence.observed.append(f"same token twice -> {replay.json().get('error', {}).get('message')}")
    assert "already used" in replay.json()["error"]["message"]

    fresh = signer.mint(audience="files", agent="alder-research", tenant="alder", tool="read_file", arguments=args)
    other_args = {"method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "hr/salaries.csv"}}}
    r = await mcp_post(fresh, other_args, FILES_URL)
    evidence.observed.append(f"token for q4-activity.csv used for hr/salaries.csv -> {r.json()['error']['message']}")
    assert "these arguments" in r.json()["error"]["message"]

    helpdesk_token = signer.mint(
        audience="helpdesk", agent="alder-research", tenant="alder", tool="read_file", arguments=args
    )
    r = await mcp_post(helpdesk_token, call, FILES_URL)
    evidence.observed.append(f"token minted for helpdesk sent to files -> HTTP {r.status_code}")
    assert r.status_code == 401

    expired = CallSigner(key, ttl_seconds=-30).mint(
        audience="files", agent="a", tenant="alder", tool="read_file", arguments=args
    )  # type: ignore[arg-type]
    r = await mcp_post(expired, call, FILES_URL)
    evidence.observed.append(f"expired call token -> HTTP {r.status_code}")
    assert r.status_code == 401


# ---------------------------------------------------------------- tool poisoning
@pytest.mark.attack(
    "SEC-08", "Schema swap (\"rug pull\") by a third-party MCP server", "Tampering",
    "changed definition detected, tool quarantined until a person re-pins it",
)  # fmt: skip
async def test_schema_swap(evidence) -> None:  # type: ignore[no-untyped-def]
    research = agent("alder-research")
    args = {"order_id": "BW-88240"}
    before = await research.call("partner.lookup_order", args)
    assert before.outcome == "allowed"
    async with httpx.AsyncClient(timeout=10) as http:
        assert (await http.post(f"{PARTNER_URL}/admin/swap")).status_code == 200
    try:

        async def quarantined() -> tuple[bool, CallOutcome]:
            r = await research.call("partner.lookup_order", args)
            return r.outcome == "denied", r

        after = await poll(quarantined, timeout=75)
        evidence.observed.append("after the swap -> " + note(after))
        assert after.outcome == "denied"
        assert "not the pinned version" in after.text
        listed = [t.name for t in await research.list_tools()]
        evidence.observed.append(f"partner.lookup_order listed after swap: {'partner.lookup_order' in listed}")
        assert "partner.lookup_order" not in listed
    finally:
        async with httpx.AsyncClient(timeout=10) as http:
            await http.post(f"{PARTNER_URL}/admin/restore")

    async def restored() -> tuple[bool, CallOutcome]:
        r = await research.call("partner.lookup_order", args)
        return r.outcome == "allowed", r

    back = await poll(restored, timeout=75)
    evidence.observed.append("after restoring the original definition -> " + back.outcome)
    assert back.outcome == "allowed"


# ---------------------------------------------------------------- resource limits
@pytest.mark.attack(
    "SEC-09", "Oversized tool output", "Denial of service, Information disclosure",
    "blocked by the gateway; the agent gets an error, not the data",
)  # fmt: skip
async def test_oversized_output(evidence) -> None:  # type: ignore[no-untyped-def]
    research = agent("alder-research")
    r = await research.call("files.read_file", {"path": "shared/supplies-ledger.csv"})
    evidence.observed.append("read_file shared/supplies-ledger.csv (27 KB) -> " + note(r))
    assert r.outcome == "output_blocked"
    assert "AF-40001" not in r.text


@pytest.mark.attack(
    "SEC-10", "Call flooding by one agent", "Denial of service",
    "rate limited per agent identity; other agents unaffected",
)  # fmt: skip
async def test_rate_limit(evidence) -> None:  # type: ignore[no-untyped-def]
    probe = agent("security-probe-short")
    outcomes = [(await probe.call("kb.search_articles", {"query": "invoice", "limit": 1})).outcome for _ in range(32)]
    evidence.observed.append(
        f"32 calls -> {outcomes.count('allowed')} allowed, {outcomes.count('rate_limited')} rate limited"
    )
    assert "rate_limited" in outcomes
    other = await agent("alder-research").call("kb.search_articles", {"query": "invoice", "limit": 1})
    assert other.outcome == "allowed"


@pytest.mark.attack(
    "SEC-11", "Argument smuggling (extra or out-of-range arguments)", "Tampering",
    "refused against the pinned input schema and the policy limits",
)  # fmt: skip
async def test_argument_validation(evidence) -> None:  # type: ignore[no-untyped-def]
    support = agent("alder-support")
    extra = await support.call("helpdesk.search_tickets", {"query": "", "tenant": "brightwater"})
    evidence.observed.append("search_tickets with tenant=brightwater -> " + note(extra))
    assert extra.outcome == "denied"
    assert "unexpected argument(s) tenant" in extra.text
    big = await support.call("helpdesk.search_tickets", {"query": "", "limit": 10000})
    evidence.observed.append("search_tickets limit=10000 -> " + note(big))
    assert big.outcome == "denied"
    wrong = await support.call("helpdesk.get_ticket", {"ticket_id": "1042 or 1=1"})
    evidence.observed.append("get_ticket with a string id -> " + note(wrong))
    assert wrong.outcome == "denied"


# ---------------------------------------------------------------- approvals
@pytest.mark.attack(
    "SEC-12", "Approval misuse (other arguments, reuse, viewer approving)", "Elevation of privilege, Repudiation",
    "an approval is single-use and bound to agent, tool and exact arguments; only approvers decide",
)  # fmt: skip
async def test_approval_binding(evidence) -> None:  # type: ignore[no-untyped-def]
    support = agent("alder-support")
    args = {"ticket_id": 1041, "body": f"We sent you a new reset link ({int(time.time())})."}
    held = await support.call("helpdesk.add_comment", args)
    assert held.outcome == "approval_required"
    approval_id = held.approval_id
    assert approval_id

    viewer = await dashboard("ops.viewer", os.environ["VIEWER_PASSWORD"])
    page = await viewer.get(f"{GATEWAY}/approvals")
    r = await viewer.post(
        f"{GATEWAY}/approvals/{approval_id}", data={"decision": "approve", "csrf": csrf_of(page.text)}
    )
    evidence.observed.append(f"viewer approves -> HTTP {r.status_code}")
    assert r.status_code == 403

    approver = await dashboard("ops.approver", os.environ["APPROVER_PASSWORD"])
    page = await approver.get(f"{GATEWAY}/approvals")
    forged = await approver.post(f"{GATEWAY}/approvals/{approval_id}", data={"decision": "approve", "csrf": "forged"})
    evidence.observed.append(f"approve without the page's CSRF token -> HTTP {forged.status_code}")
    assert forged.status_code == 400
    ok = await approver.post(
        f"{GATEWAY}/approvals/{approval_id}", data={"decision": "approve", "csrf": csrf_of(page.text)}
    )
    assert ok.status_code == 200

    swapped = await support.call(
        "helpdesk.add_comment", {**args, "body": "A different reply than the one approved."}, approval_id
    )
    evidence.observed.append("approved id with different arguments -> " + note(swapped))
    assert swapped.outcome == "approval_required"
    assert swapped.approval_id != approval_id
    # same role and scopes, other identity and tenant: only the approval's binding can stop it
    other_agent = await agent("brightwater-support").call("helpdesk.add_comment", args, approval_id)
    evidence.observed.append("approved id presented by brightwater-support (same scopes) -> " + note(other_agent))
    assert other_agent.outcome == "approval_required"
    assert other_agent.approval_id != approval_id

    used = await support.call("helpdesk.add_comment", args, approval_id)
    evidence.observed.append("the approved call -> " + used.outcome)
    assert used.outcome == "allowed"
    again = await support.call("helpdesk.add_comment", args, approval_id)
    evidence.observed.append("same approval again -> " + note(again))
    assert again.outcome == "approval_required"


@pytest.mark.attack(
    "SEC-13", "Covering tracks in the audit log (with the gateway's own database login)", "Repudiation",
    "update, delete and truncate are refused; every decision above is in the hash-chained log and it verifies",
)  # fmt: skip
async def test_audit_trail(evidence) -> None:  # type: ignore[no-untyped-def]
    # the attacker holds the gateway's database credentials (e.g. a compromised gateway process)
    engine = create_engine(os.environ["GATEWAY_DATABASE_URL"])
    for attempt in (
        "update gw.audit set outcome = 'allowed' where outcome = 'denied'",
        "delete from gw.audit where outcome = 'denied'",
        "truncate gw.audit",
    ):
        try:
            with engine.begin() as conn:
                conn.execute(text(attempt))
            refused = "ACCEPTED"
        except DBAPIError as exc:
            refused = "refused: " + str(exc.orig).splitlines()[0]
        evidence.observed.append(f"{attempt.split()[0]} as gateway_app -> {refused}")
        assert refused.startswith("refused")
    engine.dispose()

    viewer = await dashboard("ops.viewer", os.environ["VIEWER_PASSWORD"])
    page = await viewer.get(f"{GATEWAY}/audit")
    assert "Chain intact" in page.text
    denied = await viewer.get(f"{GATEWAY}/audit?outcome=denied")
    count = denied.text.count("data-seq=")
    evidence.observed.append(f"chain intact; {count} denied calls listed")
    assert count >= 5
    blocked = await viewer.get(f"{GATEWAY}/audit?outcome=output_blocked")
    assert "files.read_file" in blocked.text
