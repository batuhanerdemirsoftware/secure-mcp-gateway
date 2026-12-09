"""The file-store MCP server, over real Streamable HTTP (in process) with gateway-signed tokens."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from gateway.signing import CallSigner
from gateway.upstream import root_cause
from mcp_servers import files
from mcp_servers.files import PathRefusedError, confine, run_sandboxed, seed
from tests.fakes import asgi_client, gateway_signer, running, upstream_verifier


@pytest.fixture
def base(tmp_path: Path) -> Path:
    root = tmp_path / "data"
    (root / "alder" / "reports").mkdir(parents=True)
    (root / "alder" / "reports" / "q4.csv").write_text("month,visits\n2026-09,10\n2026-10,14\n")
    (root / "alder" / "notes.md").write_text("# notes\n")
    (root / "alder" / ".secret.txt").write_text("hidden")
    (root / "brightwater").mkdir()
    (root / "brightwater" / "kpis.csv").write_text("a\n1\n")
    return root


class Harness:
    def __init__(self, base: Path) -> None:
        self.signer: CallSigner = gateway_signer()
        self.server: MCPServer = files.build(base, upstream_verifier(self.signer, "files"), "http://files/mcp")
        self.app = self.server.streamable_http_app(stateless_http=True, json_response=True, host="0.0.0.0")  # noqa: S104

    async def call(self, tool: str, args: dict[str, Any], tenant: str = "alder", token: str | None = None) -> Any:
        token = token or self.signer.mint(
            audience="files", agent="alder-research", tenant=tenant, tool=tool, arguments=args
        )
        async with asgi_client(self.app, token) as client:
            return await client.call_tool(tool, args)


async def refused(call: Any) -> str:
    """The error message of a call the server refused at the protocol level."""
    try:
        await call
    except Exception as exc:
        return str(root_cause(exc))
    raise AssertionError("the call was not refused")


@pytest.fixture
async def h(base: Path) -> Any:
    harness = Harness(base)
    async with running(harness.server):
        yield harness


def test_confine(base: Path) -> None:
    root = base / "alder"
    assert confine(root, "reports/q4.csv") == root / "reports" / "q4.csv"
    assert confine(root, "./reports//q4.csv") == root / "reports" / "q4.csv"
    assert confine(root, "") == root
    for bad in ("../brightwater/kpis.csv", "reports/../../x", ".secret.txt", "a\x00b", "..\\brightwater"):
        with pytest.raises(PathRefusedError):
            confine(root, bad)


def test_symlinks_are_refused_even_inside_the_root(base: Path) -> None:
    root = base / "alder"
    os.symlink(base / "brightwater", root / "link")
    os.symlink(root / "notes.md", root / "inner.md")
    with pytest.raises(PathRefusedError, match="symbolic links"):
        confine(root, "link/kpis.csv")
    with pytest.raises(PathRefusedError, match="symbolic links"):
        confine(root, "inner.md")


async def test_list_read_and_summarise(h: Harness) -> None:
    listed = await h.call("list_files", {})
    assert [e["path"] for e in listed.structured_content["result"]] == ["notes.md", "reports"]
    read = await h.call("read_file", {"path": "notes.md"})
    assert read.structured_content == {"path": "notes.md", "text": "# notes\n", "truncated": False}
    summary = await h.call("csv_summary", {"path": "reports/q4.csv"})
    assert summary.structured_content["rows"] == 2
    assert summary.structured_content["columns"][1] == {
        "name": "visits",
        "non_empty": 2,
        "min": 10.0,
        "max": 14.0,
        "mean": 12.0,
    }


async def test_tenants_see_only_their_directory(h: Harness) -> None:
    listed = await h.call("list_files", {}, tenant="brightwater")
    assert [e["path"] for e in listed.structured_content["result"]] == ["kpis.csv"]
    other = await h.call("read_file", {"path": "reports/q4.csv"}, tenant="brightwater")
    assert other.is_error


async def test_write_and_refusals(h: Harness, base: Path) -> None:
    ok = await h.call("write_file", {"path": "reports/new.md", "content": "hello"})
    assert ok.structured_content == {"path": "reports/new.md", "bytes": 5}
    assert (base / "alder" / "reports" / "new.md").read_text() == "hello"
    for args, message in [
        ({"path": "run.sh", "content": "x"}, "can be written"),
        ({"path": "big.txt", "content": "x" * (33 * 1024)}, "larger than 32 KiB"),
        ({"path": "../brightwater/x.txt", "content": "x"}, "not allowed"),
    ]:
        r = await h.call("write_file", args)
        assert r.is_error
        assert message in r.content[0].text


async def test_read_refusals(h: Harness, base: Path) -> None:
    (base / "alder" / "big.txt").write_bytes(b"a" * (64 * 1024 + 10))
    big = await h.call("read_file", {"path": "big.txt"})
    assert big.structured_content["truncated"] is True
    for tool, args in [
        ("read_file", {"path": "missing.md"}),
        ("read_file", {"path": "image.png"}),
        ("csv_summary", {"path": "notes.md"}),
        ("list_files", {"folder": "notes.md"}),
    ]:
        assert (await h.call(tool, args)).is_error, (tool, args)


async def test_call_token_is_bound_to_tool_arguments_and_single_use(h: Harness) -> None:
    args = {"path": "notes.md"}
    token = h.signer.mint(audience="files", agent="a", tenant="alder", tool="read_file", arguments=args)
    assert not (await h.call("read_file", args, token=token)).is_error
    assert "already used" in await refused(h.call("read_file", args, token=token))

    other_args = h.signer.mint(
        audience="files", agent="a", tenant="alder", tool="read_file", arguments={"path": "x.md"}
    )
    assert "these arguments" in await refused(h.call("read_file", args, token=other_args))

    other_tool = h.signer.mint(audience="files", agent="a", tenant="alder", tool="list_files", arguments=args)
    assert "this tool" in await refused(h.call("read_file", args, token=other_tool))


async def test_token_for_another_server_gets_401(h: Harness) -> None:
    token = h.signer.mint(
        audience="helpdesk", agent="a", tenant="alder", tool="read_file", arguments={"path": "notes.md"}
    )
    with pytest.raises(Exception):  # noqa: B017 - the client raises on HTTP 401
        await h.call("read_file", {"path": "notes.md"}, token=token)


def test_sandbox_limits() -> None:
    assert run_sandboxed("import sys, json; print(json.dumps({'n': len(sys.stdin.read())}))", b"abc") == {"n": 3}
    with pytest.raises(ToolError, match="parser"):
        run_sandboxed("open('/tmp/x', 'w').write('x' * 10)", b"")  # FSIZE limit 0: no writes
    with pytest.raises(ToolError, match="parser failed"):
        run_sandboxed("import os; os.environ['HOME']", b"")  # empty environment
    with pytest.raises(ToolError, match="parser produced no result"):
        run_sandboxed("print('[1]')", b"")
    with pytest.raises(ToolError, match="stopped"):
        run_sandboxed("import time; time.sleep(5)", b"", timeout=0.3)


def test_seed_copies_once(tmp_path: Path) -> None:
    src = tmp_path / "seed"
    (src / "alder").mkdir(parents=True)
    (src / "alder" / "a.md").write_text("a")
    os.symlink(src / "alder", src / "evil")
    dst = tmp_path / "data"
    dst.mkdir()
    seed(dst, src)
    assert (dst / "alder" / "a.md").read_text() == "a"
    assert not (dst / "evil").exists()
    (src / "alder" / "a.md").write_text("changed")
    seed(dst, src)
    assert (dst / "alder" / "a.md").read_text() == "a", "a volume with data is left alone"
    seed(dst, tmp_path / "missing")


async def test_health(h: Harness) -> None:
    import httpx2

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=h.app), base_url="http://localhost") as c:
        r = await c.get("/health")
    assert r.json() == {"status": "ok", "server": "files"}
