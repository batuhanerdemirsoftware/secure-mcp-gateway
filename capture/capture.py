"""Capture the cover, the README screenshots and the demo GIF from the running stack.

Runs inside the `capture` container (headless Chromium). The browser uses the same localhost URLs a
person would (http://localhost:8700, :8780, :16686); every request is rewritten to the matching
service inside the compose network, and anything else is blocked.
    python capture.py cover /out      -> 00-cover.png (static HTML, fonts inlined, no network)
    python capture.py shots /out      -> 01..06 PNGs (1600 x 1000)
    python capture.py gif   /out      -> demo.gif (<= 20 s)
    python capture.py look  /out      -> every screen at desktop and phone width (design review)
"""

from __future__ import annotations

import asyncio
import base64
import html
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import Browser, BrowserContext, Page, Route, sync_playwright

ROUTES = {"localhost:8700": "gateway:8700", "localhost:8780": "keycloak:8080", "localhost:16686": "jaeger:16686"}
GATEWAY = "http://localhost:8700"
SIZE = {"width": 1600, "height": 1000}
PHONE = {"width": 390, "height": 844}
FONTS = Path(os.environ.get("FONT_DIR", "/fonts"))
FFMPEG = shutil.which("ffmpeg") or "/usr/bin/ffmpeg"


def _forward() -> None:
    """Listen on the localhost ports a person would use and pipe each connection to its service."""

    async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()

    async def serve() -> None:
        for listen, target in ROUTES.items():
            host, port = target.split(":")

            async def handle(
                r: asyncio.StreamReader, w: asyncio.StreamWriter, host: str = host, port: str = port
            ) -> None:
                ur, uw = await asyncio.open_connection(host, int(port))
                await asyncio.gather(pipe(r, uw), pipe(ur, w), return_exceptions=True)

            await asyncio.start_server(handle, "127.0.0.1", int(listen.split(":")[1]))
        await asyncio.Event().wait()

    threading.Thread(target=lambda: asyncio.run(serve()), daemon=True).start()
    time.sleep(0.3)


def _guard(route: Route) -> None:
    url = urlsplit(route.request.url)
    if url.scheme in ("data", "file", "blob") or url.netloc in ROUTES:
        route.continue_()
    else:
        route.abort()


def _context(browser: Browser, **kwargs: object) -> BrowserContext:
    context = browser.new_context(**kwargs)  # type: ignore[arg-type]
    context.route("**/*", _guard)
    return context


def _login(page: Page, user: str = "ops.approver") -> None:
    password = os.environ["APPROVER_PASSWORD" if user == "ops.approver" else "VIEWER_PASSWORD"]
    page.goto(f"{GATEWAY}/auth/login", wait_until="networkidle")
    page.fill("#username", user)
    page.fill("#password", password)
    page.click("#kc-login")
    page.wait_for_url(f"{GATEWAY}/**")
    page.wait_for_load_state("networkidle")


def _font_css() -> str:
    faces = [("Switchyard Display", "space-grotesk", w) for w in (500, 600, 700)]
    faces += [("Switchyard Sans", "inter", w) for w in (400, 500, 600)]
    faces += [("Switchyard Mono", "jetbrains-mono", w) for w in (400, 600)]
    css = []
    for family, stem, weight in faces:
        data = base64.b64encode((FONTS / f"{stem}-latin-{weight}-normal.woff2").read_bytes()).decode()
        css.append(
            f'@font-face {{ font-family: "{family}"; font-weight: {weight}; '
            f'src: url(data:font/woff2;base64,{data}) format("woff2"); }}'
        )
    return "<style>" + "\n".join(css) + "</style>"


def _static(page: Page, name: str, replacements: dict[str, str]) -> None:
    text = (Path(__file__).parent / name).read_text(encoding="utf-8")
    for key, value in {"<!--FONTS-->": _font_css(), **replacements}.items():
        text = text.replace(key, value)
    page.set_content(text, wait_until="networkidle")
    page.wait_for_timeout(300)


def cover(out: Path) -> None:
    """The cover: static HTML with the fonts inlined, no network."""
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = _context(browser, viewport=SIZE).new_page()
        _static(page, "cover.html", {})
        page.screenshot(path=out / "00-cover.png")
        browser.close()


def _trace_id(page: Page) -> str:
    page.goto(f"{GATEWAY}/audit", wait_until="networkidle")
    link = page.locator("a[href*='/trace/']").last
    return (link.get_attribute("href") or "").rsplit("/", 1)[-1]


def look(out: Path) -> None:
    """Every screen at desktop and phone width."""
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        for name, viewport in (("desk", SIZE), ("phone", PHONE)):
            page = _context(browser, viewport=viewport).new_page()
            _login(page)
            for path in ("/", "/approvals", "/tools", "/audit", "/audit?outcome=quarantined", "/signed-out"):
                page.goto(f"{GATEWAY}{path}", wait_until="networkidle")
                page.wait_for_timeout(400)
                slug = path.strip("/").replace("?", "-").replace("=", "-") or "overview"
                page.screenshot(path=out / f"look-{name}-{slug}.png", full_page=True)
            page.goto(f"{GATEWAY}/auth/callback?state=bad", wait_until="networkidle")
            page.screenshot(path=out / f"look-{name}-error.png")
        viewer = _context(browser, viewport=SIZE).new_page()
        _login(viewer, "ops.viewer")
        viewer.goto(f"{GATEWAY}/approvals", wait_until="networkidle")
        viewer.screenshot(path=out / "look-desk-viewer-approvals.png", full_page=True)
        browser.close()


def terminal(page: Page, transcript: Path) -> None:
    """The agents' transcript, rendered as a terminal window."""
    lines = []
    for raw in transcript.read_text(encoding="utf-8").splitlines():
        if not raw.strip() or raw.startswith(("planner:", " Container")):
            continue
        cls = (
            "ok"
            if raw.startswith("✓")
            else "hold"
            if raw.startswith(("⏸", "…"))
            else "stop"
            if raw.startswith("✗")
            else "info"
        )
        # the bundled mono font has no pause glyph: draw it in CSS
        shown = html.escape(raw).replace("⏸", '<i class="pause" aria-label="held"></i>')
        lines.append(f'<div class="l {cls}">{shown}</div>')
    _static(page, "terminal.html", {"<!--LINES-->": "".join(lines)})


def shots(out: Path) -> None:
    """The README screenshots, 1600 x 1000."""
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = _context(browser, viewport=SIZE).new_page()
        _login(page)
        page.goto(f"{GATEWAY}/", wait_until="networkidle")
        page.wait_for_timeout(600)
        page.screenshot(path=out / "01-control-plane.png")
        page.goto(f"{GATEWAY}/approvals", wait_until="networkidle")
        page.screenshot(path=out / "02-approval-queue.png")
        page.goto(f"{GATEWAY}/tools", wait_until="networkidle")
        page.screenshot(path=out / "03-tool-pin-quarantine.png")
        page.goto(f"{GATEWAY}/audit", wait_until="networkidle")
        page.screenshot(path=out / "04-audit-chain.png")
        trace = _trace_id(page)
        page.goto(f"http://localhost:16686/trace/{trace}", wait_until="networkidle")
        page.wait_for_timeout(2500)
        page.screenshot(path=out / "05-trace-agents-gateway-servers.png")
        transcript = Path("/transcript/agents-demo.txt")
        if transcript.exists():
            terminal(page, transcript)
            page.screenshot(path=out / "06-agents-terminal.png")
        browser.close()


def gif(out: Path) -> None:
    """Wow first: the switchboard after an attack, then a person approves exactly one write and sees it go through."""
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
        browser = pw.chromium.launch()
        setup = _context(browser, viewport={"width": 1280, "height": 800})
        page = setup.new_page()
        _login(page)
        state = setup.storage_state()
        setup.close()
        context = _context(
            browser,
            viewport={"width": 1280, "height": 800},
            record_video_dir=tmp,
            record_video_size={"width": 1280, "height": 800},
            storage_state=state,
        )
        page = context.new_page()
        page.goto(f"{GATEWAY}/", wait_until="networkidle")
        page.wait_for_timeout(4200)  # wow first: a quarantined tool, a stopped route, a held write
        page.goto(f"{GATEWAY}/approvals", wait_until="networkidle")
        page.wait_for_timeout(1400)
        button = page.locator("li.card-pending", has_text="files.write_file").first.locator(
            "button", has_text="Approve once"
        )
        button.hover()
        page.wait_for_timeout(800)
        button.click()
        page.wait_for_load_state("networkidle")
        page.wait_for_timeout(1400)
        page.goto(f"{GATEWAY}/", wait_until="networkidle")
        page.evaluate("window.scrollTo({top: 420, behavior: 'smooth'})")
        # the waiting agent re-presents its call with the approval id; the live table picks it up
        page.wait_for_function(
            "() => { const r = document.querySelector('table.events tbody tr');"
            " return r && r.textContent.includes('files.write_file') && r.textContent.includes('allowed'); }",
            timeout=15000,
        )
        page.wait_for_timeout(2600)
        page.goto(f"{GATEWAY}/audit", wait_until="networkidle")
        page.wait_for_timeout(2600)
        video = page.video
        context.close()
        browser.close()
        if video is None:
            raise RuntimeError("video recording was not enabled")
        _to_gif(Path(video.path()), Path(tmp), out / "demo.gif")


def _to_gif(webm: Path, tmp: Path, target: Path) -> None:
    palette = tmp / "palette.png"
    scale = "fps=10,scale=960:-1:flags=lanczos"
    base = [FFMPEG, "-y", "-loglevel", "error"]
    trim = ["-ss", "0.5", "-t", "19.5"]  # skip the first frames while the browser paints
    subprocess.run(
        [*base, *trim, "-i", str(webm), "-vf", f"{scale},palettegen=max_colors=96:stats_mode=diff", str(palette)],
        check=True,
    )
    use = "paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle"
    subprocess.run(
        [*base, *trim, "-i", str(webm), "-i", str(palette), "-lavfi", f"{scale}[x];[x][1:v]{use}", str(target)],
        check=True,
    )


if __name__ == "__main__":
    mode, target_dir = sys.argv[1], Path(sys.argv[2])
    _forward()
    {"look": look, "cover": cover, "shots": shots, "gif": gif}[mode](target_dir)
