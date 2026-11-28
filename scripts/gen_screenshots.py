"""Generate README screenshots with a local headless Chromium browser (not run in CI).

    python scripts/gen_screenshots.py [--browser PATH]

- docs/images/report-html.png: docs/examples/01_m365_credential_harvest.html, rendered.
- docs/images/terminal.png: the Rich terminal view, recorded as SVG and rendered the same way.

Looks for Microsoft Edge / Google Chrome / Chromium in the usual places. Everything is local:
the example report has a CSP that forbids network access, and no URL from an email is opened.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGES = ROOT / "docs" / "images"
CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
]


def find_browser(explicit: str | None) -> str | None:
    if explicit:
        return explicit
    for name in ("msedge", "google-chrome", "chromium", "chromium-browser", "chrome"):
        if found := shutil.which(name):
            return found
    return next((c for c in CANDIDATES if Path(c).exists()), None)


def screenshot(browser: str, page: Path, out: Path, size: str) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.unlink(missing_ok=True)  # so _wait_for sees the new file, not an old one
    # A fresh profile per call: otherwise a second headless instance hands off to the first
    # (still shutting down) and exits without writing the screenshot.
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        subprocess.run(
            [browser, "--headless=new", "--disable-gpu", "--hide-scrollbars",
             "--no-first-run", f"--user-data-dir={profile}",
             "--force-color-profile=srgb", "--blink-settings=preferredColorScheme=1",
             f"--window-size={size}", f"--screenshot={out}", page.resolve().as_uri()],
            check=True,
            timeout=120,
        )  # fmt: skip
        _wait_for(out)


def _wait_for(path: Path, timeout: float = 60.0) -> None:
    """The browser launcher can exit before the screenshot is written: wait for the file."""
    deadline = time.monotonic() + timeout
    last = -1
    while time.monotonic() < deadline:
        size = path.stat().st_size if path.exists() else -1
        if size > 0 and size == last:
            return
        last = size
        time.sleep(1.0)
    raise RuntimeError(f"the browser did not write {path}")


def terminal_svg(target: Path) -> None:
    """Record the Rich terminal view and save it as an HTML page wrapping the SVG."""
    os.environ["PHISHLENS_FIXED_TIME"] = "2026-01-01T00:00:00+00:00"
    from rich.console import Console

    from phishlens.analysis import analyze_email
    from phishlens.cli import render_terminal
    from phishlens.ml.predict import try_load_model
    from phishlens.parser import parse_email

    console = Console(record=True, width=118, force_terminal=True, color_system="truecolor",
                      file=io.StringIO(), legacy_windows=False)  # fmt: skip
    path = ROOT / "samples" / "01_m365_credential_harvest.eml"
    model, note = try_load_model()  # same as the CLI: bundled, hash-verified model
    result = analyze_email(parse_email(path), source=path.name, ml=model, ml_note=note)
    render_terminal(result, console)
    svg = console.export_svg(title=f"phishlens analyze samples/{path.name} --offline")
    svg = re.sub(r"@font-face\s*\{[^}]*\}", "", svg)  # no web fonts: stay offline
    # Browsers won't screenshot a bare .svg file reliably: wrap it in a minimal page.
    page = f'<!DOCTYPE html><html><body style="margin:0;background:#fff">{svg}</body></html>'
    target.write_text(page, encoding="utf-8")


def main(argv: list[str]) -> int:
    browser = find_browser(argv[argv.index("--browser") + 1] if "--browser" in argv else None)
    if not browser:
        print(
            "No Chromium-based browser found; take the screenshots manually "
            "(see docs/dev-log/HANDOFF.md)."
        )
        return 1
    screenshot(browser, ROOT / "docs" / "examples" / "01_m365_credential_harvest.html",
               IMAGES / "report-html.png", "1100,1500")  # fmt: skip
    with tempfile.TemporaryDirectory() as tmp:
        page = Path(tmp) / "terminal.html"
        terminal_svg(page)
        screenshot(browser, page, IMAGES / "terminal.png", "1480,1440")
    print(f"wrote {IMAGES / 'report-html.png'} and {IMAGES / 'terminal.png'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
