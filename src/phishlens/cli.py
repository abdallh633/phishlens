"""PhishLens command-line interface (Typer + Rich)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from phishlens import __version__
from phishlens.models import ParsedEmail, to_json
from phishlens.parser import PhishLensParseError, parse_email
from phishlens.parser.urls import defang_text

app = typer.Typer(
    name="phishlens",
    help="Phishing email analysis & detection tool.",
    no_args_is_help=True,
    add_completion=False,
)


def _stdout() -> Console:
    # Created per call (not at import) so terminal width / env is read at run time.
    return Console()


def _stderr() -> Console:
    return Console(stderr=True)


_AUTH_STYLES = {
    "pass": "bold green",
    "fail": "bold red",
    "softfail": "yellow",
    "neutral": "yellow",
    "temperror": "magenta",
    "permerror": "magenta",
    "none": "dim",
}


def _version_callback(value: bool) -> None:
    if value:
        _stdout().print(f"phishlens {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version", "-V", callback=_version_callback, is_eager=True, help="Show version."
        ),
    ] = False,
) -> None:
    """PhishLens: parse, detect, enrich and score phishing emails."""


# ------------------------------------------------------------------ rendering helpers


def _t(value: object | None, style: str = "") -> Text:
    """User-controlled data is always wrapped in Text so Rich markup is never interpreted."""
    if value is None or value == "":
        return Text("—", style="dim")
    return Text(str(value), style=style)


def _auth_cell(result: str | None) -> Text:
    if result is None:
        return Text("missing", style="dim italic")
    return Text(result, style=_AUTH_STYLES.get(result, "yellow"))


def render_summary(email: ParsedEmail) -> Panel:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold cyan", no_wrap=True)
    grid.add_column(overflow="fold")
    from_value = (
        f'"{email.from_display}" <{email.from_addr}>' if email.from_display else email.from_addr
    )
    rows: list[tuple[str, object | None]] = [
        ("Subject", email.subject),
        ("From", from_value),
        ("Reply-To", email.reply_to),
        ("Return-Path", email.return_path),
        ("To", ", ".join(email.to)),
        ("Date", email.date.isoformat() if email.date else None),
        ("Message-ID", email.message_id),
    ]
    for label, value in rows:
        grid.add_row(label, _t(defang_text(str(value)) if value else value))
    counts = Text(
        f"{len(email.received)} hops · {len(email.urls)} URLs · "
        f"{len(email.attachments)} attachments",
        style="dim",
    )
    return Panel(Group(grid, Text(""), counts), title="Email summary", border_style="cyan")


def render_auth(email: ParsedEmail) -> Table:
    a = email.auth
    table = Table(title=f"Authentication (source: {a.source})", title_justify="left")
    table.add_column("Check", style="bold")
    table.add_column("Result")
    table.add_column("Domain")
    table.add_row("SPF", _auth_cell(a.spf), _t(a.spf_domain))
    table.add_row("DKIM", _auth_cell(a.dkim), _t(a.dkim_domain))
    table.add_row("DMARC", _auth_cell(a.dmarc), _t(a.dmarc_domain))
    return table


def render_received(email: ParsedEmail) -> Table:
    table = Table(title="Received hops (origin → destination)", title_justify="left")
    for col in ("#", "From host", "By host", "IP", "Timestamp", "Delay"):
        table.add_column(col, overflow="fold")
    for hop in email.received:
        delay = None
        if hop.delay_seconds is not None:
            style = "red" if hop.delay_seconds < 0 or hop.delay_seconds > 3600 else ""
            delay = _t(f"{hop.delay_seconds:+.0f}s", style)
        table.add_row(
            str(hop.index),
            _t(hop.from_host),
            _t(hop.by_host),
            _t(hop.ip),
            _t(hop.timestamp.isoformat() if hop.timestamp else None),
            delay or _t(None),
        )
    return table


def render_urls(email: ParsedEmail) -> Table:
    table = Table(title="URLs (defanged — never visited)", title_justify="left")
    table.add_column("URL", overflow="fold", ratio=3)
    table.add_column("Registered domain", overflow="fold")
    table.add_column("Source", no_wrap=True)
    table.add_column("Display text", overflow="fold", ratio=2)
    for u in email.urls:
        url_cell = Text(u.defanged, style="yellow")
        if u.wrapped_url:
            url_cell.append("\n(unwrapped)", style="dim")
        display = defang_text(u.display_text) if u.display_text else None
        table.add_row(url_cell, _t(u.registered_domain), _t(u.source), _t(display))
    return table


def render_attachments(email: ParsedEmail) -> Table:
    table = Table(title="Attachments (static analysis only)", title_justify="left")
    table.add_column("Name", overflow="fold")
    table.add_column("Declared / detected type", overflow="fold")
    table.add_column("Size", justify="right")
    table.add_column("SHA-256", overflow="fold")
    table.add_column("Flags", overflow="fold")
    for att in email.attachments:
        types = Text(att.content_type_declared)
        types.append("\n" + att.content_type_detected, style="dim")
        flags = Text(", ".join(att.flags) or "—", style="bold red" if att.flags else "dim")
        table.add_row(_t(att.filename), types, f"{att.size:,}", _t(att.sha256), flags)
    return table


def render_parsed(email: ParsedEmail, out: Console) -> None:
    out.print(render_summary(email))
    out.print(render_auth(email))
    if email.received:
        out.print(render_received(email))
    else:
        out.print(Text("No Received headers.", style="dim"))
    if email.urls:
        out.print(render_urls(email))
    else:
        out.print(Text("No URLs found.", style="dim"))
    if email.attachments:
        out.print(render_attachments(email))
    else:
        out.print(Text("No attachments.", style="dim"))


# ------------------------------------------------------------------ commands


@app.command()
def parse(
    file: Annotated[Path, typer.Argument(help="Path to an .eml file.")],
    as_json: Annotated[
        bool, typer.Option("--json", help="Print the ParsedEmail as JSON.")
    ] = False,
) -> None:
    """Parse an .eml file and show headers, auth results, hops, URLs and attachments."""
    try:
        email = parse_email(file)
    except PhishLensParseError as exc:
        _stderr().print(Text(f"error: {exc}", style="bold red"))
        raise typer.Exit(code=1) from exc
    if as_json:
        typer.echo(to_json(email))
    else:
        render_parsed(email, _stdout())


@app.command()
def analyze(
    target: Annotated[Path, typer.Argument(help="An .eml file or a folder of .eml files.")],
) -> None:
    """Full analysis with detections, intel and scoring (coming in Phase 2–4)."""
    _stderr().print(
        Text("analyze is not implemented yet — use `phishlens parse` for now.", style="yellow")
    )
    raise typer.Exit(code=2)


if __name__ == "__main__":  # pragma: no cover
    app()
