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
from phishlens.detectors import run_all
from phishlens.models import Finding, ParsedEmail, to_json, to_jsonable
from phishlens.parser import PhishLensParseError, parse_email
from phishlens.utils.defang import defang_email, defang_host, defang_ip, defang_text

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

_SEVERITY_STYLES = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "yellow",
    "low": "cyan",
    "info": "dim",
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
    addr = defang_email(email.from_addr) if email.from_addr else None
    if email.from_display:
        display = defang_text(email.from_display)
        from_value: str | None = f'"{display}" <{addr}>' if addr else f'"{display}"'
    else:
        from_value = addr
    rows: list[tuple[str, str | None]] = [
        ("Subject", defang_text(email.subject) if email.subject else None),
        ("From", from_value),
        ("Reply-To", defang_email(email.reply_to) if email.reply_to else None),
        ("Return-Path", defang_email(email.return_path) if email.return_path else None),
        ("To", ", ".join(defang_email(t) for t in email.to)),
        ("Date", email.date.isoformat() if email.date else None),
        ("Message-ID", defang_text(email.message_id) if email.message_id else None),
    ]
    for label, value in rows:
        grid.add_row(label, _t(value))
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
    table.add_row("SPF", _auth_cell(a.spf), _t(defang_host(a.spf_domain)))
    table.add_row("DKIM", _auth_cell(a.dkim), _t(defang_host(a.dkim_domain)))
    table.add_row("DMARC", _auth_cell(a.dmarc), _t(defang_host(a.dmarc_domain)))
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
            _t(defang_host(hop.from_host)),
            _t(defang_host(hop.by_host)),
            _t(defang_ip(hop.ip) if hop.ip else None),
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
        table.add_row(url_cell, _t(defang_host(u.registered_domain)), _t(u.source), _t(display))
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


def render_findings(findings: list[Finding]) -> Table:
    table = Table(title=f"Findings ({len(findings)})", title_justify="left")
    table.add_column("Severity", no_wrap=True)
    table.add_column("ID", no_wrap=True, style="bold")
    table.add_column("Title", overflow="fold", ratio=2)
    table.add_column("Evidence (defanged)", overflow="fold", ratio=4)
    table.add_column("ATT&CK", no_wrap=True)
    for f in findings:
        table.add_row(
            Text(f.severity.upper(), style=_SEVERITY_STYLES.get(f.severity, "")),
            _t(f.id),
            _t(f.title),
            _t(f.evidence),
            _t(f.attack_id),
        )
    return table


def _load(file: Path) -> ParsedEmail:
    try:
        return parse_email(file)
    except PhishLensParseError as exc:
        _stderr().print(Text(f"error: {exc}", style="bold red"))
        raise typer.Exit(code=1) from exc


# ------------------------------------------------------------------ commands


@app.command()
def parse(
    file: Annotated[Path, typer.Argument(help="Path to an .eml file.")],
    as_json: Annotated[bool, typer.Option("--json", help="Print the ParsedEmail as JSON.")] = False,
) -> None:
    """Parse an .eml file and show headers, auth results, hops, URLs and attachments."""
    email = _load(file)
    if as_json:
        typer.echo(to_json(email))
    else:
        render_parsed(email, _stdout())


@app.command()
def analyze(
    file: Annotated[Path, typer.Argument(help="Path to an .eml file.")],
    as_json: Annotated[
        bool, typer.Option("--json", help="Print findings and the parsed email as JSON.")
    ] = False,
) -> None:
    """Parse an .eml file and run every heuristic detector (intel/scoring come later)."""
    email = _load(file)
    findings = run_all(email)
    if as_json:
        typer.echo(to_json({"findings": to_jsonable(findings), "email": to_jsonable(email)}))
        return
    out = _stdout()
    out.print(render_summary(email))
    if findings:
        out.print(render_findings(findings))
    else:
        out.print(Text("No findings.", style="green"))
    out.print(Text("Score: available in Phase 4", style="dim"))


if __name__ == "__main__":  # pragma: no cover
    app()
