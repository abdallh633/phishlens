"""PhishLens command-line interface (Typer + Rich)."""

from __future__ import annotations

import contextlib
import json
import logging
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console, Group
from rich.panel import Panel
from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from phishlens import __version__
from phishlens.analysis import analyze_email, write_iocs_csv
from phishlens.config import get_settings
from phishlens.intel import IntelCache, defang_ioc
from phishlens.intel.enrich import (
    DEFAULT_INTEL_WAIT,
    DEFAULT_MAX_LOOKUPS,
    IntelSession,
    open_session,
)
from phishlens.intel.iocs import origin_label
from phishlens.intel.virustotal import VirusTotal
from phishlens.ml.predict import UNTRUSTED_WARNING, LoadedModel, bundled_dir, try_load_model
from phishlens.ml.score import DISABLED_NOTE
from phishlens.models import AnalysisResult, IntelResult, ParsedEmail, to_json
from phishlens.parser import PhishLensParseError, parse_email
from phishlens.report import EXTENSIONS, RENDERERS
from phishlens.report.markdown_report import md
from phishlens.report.view import COVERAGE_NOTES, FindingRow, build_view, finding_rows
from phishlens.scoring.weights import Weights, WeightsError, load_weights
from phishlens.utils.defang import (
    defang_email,
    defang_host,
    defang_ip,
    defang_text,
    defang_url,
)

log = logging.getLogger(__name__)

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

_INTEL_STYLES = {
    "malicious": "bold red",
    "suspicious": "yellow",
    "clean": "green",
    "unknown": "dim",
    "skipped": "dim italic",
    "error": "magenta",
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
    _tolerant_streams()


def _tolerant_streams() -> None:
    """Never crash on a console that can't encode a character (e.g. '→' on Windows cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(ValueError, OSError):  # exotic streams: leave as is
                reconfigure(errors="replace")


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


def render_findings(rows: list[FindingRow], title: str = "Findings") -> Table:
    table = Table(title=f"{title} ({len(rows)})", title_justify="left")
    table.add_column("Severity", no_wrap=True)
    table.add_column("ID", no_wrap=True, style="bold")
    table.add_column("Title", overflow="fold", ratio=2)
    table.add_column("Evidence (defanged)", overflow="fold", ratio=4)
    table.add_column("ATT&CK", no_wrap=True)
    table.add_column("Points", no_wrap=True, justify="right")
    for f in rows:
        table.add_row(
            Text(f.severity.upper(), style=_SEVERITY_STYLES.get(f.severity, "")),
            _t(f.id),
            _t(f.title),
            _t(f.evidence),
            _t(f.attack_id),
            Text(f.points_label, style="" if f.counted else "dim italic"),
        )
    return table


def _load(file: Path) -> ParsedEmail:
    try:
        return parse_email(file)
    except PhishLensParseError as exc:
        _stderr().print(Text(f"error: {exc}", style="bold red"))
        raise typer.Exit(code=2) from exc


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


def render_intel(results: list[IntelResult]) -> Table:
    table = Table(title=f"Threat intel ({len(results)} results)", title_justify="left")
    table.add_column("IOC (defanged)", overflow="fold", ratio=3)
    table.add_column("Type", no_wrap=True)
    table.add_column("Origin", no_wrap=True)
    table.add_column("Provider", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Detail", overflow="fold", ratio=2)
    table.add_column("Cached", no_wrap=True)
    for r in results:
        table.add_row(
            _t(defang_ioc(r.ioc)),
            _t(r.ioc.type),
            _t(origin_label(r.ioc)),
            _t(r.provider),
            Text(r.status, style=_INTEL_STYLES.get(r.status, "")),
            _t(defang_text(r.detail) if r.detail else None),
            Text("yes" if r.cached else "no", style="dim"),
        )
    return table


_VERDICT_STYLES = {
    "malicious": ("bold white on red", "red"),
    "suspicious": ("bold black on yellow", "yellow"),
    "clean": ("bold white on green", "green"),
}


def render_verdict(result: AnalysisResult) -> Panel:
    b = result.breakdown
    badge, border = _VERDICT_STYLES[b.verdict]
    head = Text()
    head.append(f" {b.verdict.upper()} ", style=badge)
    head.append(f"  {b.score}/100", style="bold")
    note_style = "dim" if b.intel_coverage == "full" else "yellow"
    parts: list[Text] = [head, Text(COVERAGE_NOTES[b.intel_coverage], style=note_style)]
    if b.overrides:
        parts.append(Text("Overrides: " + "; ".join(b.overrides), style="dim"))
    if b.top_reasons:
        parts.append(Text("Top reasons", style="bold"))
        parts += [Text(f"{i}. {r}") for i, r in enumerate(b.top_reasons, 1)]
    return Panel(Group(*parts), title="Verdict", border_style=border)


def render_actions(actions: list[str]) -> Panel:
    body = Group(*(Text(f"{i}. {a}") for i, a in enumerate(actions, 1)))
    return Panel(body, title="Recommended actions", border_style="cyan")


def render_terminal(result: AnalysisResult, out: Console) -> None:
    out.print(render_verdict(result))
    out.print(render_summary(result.email))
    main, context = finding_rows(result)
    if main:
        out.print(render_findings(main))
    else:
        out.print(Text("No findings.", style="green"))
    if context:
        table = render_findings(context, "Context: downgraded / informational, 0 points")
        table.style = "dim"
        out.print(table)
    if result.intel:
        out.print(render_intel(result.intel))
    out.print(render_ml(result))
    for note in result.notes:
        out.print(Text(note, style="yellow"))
    if result.actions:
        out.print(render_actions(result.actions))


def render_ml(result: AnalysisResult) -> Table | Text:
    view = build_view(result)
    if not view.ml_rows:
        return Text(f"ML URL model: {view.ml_info}", style="dim")
    table = Table(title="ML URL model", caption=view.ml_info, title_justify="left")
    table.add_column("URL (defanged)", overflow="fold", ratio=3)
    table.add_column("Phishing probability", no_wrap=True)
    table.add_column("Band", no_wrap=True)
    styles = {"high": "bold red", "medium": "yellow", "low": "dim"}
    for r in view.ml_rows:
        bar = "█" * (int(r["pct"]) // 10)
        style = styles[r["band"]]
        table.add_row(_t(r["url"]), Text(f"{r['prob']} {bar}", style=style),
                      Text(r["band"], style=style))  # fmt: skip
    return table


def _load_ml(
    no_ml: bool, model_path: Path | None, trust_model: bool
) -> tuple[LoadedModel | None, str | None]:
    if no_ml:
        return None, DISABLED_NOTE
    if model_path is not None and not trust_model:
        raise _usage_error("--model needs --trust-model: a model file can run arbitrary code")
    model, note = try_load_model(model_path, trust=trust_model)
    if model is not None and model_path is not None:
        _stderr().print(Text(UNTRUSTED_WARNING, style="bold yellow"))
    return model, note


class Format(StrEnum):
    terminal = "terminal"
    json = "json"
    md = "md"
    html = "html"


class FailOn(StrEnum):
    suspicious = "suspicious"
    malicious = "malicious"


_VERDICT_RANK = {"clean": 0, "suspicious": 1, "malicious": 2}
ProgressFn = Callable[[int, int, str], None]


def _reached(verdict: str, fail_on: FailOn | None) -> bool:
    return fail_on is not None and _VERDICT_RANK.get(verdict, -1) >= _VERDICT_RANK[fail_on.value]


def _usage_error(message: str) -> typer.Exit:
    _stderr().print(Text(f"error: {message}", style="bold red"))
    return typer.Exit(code=2)


@contextmanager
def _progress(enabled: bool, label: str) -> Iterator[ProgressFn | None]:
    if not enabled:
        yield None
        return
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        console=_stderr(),
        transient=True,
    ) as bar:
        task = bar.add_task(label, total=None)

        def update(done: int, total: int, detail: str) -> None:
            bar.update(task, completed=done, total=total, description=f"{label}: {detail}")

        yield update


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


def _emit(result: AnalysisResult, formats: list[Format], output: Path | None, stem: str) -> None:
    """Terminal to stdout; json/md/html to stdout, the -o file, or <-o dir>/<stem>.<ext>."""
    file_formats = [f for f in formats if f is not Format.terminal]
    single_file = (
        output is not None and len(file_formats) == 1 and not output.is_dir() and output.suffix
    )
    for fmt in formats:
        if fmt is Format.terminal:
            render_terminal(result, _stdout())
            continue
        content = RENDERERS[fmt.value](result)
        if output is None:
            typer.echo(content, nl=False)
        elif single_file:
            _write(output, content)
        else:
            _write(output / f"{stem}.{EXTENSIONS[fmt.value]}", content)


def _summary_rows(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(entries, key=lambda e: (e["verdict"] == "error", -(e["score"] or 0), e["file"]))


def _summary_md(rows: list[dict[str, Any]]) -> str:
    lines = [
        "# PhishLens batch summary",
        "",
        "| File | Verdict | Score | Top finding | Intel |",
        "|---|---|---:|---|---|",
    ]
    for r in rows:
        score = "" if r["score"] is None else r["score"]
        cells = [r["file"], r["verdict"].upper(), score, r["top_finding"] or "—",
                 r["intel_coverage"] or "—"]  # fmt: skip
        lines.append("| " + " | ".join(md(c) for c in cells) + " |")
    return "\n".join(lines) + "\n"


_SUMMARY_STYLES = {"malicious": "bold red", "suspicious": "yellow", "clean": "green"}


def _summary_table(rows: list[dict[str, Any]]) -> Table:
    table = Table(title=f"Batch summary ({len(rows)} emails)", title_justify="left")
    for col in ("File", "Verdict", "Score", "Top finding", "Intel"):
        table.add_column(col, overflow="fold")
    for r in rows:
        verdict = Text(r["verdict"].upper(), style=_SUMMARY_STYLES.get(r["verdict"], "magenta"))
        table.add_row(
            _t(r["file"]), verdict, _t(r["score"]), _t(r["top_finding"]), _t(r["intel_coverage"])
        )
    return table


def _batch_names(files: list[Path], root: Path) -> list[str]:
    """Report stems: the file stem, or its relative path joined by '__' if stems collide."""
    stems = [f.stem for f in files]
    return [
        f.stem if stems.count(f.stem) == 1 else "__".join(f.relative_to(root).with_suffix("").parts)
        for f in files
    ]


@dataclass
class _RunOptions:
    formats: list[Format]
    output: Path | None
    weights: Weights
    session: IntelSession | None
    notes: list[str]
    max_lookups: int
    export_iocs: Path | None
    fail_on: FailOn | None
    recursive: bool
    fail_on_error: bool = False
    model: LoadedModel | None = None
    ml_note: str | None = None


@app.command(
    epilog="Exit codes: 0 = OK; 1 = --fail-on threshold reached, or (with --fail-on-error) "
    "an email in a folder could not be analyzed; "
    "2 = usage error, or parse error on single-file input."
)
def analyze(
    target: Annotated[Path, typer.Argument(help="An .eml file, or a folder of .eml files.")],
    formats: Annotated[
        list[Format] | None,
        typer.Option("--format", "-f", help="Output format; repeat for several."),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Output file (one file, one format) or folder."),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", hidden=True)] = False,
    offline: Annotated[
        bool, typer.Option("--offline", help="No network calls at all (skip threat intel).")
    ] = False,
    no_vt: Annotated[bool, typer.Option("--no-vt", help="Skip VirusTotal.")] = False,
    no_urlhaus: Annotated[bool, typer.Option("--no-urlhaus", help="Skip URLhaus.")] = False,
    no_malwarebazaar: Annotated[
        bool, typer.Option("--no-malwarebazaar", help="Skip MalwareBazaar.")
    ] = False,
    max_lookups: Annotated[
        int, typer.Option("--max-lookups", min=0, help="Max IOCs looked up per email.")
    ] = DEFAULT_MAX_LOOKUPS,
    intel_wait: Annotated[
        float,
        typer.Option("--intel-wait", min=0, help="Max seconds to wait for rate-limit tokens."),
    ] = DEFAULT_INTEL_WAIT,
    refresh: Annotated[
        bool, typer.Option("--refresh", help="Ignore cached intel (results are still cached).")
    ] = False,
    weights_path: Annotated[
        Path | None, typer.Option("--weights", help="Custom weights.yaml.")
    ] = None,
    export_iocs: Annotated[
        Path | None, typer.Option("--export-iocs", help="Write raw IOCs to this CSV file.")
    ] = None,
    fail_on: Annotated[
        FailOn | None,
        typer.Option("--fail-on", help="Exit 1 when a verdict reaches this level."),
    ] = None,
    recursive: Annotated[
        bool, typer.Option("--recursive", "-r", help="Include sub-folders (folder input).")
    ] = False,
    fail_on_error: Annotated[
        bool,
        typer.Option(
            "--fail-on-error",
            help="Exit 1 if any email in a folder could not be parsed or analyzed "
            "(it may be an evasion attempt).",
        ),
    ] = False,
    no_ml: Annotated[bool, typer.Option("--no-ml", help="Skip the ML URL model.")] = False,
    model_path: Annotated[
        Path | None,
        typer.Option("--model", help="Custom ML model (.joblib); needs --trust-model."),
    ] = None,
    trust_model: Annotated[
        bool,
        typer.Option("--trust-model", help="Allow loading --model (model files can run code)."),
    ] = False,
) -> None:
    """Analyze an email (or a folder of emails): detectors, threat intel, score and report."""
    chosen = list(formats or [])
    if as_json:
        chosen.append(Format.json)
    chosen = list(dict.fromkeys(chosen or [Format.terminal]))
    try:
        weights = load_weights(weights_path)
    except WeightsError as exc:
        raise _usage_error(str(exc)) from None

    notes: list[str] = []
    model, ml_note = _load_ml(no_ml, model_path, trust_model)
    if model is not None:
        notes.extend(model.notes)
    elif ml_note and not no_ml:
        notes.append(ml_note)
    session = open_session(
        get_settings(),
        offline=offline,
        use_vt=not no_vt,
        use_urlhaus=not no_urlhaus,
        use_malwarebazaar=not no_malwarebazaar,
        thresholds=weights.intel_thresholds,
        intel_wait=intel_wait,
        refresh=refresh,
        notes=notes,
    )
    opts = _RunOptions(chosen, output, weights, session, notes, max_lookups, export_iocs,
                       fail_on, recursive, fail_on_error, model, ml_note)  # fmt: skip
    try:
        code = _analyze_batch(target, opts) if target.is_dir() else _analyze_file(target, opts)
    finally:
        if session is not None:
            session.close()
    if code:
        raise typer.Exit(code=code)


def _export(results: list[AnalysisResult], path: Path | None) -> None:
    if path is not None:
        rows = write_iocs_csv(results, path)
        _stderr().print(Text(f"Wrote {rows} IOCs (live values!) to {path}", style="dim"))


def _analyze_file(target: Path, o: _RunOptions) -> int:
    file_formats: list[Format] = [f for f in o.formats if f is not Format.terminal]
    if o.output is None and len(file_formats) > 1:
        raise _usage_error("several file formats need -o DIR")
    try:
        email = parse_email(target)
    except PhishLensParseError as exc:
        raise _usage_error(str(exc)) from exc
    interactive = Format.terminal in o.formats and o.session is not None
    with _progress(interactive, "Intel lookups") as progress:
        result = analyze_email(
            email,
            weights=o.weights,
            session=o.session,
            notes=o.notes,
            max_lookups=o.max_lookups,
            source=target.name,
            ml=o.model,
            ml_note=o.ml_note,
            progress=progress,
        )
    _emit(result, o.formats, o.output, target.stem)
    _export([result], o.export_iocs)
    return 1 if _reached(result.verdict, o.fail_on) else 0


def _analyze_batch(root: Path, o: _RunOptions) -> int:
    files = sorted(root.rglob("*.eml") if o.recursive else root.glob("*.eml"))
    file_formats: list[Format] = [f for f in o.formats if f is not Format.terminal]
    if file_formats and o.output is None:
        raise _usage_error("folder input with file formats needs -o DIR")
    if o.output is not None and o.output.exists() and not o.output.is_dir():
        raise _usage_error(f"-o must be a folder for folder input: {o.output}")
    results: list[AnalysisResult] = []
    entries: list[dict[str, Any]] = []
    with _progress(True, "Analyzing") as progress:
        for i, (path, name) in enumerate(zip(files, _batch_names(files, root), strict=True)):
            if progress:
                progress(i, len(files), path.name)
            try:
                result = analyze_email(
                    parse_email(path),
                    weights=o.weights,
                    session=o.session,
                    notes=o.notes,
                    max_lookups=o.max_lookups,
                    source=path.name,
                    ml=o.model,
                    ml_note=o.ml_note,
                )
            except Exception as exc:  # one bad file must not stop the batch
                log.error("failed to analyze %s: %s", path, exc)
                entries.append(
                    {
                        "file": name + path.suffix,
                        "verdict": "error",
                        "score": None,
                        "top_finding": f"{type(exc).__name__}: {exc}"[:200],
                        "intel_coverage": None,
                    }
                )
                continue
            results.append(result)
            if o.output is not None and file_formats:
                _emit(result, file_formats, o.output, name)
            contributions = result.breakdown.contributions
            entries.append(
                {
                    "file": name + path.suffix,
                    "verdict": result.verdict,
                    "score": result.score,
                    "top_finding": contributions[0].finding_id if contributions else None,
                    "intel_coverage": result.breakdown.intel_coverage,
                }
            )
        if progress:
            progress(len(files), len(files), "done")
    rows = _summary_rows(entries)
    if o.output is not None:
        _write(o.output / "summary.json", json.dumps(rows, indent=2, ensure_ascii=False) + "\n")
        _write(o.output / "summary.md", _summary_md(rows))
    out = _stdout()  # the batch summary table is always shown
    out.print(_summary_table(rows))
    for note in dict.fromkeys(o.notes):
        out.print(Text(note, style="yellow"))
    _export(results, o.export_iocs)
    if o.fail_on_error and any(e["verdict"] == "error" for e in entries):
        return 1
    return 1 if any(_reached(r.verdict, o.fail_on) for r in results) else 0


# ------------------------------------------------------------------ ML commands


@app.command("predict-url")
def predict_url(
    urls: Annotated[list[str], typer.Argument(help="URL strings to score.")],
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
    model_path: Annotated[
        Path | None, typer.Option("--model", help="Custom model (.joblib); needs --trust-model.")
    ] = None,
    trust_model: Annotated[bool, typer.Option("--trust-model")] = False,
) -> None:
    """Score URL strings with the ML model. The URLs are NEVER visited: only their text is used."""
    model, note = _load_ml(False, model_path, trust_model)
    if model is None:
        raise _usage_error(note or "ML model unavailable")
    scores = model.score(urls)
    if as_json:
        rows = [{"url": s.url, "prob": s.prob, "band": s.band} for s in scores]
        typer.echo(json.dumps(rows, indent=2))
        return
    out = _stdout()
    table = Table(title=f"ML URL model {model.version} (URLs never visited)", title_justify="left")
    table.add_column("URL (defanged)", overflow="fold")
    table.add_column("Phishing probability", no_wrap=True)
    table.add_column("Band", no_wrap=True)
    for s in scores:
        style = {"high": "bold red", "medium": "yellow"}.get(s.band, "green")
        table.add_row(_t(defang_url(s.url)), Text(f"{s.prob:.2f}", style=style),
                      Text(s.band, style=style))  # fmt: skip
    out.print(table)
    out.print(
        Text(f"thresholds: high {model.t_high:.2f} · medium {model.t_medium:.2f}", style="dim")
    )


@app.command("train-url-model")
def train_url_model(
    data: Annotated[Path, typer.Option("--data", help="Labelled URL CSV (e.g. PhiUSIIL).")],
    out: Annotated[
        Path | None, typer.Option("--out", help="Output folder (default: the bundled model).")
    ] = None,
    ham: Annotated[
        list[Path] | None,
        typer.Option(
            "--ham",
            help="Real legitimate mail (tar.bz2 or folder) for the cross-dataset benign FPR "
            "check; repeatable.",
        ),
    ] = None,
    plots: Annotated[Path | None, typer.Option("--plots", help="Folder for PNG plots.")] = None,
    url_col: Annotated[str, typer.Option("--url-col")] = "URL",
    label_col: Annotated[str, typer.Option("--label-col")] = "label",
    phishing_label: Annotated[
        str, typer.Option("--phishing-label", help="Label value meaning phishing (PhiUSIIL: 0).")
    ] = "0",
    max_iter: Annotated[int, typer.Option("--max-iter", min=1)] = 300,
) -> None:
    """Train the URL model (needs the ml extra). Never downloads or visits anything."""
    try:
        from phishlens.ml.train import TrainConfig, train
    except ImportError:  # pragma: no cover - sklearn missing
        raise _usage_error("install phishlens[ml] to train") from None
    cfg = TrainConfig(max_iter=max_iter, plots_dir=plots, ham_paths=list(ham or []))
    err = _stderr()
    manifest = train(data, out or bundled_dir(), cfg, url_col=url_col, label_col=label_col,
                     phishing_value=phishing_label, log=lambda m: err.print(Text(m)))  # fmt: skip
    size = manifest["model_size_bytes"]
    _stdout().print(
        Text(f"model {manifest['model_version']} written ({size:,} bytes)", style="green")
    )


# ------------------------------------------------------------------ cache commands

cache_app = typer.Typer(help="Inspect or clear the threat-intel cache.", no_args_is_help=True)
app.add_typer(cache_app, name="cache")


def _open_cache() -> IntelCache:
    return IntelCache(get_settings().cache_dir / "intel.db")


@cache_app.command("stats")
def cache_stats() -> None:
    """Cached intel entries per provider and today's VirusTotal budget."""
    cache = _open_cache()
    try:
        stats = cache.stats()
        used = cache.budget_used(VirusTotal.name)
    finally:
        cache.close()
    out = _stdout()
    table = Table(title="Intel cache", title_justify="left")
    table.add_column("Provider")
    table.add_column("Live entries", justify="right")
    for provider, count in stats.items():
        table.add_row(provider, str(count))
    if not stats:
        table.add_row(Text("(empty)", style="dim"), "0")
    out.print(table)
    out.print(f"VirusTotal daily budget: {used}/{VirusTotal.daily_limit} used today (UTC)")


@cache_app.command("clear")
def cache_clear() -> None:
    """Delete every cached intel result (the daily quota record is kept)."""
    cache = _open_cache()
    try:
        removed = cache.clear()
    finally:
        cache.close()
    _stdout().print(f"Removed {removed} cached intel result(s).")


if __name__ == "__main__":  # pragma: no cover
    app()
