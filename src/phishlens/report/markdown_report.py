"""GitHub-flavoured Markdown report, ticket-friendly.

Everything shown is defanged (by the view) and escaped here: attacker-controlled text
(subject, display names, link text, file names) must never become Markdown or HTML. ``<``,
``>`` and ``&`` become entities (GitHub would render raw tags); Markdown specials and ``|``
(which breaks tables) are backslash-escaped; newlines are flattened.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from phishlens.models import AnalysisResult
from phishlens.report.view import SECTIONS, FindingRow, ReportView, build_view

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+!|~])")


def md(text: object) -> str:
    """Escape one value for inline Markdown / a table cell."""
    value = " ".join(str(text).split())
    value = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MD_SPECIAL.sub(r"\\\1", value)


def _table(headers: list[str], rows: list[list[object]]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(md(c) for c in row) + " |" for row in rows]
    return out


def _verdict(v: ReportView) -> list[str]:
    lines = [f"## {v.emoji} {v.verdict.upper()} — {v.score}/100", "", f"_{md(v.coverage_note)}_"]
    if v.overrides:
        lines += ["", "Overrides: " + md("; ".join(v.overrides))]
    if v.contributions:
        lines += ["", "<details><summary>Score breakdown</summary>", ""]
        lines += _table(
            ["Finding", "Category", "Base", "×", "Points", "Instances"],
            [[c["id"], c["category"], c["base"], c["multiplier"], c["applied"], c["instances"]]
             for c in v.contributions],
        )  # fmt: skip
        lines += ["", f"Raw total {v.raw_total} → score {v.score} (cap 100).", "", "</details>"]
    return lines


def _reasons(v: ReportView) -> list[str]:
    return [f"{i}. {md(r)}" for i, r in enumerate(v.reasons, 1)] or ["_No scoring findings._"]


def _kv(rows: list[tuple[str, str]]) -> list[str]:
    return _table(["Field", "Value"], [[k, val] for k, val in rows])


def _finding_table(rows: list[FindingRow]) -> list[str]:
    return _table(
        ["Severity", "ID", "Title", "Evidence (defanged)", "ATT&CK", "Points"],
        [
            [f.severity.upper(), f.id, f.title, f.evidence, f.attack_id, f.points_label]
            for f in rows
        ],
    )


def _findings(v: ReportView) -> list[str]:
    lines = _finding_table(v.findings) if v.findings else ["_No findings._"]
    if v.context:
        lines += ["", "<details><summary>Context (downgraded / informational, 0 points)</summary>",
                  ""]  # fmt: skip
        lines += _finding_table(v.context) + ["", "</details>"]
    return lines


def _rows(
    items: list[dict[str, str]], keys: list[str], headers: list[str], empty: str
) -> list[str]:
    if not items:
        return [f"_{empty}_"]
    return _table(headers, [[item[k] for k in keys] for item in items])


def _intel(v: ReportView) -> list[str]:
    lines = _rows(
        v.intel,
        ["ioc", "type", "origin", "provider", "status", "detail", "cached"],
        ["IOC (defanged)", "Type", "Origin", "Provider", "Status", "Detail", "Cached"],
        "No threat-intel lookups.",
    )
    return lines + ([""] + [f"> {md(n)}" for n in v.notes] if v.notes else [])


def _ml(v: ReportView) -> list[str]:
    lines = [f"_{md(v.ml_info)}_"]
    if v.ml_rows:
        lines += [""] + _table(
            ["URL (defanged)", "Phishing probability", "Band"],
            [
                [r["url"], f"{r['prob']} {'█' * (int(r['pct']) // 10)}", r["band"]]
                for r in v.ml_rows
            ],
        )
    return lines


def _summary(v: ReportView) -> list[str]:
    return _kv(v.summary)


def _authentication(v: ReportView) -> list[str]:
    return _table(["Check", "Result", "Domain"], [list(r) for r in v.authentication])


def _urls(v: ReportView) -> list[str]:
    return _rows(
        v.urls,
        ["url", "domain", "source", "display_text"],
        ["URL (defanged, never visited)", "Registered domain", "Source", "Link text"],
        "No URLs.",
    )


def _attachments(v: ReportView) -> list[str]:
    return _rows(
        v.attachments,
        ["filename", "declared", "detected", "size", "sha256", "flags"],
        ["Name", "Declared", "Detected", "Size", "SHA-256", "Flags"],
        "No attachments.",
    )


def _received(v: ReportView) -> list[str]:
    return _rows(
        v.received,
        ["index", "from", "by", "ip", "timestamp", "delay"],
        ["#", "From", "By", "IP", "Timestamp", "Delay"],
        "No Received headers.",
    )


def _iocs(v: ReportView) -> list[str]:
    return _rows(
        v.iocs,
        ["ioc", "type", "origin", "related", "intel_status"],
        ["IOC (defanged)", "Type", "Origin", "Related findings", "Intel"],
        "No IOCs.",
    )


def _actions(v: ReportView) -> list[str]:
    return [f"{i}. {md(a)}" for i, a in enumerate(v.actions, 1)]


def _metadata(v: ReportView) -> list[str]:
    return _kv(v.metadata)


_RENDERERS: dict[str, Callable[[ReportView], list[str]]] = {
    "verdict": _verdict,
    "reasons": _reasons,
    "summary": _summary,
    "authentication": _authentication,
    "findings": _findings,
    "intel": _intel,
    "ml": _ml,
    "urls": _urls,
    "attachments": _attachments,
    "received": _received,
    "iocs": _iocs,
    "actions": _actions,
    "metadata": _metadata,
}


def render_markdown(result: AnalysisResult) -> str:
    v = build_view(result)
    lines = ["# PhishLens report", ""]
    for key, title in SECTIONS:
        if key != "verdict":
            lines += [f"### {title}", ""]
        lines += _RENDERERS[key](v) + [""]
    return "\n".join(lines).rstrip() + "\n"
