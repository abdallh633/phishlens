"""Reports: JSON schema, shared section order, Markdown/HTML escaping, XSS, IOC export."""

from __future__ import annotations

import csv
import json
import re
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from phishlens.analysis import (
    FIXED_TIME_ENV,
    IOC_CSV_WARNING,
    analysis_time,
    analyze_email,
    write_iocs_csv,
)
from phishlens.models import AnalysisResult, ParsedEmail
from phishlens.report import render_html, render_json, render_markdown
from phishlens.report.html_report import CSP, gauge_svg
from phishlens.report.markdown_report import md
from phishlens.report.view import SECTIONS, build_view, safe_permalink

SCHEMA = json.loads((Path(__file__).parents[1] / "docs" / "report.schema.json").read_text("utf-8"))
FIXTURES = sorted((Path(__file__).parent / "fixtures").glob("*.eml"))
Parse = Callable[[str], ParsedEmail]


def _result(parsed: Parse, name: str) -> AnalysisResult:
    return analyze_email(parsed(name), source=name)


# ------------------------------------------------------------------ JSON


def test_schema_itself_is_valid() -> None:
    Draft202012Validator.check_schema(SCHEMA)


@pytest.mark.parametrize("path", FIXTURES, ids=lambda p: p.name)
def test_every_fixture_report_matches_schema(path: Path) -> None:
    from phishlens.parser import parse_email

    data = json.loads(render_json(analyze_email(parse_email(path))))
    errors = sorted(Draft202012Validator(SCHEMA).iter_errors(data), key=str)
    assert errors == [], [f"{list(e.absolute_path)}: {e.message}" for e in errors[:5]]


def test_json_keys_follow_section_order(parsed: Parse) -> None:
    data = json.loads(render_json(_result(parsed, "html_mismatch.eml")))
    assert list(data) == ["schema_version", "tool_version", *(k for k, _ in SECTIONS)]
    assert data["schema_version"] == "1.0"
    assert data["summary"]["from_addr"] == "service@paypa1-account.com"  # raw values
    assert data["urls"][0]["defanged"].startswith("hxxps://")  # existing companion field


# ------------------------------------------------------------------ section order


def test_markdown_and_html_follow_the_same_section_order(parsed: Parse) -> None:
    result = _result(parsed, "html_mismatch.eml")
    markdown, html = render_markdown(result), render_html(result)
    titles = [title for key, title in SECTIONS if key != "verdict"]
    md_positions = [markdown.index(f"### {t}") for t in titles]
    html_positions = [html.index(f"<h2>{t}") for t in titles]
    assert md_positions == sorted(md_positions)
    assert html_positions == sorted(html_positions)
    assert markdown.index("MALICIOUS") < md_positions[0]


# ------------------------------------------------------------------ Markdown


def test_markdown_verdict_line_and_defanging(parsed: Parse) -> None:
    markdown = render_markdown(_result(parsed, "html_mismatch.eml"))
    assert "## 🔴 MALICIOUS — 100/100" in markdown
    assert "_Score computed without threat intel._" in markdown
    assert "paypa1-account.com" not in markdown  # everything human-readable is defanged
    assert "paypa1\\-account" not in markdown  # '-' is not over-escaped


def test_md_escape() -> None:
    assert md("a|b") == "a\\|b"
    assert md("<b>x</b> & y") == "&lt;b&gt;x&lt;/b&gt; &amp; y"
    assert md("*bold* _it_ [l](u) `c`") == "\\*bold\\* \\_it\\_ \\[l\\]\\(u\\) \\`c\\`"
    assert md("line1\nline2") == "line1 line2"


def test_markdown_context_section(parsed: Parse) -> None:
    markdown = render_markdown(_result(parsed, "benign_newsletter.eml"))
    assert "## 🟢 CLEAN" in markdown


# ------------------------------------------------------------------ HTML


class _Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))


def _tags(html: str) -> list[tuple[str, dict[str, str | None]]]:
    parser = _Tags()
    parser.feed(html)
    return parser.tags


def test_html_is_self_contained_and_script_free(parsed: Parse) -> None:
    html = render_html(_result(parsed, "html_mismatch.eml"))
    tags = _tags(html)
    metas = [a for t, a in tags if t == "meta" and a.get("http-equiv") == "Content-Security-Policy"]
    assert [m["content"] for m in metas] == [CSP]
    assert not [t for t, _ in tags if t in {"script", "iframe", "object", "embed", "link", "img"}]
    assert not [a for _, a in tags if any(k.startswith("on") for k in a)]
    assert "http://" not in html and "https://" not in html  # nothing live, nothing loaded


def test_html_only_links_to_intel_permalinks(parsed: Parse) -> None:
    result = _result(parsed, "html_mismatch.eml")
    from phishlens.models import IOC, IntelResult

    ioc = IOC("url", result.email.urls[0].raw, "html_href", 3)
    result.intel = [
        IntelResult("virustotal", ioc, "malicious", 7, 0, 94, "7/94 engines",
                    "https://www.virustotal.com/gui/url/abc"),
        IntelResult("urlhaus", ioc, "malicious", 1, 0, 1, "listed", "javascript:alert(1)"),
    ]  # fmt: skip
    links = [a for t, a in _tags(render_html(result)) if t == "a"]
    assert links == [
        {"href": "https://www.virustotal.com/gui/url/abc", "rel": "noopener noreferrer",
         "target": "_blank"}
    ]  # fmt: skip
    assert safe_permalink("https://evil.example/") is None


def test_html_body_preview_is_escaped_and_truncated(parsed: Parse) -> None:
    result = _result(parsed, "auth_pass.eml")
    result.email.body_text = "<b>hi</b> https://evil.example.net/x " + "A" * 6000
    view = build_view(result)
    assert view.body_truncated and len(view.body_preview) == 5000
    html = render_html(result)
    assert "&lt;b&gt;hi&lt;/b&gt;" in html and "hxxps://evil[.]example[.]net/x" in html
    assert "<b>hi</b>" not in html


def test_gauge_is_numeric_only() -> None:
    svg = str(gauge_svg(150, "malicious"))
    assert ">100<" in svg and 'stroke="#d92d20"' in svg
    assert ">0<" in str(gauge_svg(-5, "clean"))


# ------------------------------------------------------------------ XSS


ACTIVE = re.compile(r"<\s*script|<\s*img|<[^>]*\bon\w+\s*=", re.IGNORECASE)


def test_xss_payloads_are_inert_in_html(parsed: Parse) -> None:
    html = render_html(_result(parsed, "xss_payload.eml"))
    tags = _tags(html)
    assert not [t for t, _ in tags if t in {"script", "img"}]
    assert not [a for _, a in tags if any(k.startswith("on") for k in a)]
    assert not ACTIVE.search(html.split("</style>", 1)[1])
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html  # shown as text
    assert "{{7*7}}" in html  # never evaluated as a template
    subject_cell = re.search(r"<td class=\"k\">Subject</td><td>(.*?)</td>", html)
    assert subject_cell and "49" not in subject_cell.group(1)


def test_xss_payloads_are_inert_in_markdown(parsed: Parse) -> None:
    markdown = render_markdown(_result(parsed, "xss_payload.eml"))
    assert not ACTIVE.search(markdown)
    assert "&lt;script&gt;alert\\(1\\)&lt;/script&gt;" in markdown
    assert "\\{\\{7\\*7\\}\\}" in markdown and "Invoice 49" not in markdown
    # a pipe in the subject must not break the table row
    subject_row = next(line for line in markdown.splitlines() if line.startswith("| Subject |"))
    assert subject_row.count(" | ") == 1


def test_xss_terminal_and_json_keep_text(parsed: Parse) -> None:
    data = json.loads(render_json(_result(parsed, "xss_payload.eml")))
    assert data["summary"]["subject"].startswith("<script>")  # JSON keeps raw values


# ------------------------------------------------------------------ IOC export / time


def test_ioc_records(parsed: Parse) -> None:
    result = _result(parsed, "attachment_double_ext.eml")
    (hash_ioc,) = [i for i in result.iocs if i.type == "sha256"]
    assert hash_ioc.filename == "invoice.pdf.exe" and hash_ioc.origin == "attachment"
    assert hash_ioc.defanged.startswith("invoice.pdf.exe (sha256 ")
    assert hash_ioc.related_findings == ["ATT_DOUBLE_EXT", "ATT_TYPE_MISMATCH"]
    assert hash_ioc.intel_status == "not_checked"
    phish = _result(parsed, "html_mismatch.eml")
    lure = next(i for i in phish.iocs if i.type == "url")
    assert "URL_TEXT_MISMATCH" in lure.related_findings


def test_export_iocs_csv(parsed: Parse, tmp_path: Path) -> None:
    results = [_result(parsed, "html_mismatch.eml"), _result(parsed, "attachment_double_ext.eml")]
    out = tmp_path / "sub" / "iocs.csv"
    rows = write_iocs_csv(results, out)
    lines = out.read_text(encoding="utf-8").splitlines()
    assert lines[0] == IOC_CSV_WARNING
    records = list(csv.DictReader(lines[1:]))
    assert len(records) == rows and rows >= 3
    assert any(r["value"].startswith("https://secure-login.paypa1-account.com") for r in records)
    assert {r["source"] for r in records} == {"html_mismatch.eml", "attachment_double_ext.eml"}


def test_fixed_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(FIXED_TIME_ENV, "2026-01-02T03:04:05")
    assert analysis_time().isoformat() == "2026-01-02T03:04:05+00:00"
    monkeypatch.delenv(FIXED_TIME_ENV)
    assert analysis_time().tzinfo is not None
