"""Report renderers: JSON, Markdown and self-contained HTML, all from one AnalysisResult."""

from __future__ import annotations

from phishlens.report.html_report import render_html
from phishlens.report.json_report import build_report, render_json
from phishlens.report.markdown_report import render_markdown

RENDERERS = {"json": render_json, "md": render_markdown, "html": render_html}
EXTENSIONS = {"json": "json", "md": "md", "html": "html"}

__all__ = ["EXTENSIONS", "RENDERERS", "build_report", "render_html", "render_json",
           "render_markdown"]  # fmt: skip
