"""Self-contained HTML report (one file, no JavaScript, nothing loaded from the network).

SECURITY — email content is attacker-controlled:
- Jinja2 autoescaping is ON for everything (``select_autoescape(default=True)``). The only
  ``Markup`` we create is the SVG gauge, built here from an integer score.
- A CSP meta tag (``default-src 'none'; style-src 'unsafe-inline'; img-src data:;``) forbids
  scripts, external fonts / styles / images and any phone-home request.
- IOCs are never ``<a>`` links: they are shown defanged in ``<code>``. The only links are
  intel permalinks (VirusTotal / URLhaus / MalwareBazaar), with ``rel="noopener noreferrer"``.
- The email's HTML body is never rendered; only its text version, escaped, defanged and
  truncated, inside a collapsed ``<details>``.
"""

from __future__ import annotations

import math

from jinja2 import Environment, PackageLoader, select_autoescape
from markupsafe import Markup

from phishlens.models import AnalysisResult
from phishlens.report.view import SECTIONS, build_view

CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:;"
VERDICT_COLORS = {"malicious": "#d92d20", "suspicious": "#dc6803", "clean": "#079455"}

_ENV = Environment(
    loader=PackageLoader("phishlens.report", "templates"),
    autoescape=select_autoescape(default=True, default_for_string=True),
    trim_blocks=True,
    lstrip_blocks=True,
)


def gauge_svg(score: int, verdict: str) -> Markup:
    """Score ring as inline SVG (our own markup: the only thing marked safe)."""
    score = max(0, min(100, int(score)))
    radius = 52
    circumference = 2 * math.pi * radius
    offset = circumference * (1 - score / 100)
    color = VERDICT_COLORS.get(verdict, "#667085")
    # nosec B704: only our own SVG is marked safe; its inputs are an int clamped to 0-100 and
    # a colour from a fixed table. No attacker-controlled text reaches this string.
    return Markup(  # nosec B704
        '<svg class="gauge" viewBox="0 0 120 120" width="132" height="132" role="img" '
        f'aria-label="Score {score} of 100">'
        f'<circle cx="60" cy="60" r="{radius}" fill="none" stroke="var(--ring)" '
        'stroke-width="12"/>'
        f'<circle cx="60" cy="60" r="{radius}" fill="none" stroke="{color}" stroke-width="12" '
        f'stroke-linecap="round" stroke-dasharray="{circumference:.2f}" '
        f'stroke-dashoffset="{offset:.2f}" transform="rotate(-90 60 60)"/>'
        f'<text x="60" y="58" text-anchor="middle" class="gauge-score">{score}</text>'
        '<text x="60" y="78" text-anchor="middle" class="gauge-max">/ 100</text>'
        "</svg>"
    )


def render_html(result: AnalysisResult) -> str:
    view = build_view(result)
    template = _ENV.get_template("report.html.j2")
    return template.render(
        v=view,
        sections=SECTIONS,
        csp=CSP,
        gauge=gauge_svg(view.score, view.verdict),
        verdict_color=VERDICT_COLORS[view.verdict],
    )
