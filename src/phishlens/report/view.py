"""One report model for every format: section order + display-ready (defanged) values.

``SECTIONS`` is the single source of the content order; the JSON, Markdown and HTML
renderers all iterate it, so the formats never drift. Values here are *defanged but not
escaped*: each renderer escapes for its own syntax (Markdown / HTML).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from phishlens.detectors.findings import FINDING_DEFS
from phishlens.intel.iocs import defang_ioc, origin_label, safe_filename
from phishlens.models import AnalysisResult
from phishlens.utils.defang import defang_email, defang_host, defang_ip, defang_text, defang_url

SCHEMA_VERSION = "1.0"
BODY_PREVIEW_CHARS = 5000

SECTIONS: tuple[tuple[str, str], ...] = (
    ("verdict", "Verdict"),
    ("reasons", "Top reasons"),
    ("summary", "Summary"),
    ("authentication", "Authentication"),
    ("findings", "Findings"),
    ("intel", "Threat intel"),
    ("urls", "URLs"),
    ("attachments", "Attachments"),
    ("received", "Received hops"),
    ("iocs", "IOCs"),
    ("actions", "Recommended actions"),
    ("metadata", "Metadata"),
)
SECTION_KEYS = tuple(key for key, _ in SECTIONS)

VERDICT_EMOJI = {"malicious": "🔴", "suspicious": "🟠", "clean": "🟢"}
COVERAGE_NOTES = {
    "full": "Threat intel: full coverage.",
    "partial": "Threat intel: partial — some lookups were skipped or failed.",
    "none": "Score computed without threat intel.",
}
# Only links to intel permalinks are ever rendered as <a>; IOCs never are.
PERMALINK_PREFIXES = (
    "https://www.virustotal.com/gui/",
    "https://urlhaus.abuse.ch/",
    "https://bazaar.abuse.ch/",
)


@dataclass
class FindingRow:
    severity: str
    id: str
    title: str
    evidence: str
    attack_id: str
    points: int
    category: str
    fp_note: str


@dataclass
class ReportView:
    verdict: str
    score: int
    emoji: str
    coverage: str
    coverage_note: str
    overrides: list[str]
    contributions: list[dict[str, object]]
    raw_total: int
    reasons: list[str]
    summary: list[tuple[str, str]]
    authentication: list[tuple[str, str, str]]
    findings: list[FindingRow]
    context: list[FindingRow]  # info findings: downgraded / informational, 0 points
    intel: list[dict[str, str]]
    urls: list[dict[str, str]]
    attachments: list[dict[str, str]]
    received: list[dict[str, str]]
    iocs: list[dict[str, str]]
    actions: list[str]
    metadata: list[tuple[str, str]]
    body_preview: str
    body_truncated: bool
    notes: list[str] = field(default_factory=list)


def safe_permalink(url: str | None) -> str | None:
    return url if url and url.startswith(PERMALINK_PREFIXES) else None


def _from_value(result: AnalysisResult) -> str:
    e = result.email
    addr = defang_email(e.from_addr) if e.from_addr else ""
    if e.from_display:
        return f'"{defang_text(e.from_display)}" <{addr}>' if addr else defang_text(e.from_display)
    return addr or "—"


def _finding_row(f: object) -> FindingRow:
    from phishlens.models import Finding

    assert isinstance(f, Finding)
    d = FINDING_DEFS.get(f.id)
    return FindingRow(
        severity=f.severity,
        id=f.id,
        title=f.title,
        evidence=f.evidence,
        attack_id=f.attack_id or "—",
        points=f.score,
        category=f.category,
        fp_note=d.fp_note if d else "",
    )


def _delay(seconds: float | None) -> str:
    return "—" if seconds is None else f"{seconds:+.0f}s"


def build_view(result: AnalysisResult) -> ReportView:
    e = result.email
    b = result.breakdown
    body = defang_text(e.body_text or "")
    return ReportView(
        verdict=b.verdict,
        score=b.score,
        emoji=VERDICT_EMOJI[b.verdict],
        coverage=b.intel_coverage,
        coverage_note=COVERAGE_NOTES[b.intel_coverage],
        overrides=list(b.overrides),
        contributions=[
            {
                "id": c.finding_id,
                "category": c.category,
                "base": c.base_points,
                "multiplier": c.multiplier,
                "applied": c.applied_points,
                "instances": c.instances,
            }
            for c in b.contributions
        ],
        raw_total=b.raw_total,
        reasons=list(b.top_reasons),
        summary=[
            ("Subject", defang_text(e.subject) if e.subject else "—"),
            ("From", _from_value(result)),
            ("Reply-To", defang_email(e.reply_to) if e.reply_to else "—"),
            ("Return-Path", defang_email(e.return_path) if e.return_path else "—"),
            ("To", ", ".join(defang_email(t) for t in e.to) or "—"),
            ("Date", e.date.isoformat() if e.date else "—"),
            ("Message-ID", defang_text(e.message_id) if e.message_id else "—"),
            (
                "Counts",
                f"{len(e.received)} hops · {len(e.urls)} URLs · {len(e.attachments)} attachments",
            ),
        ],
        authentication=[
            (name, result_value or "missing", defang_host(domain) or "—")
            for name, result_value, domain in (
                ("SPF", e.auth.spf, e.auth.spf_domain),
                ("DKIM", e.auth.dkim, e.auth.dkim_domain),
                ("DMARC", e.auth.dmarc, e.auth.dmarc_domain),
            )
        ],
        findings=[_finding_row(f) for f in result.findings if f.severity != "info"],
        context=[_finding_row(f) for f in result.findings if f.severity == "info"],
        intel=[
            {
                "ioc": defang_ioc(r.ioc),
                "type": r.ioc.type,
                "origin": origin_label(r.ioc),
                "provider": r.provider,
                "status": r.status,
                "detail": defang_text(r.detail) if r.detail else "—",
                "cached": "yes" if r.cached else "no",
                "permalink": safe_permalink(r.permalink) or "",
            }
            for r in result.intel
        ],
        urls=[
            {
                "url": u.defanged,
                "domain": defang_host(u.registered_domain) or "—",
                "source": u.source,
                "display_text": defang_text(u.display_text) if u.display_text else "—",
                "unwrapped": "yes" if u.wrapped_url else "",
            }
            for u in e.urls
        ],
        attachments=[
            {
                "filename": safe_filename(a.filename),
                "declared": a.content_type_declared,
                "detected": a.content_type_detected,
                "size": f"{a.size:,}",
                "sha256": a.sha256,
                "flags": ", ".join(a.flags) or "—",
            }
            for a in e.attachments
        ],
        received=[
            {
                "index": str(h.index),
                "from": defang_host(h.from_host) or "—",
                "by": defang_host(h.by_host) or "—",
                "ip": defang_ip(h.ip) if h.ip else "—",
                "timestamp": h.timestamp.isoformat() if h.timestamp else "—",
                "delay": _delay(h.delay_seconds),
            }
            for h in e.received
        ],
        iocs=[
            {
                "ioc": i.defanged,
                "type": i.type,
                "origin": i.origin,
                "related": ", ".join(i.related_findings) or "—",
                "intel_status": i.intel_status,
            }
            for i in result.iocs
        ],
        actions=list(result.actions),
        metadata=[
            ("Analyzed at", result.analyzed_at.isoformat()),
            ("Source file", safe_filename(result.source) if result.source else "—"),
            ("PhishLens version", result.tool_version),
            ("Report schema", SCHEMA_VERSION),
        ],
        body_preview=body[:BODY_PREVIEW_CHARS],
        body_truncated=len(body) > BODY_PREVIEW_CHARS,
        notes=list(result.notes),
    )


def defanged_url(url: str) -> str:
    """Re-exported for renderers that need to show a single URL."""
    return defang_url(url)
