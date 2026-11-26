"""The full pipeline for one email: parse → detectors → intel → intel findings → score.

Shared by the CLI (single file and batch) and the example generator, so every output format
renders from the same :class:`AnalysisResult`.
"""

from __future__ import annotations

import csv
import os
from datetime import UTC, datetime
from pathlib import Path

from phishlens import __version__
from phishlens.detectors import load_context, run_all, sort_findings
from phishlens.detectors.base import DetectorContext
from phishlens.detectors.intel_checks import intel_findings
from phishlens.intel.enrich import DEFAULT_MAX_LOOKUPS, IntelSession, Progress, enrich_with
from phishlens.intel.iocs import defang_ioc, ioc_filename, mentions, select_iocs, short_hash
from phishlens.ml.predict import LoadedModel
from phishlens.ml.score import score_email
from phishlens.models import IOC, AnalysisResult, Finding, IntelResult, IOCRecord, ParsedEmail
from phishlens.scoring.actions import recommend
from phishlens.scoring.engine import intel_coverage, reweigh, score_findings
from phishlens.scoring.weights import Weights, default_weights
from phishlens.utils.defang import defang_domain, defang_url

FIXED_TIME_ENV = "PHISHLENS_FIXED_TIME"  # hidden: reproducible analyzed_at (tests, examples)

_STATUS_RANK = {"malicious": 0, "suspicious": 1, "clean": 2, "unknown": 3, "error": 4,
                "skipped": 5}  # fmt: skip


def analysis_time() -> datetime:
    """``PHISHLENS_FIXED_TIME`` (ISO 8601) if set, else now (UTC)."""
    fixed = os.environ.get(FIXED_TIME_ENV)
    if fixed:
        parsed = datetime.fromisoformat(fixed)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return datetime.now(UTC)


def _needles(ioc: IOC) -> list[str]:
    if ioc.type == "url":
        from phishlens.parser.urls import host_of

        host = host_of(ioc.value)
        return [defang_url(ioc.value), *([defang_domain(host)] if host else [])]
    if ioc.type == "sha256":
        name = ioc_filename(ioc)
        return [ioc.value, short_hash(ioc.value), *([name] if name else [])]
    return [defang_ioc(ioc)]


def _intel_status(ioc: IOC, results: list[IntelResult]) -> str:
    mine = [r for r in results if r.ioc.type == ioc.type and r.ioc.value == ioc.value]
    if not mine:
        return "not_checked"
    if any(r.detail == "allowlisted" for r in mine):
        return "allowlisted"
    return min(mine, key=lambda r: _STATUS_RANK.get(r.status, 9)).status


def build_ioc_records(
    email: ParsedEmail,
    findings: list[Finding],
    intel: list[IntelResult],
    ctx: DetectorContext,
) -> list[IOCRecord]:
    selection = select_iocs(email, findings, ctx)
    records: list[IOCRecord] = []
    for ioc in [*selection.lookups, *selection.allowlisted]:
        needles = _needles(ioc)
        related = sorted({f.id for f in findings if any(mentions(f.evidence, n) for n in needles)})
        records.append(
            IOCRecord(
                type=ioc.type,
                value=ioc.value,
                defanged=defang_ioc(ioc),
                origin="attachment" if ioc_filename(ioc) is not None else ioc.origin,
                filename=ioc_filename(ioc),
                related_findings=related,
                intel_status=_intel_status(ioc, intel),
            )
        )
    return records


def analyze_email(
    email: ParsedEmail,
    *,
    weights: Weights | None = None,
    session: IntelSession | None = None,
    ctx: DetectorContext | None = None,
    max_lookups: int = DEFAULT_MAX_LOOKUPS,
    notes: list[str] | None = None,
    source: str = "",
    progress: Progress | None = None,
    ml: LoadedModel | None = None,
    ml_note: str | None = None,
) -> AnalysisResult:
    """Detectors + (optional) intel + (optional) ML + scoring for one parsed email.

    The only I/O is intel lookups (when a session is given); ML scores URL strings locally.
    """
    weights = weights or default_weights()
    ctx = ctx or load_context()
    findings = run_all(email, ctx)
    intel: list[IntelResult] = []
    if session is not None:
        intel = enrich_with(session, email, findings, ctx=ctx, max_lookups=max_lookups,
                            progress=progress)  # fmt: skip
    ml_section, ml_findings = score_email(email, findings, ctx, ml, ml_note)
    findings = sort_findings(reweigh(findings + intel_findings(intel) + ml_findings, weights))
    breakdown = score_findings(
        findings, weights, coverage=intel_coverage(intel, intel_ran=session is not None)
    )
    return AnalysisResult(
        email=email,
        findings=findings,
        intel=intel,
        breakdown=breakdown,
        iocs=build_ioc_records(email, findings, intel, ctx),
        actions=recommend(breakdown, findings),
        score=breakdown.score,
        verdict=breakdown.verdict,
        analyzed_at=analysis_time(),
        tool_version=__version__,
        source=source,
        notes=list(dict.fromkeys(notes or [])),
        ml=ml_section,
    )


IOC_CSV_WARNING = (
    "# WARNING: this file contains LIVE, un-defanged indicators of compromise (URLs, domains, "
    "IPs, hashes) for block lists. Do not open or click them; handle with care."
)
IOC_CSV_FIELDS = ["type", "value", "origin", "filename", "related_findings", "intel_status",
                  "source"]  # fmt: skip


def write_iocs_csv(results: list[AnalysisResult], path: Path) -> int:
    """Write raw IOCs of one or more analyses to CSV; returns the number of rows."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = 0
    with path.open("w", encoding="utf-8", newline="") as fh:
        fh.write(IOC_CSV_WARNING + "\n")
        writer = csv.DictWriter(fh, fieldnames=IOC_CSV_FIELDS)
        writer.writeheader()
        for result in results:
            for ioc in result.iocs:
                writer.writerow(
                    {
                        "type": ioc.type,
                        "value": ioc.value,
                        "origin": ioc.origin,
                        "filename": ioc.filename or "",
                        "related_findings": ";".join(ioc.related_findings),
                        "intel_status": ioc.intel_status,
                        "source": result.source,
                    }
                )
                rows += 1
    return rows
