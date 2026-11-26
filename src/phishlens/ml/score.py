"""Score an email's URLs with the ML model → ``AnalysisResult.ml`` + ML_URL_PHISHY findings.

Which URLs: the same ones the intel layer would look up (Phase 3 selection): body URLs, form
actions (body and HTML attachments) and QR-code URLs — never ``data:`` URIs or images, never
allowlisted orgs or the DMARC-authenticated sender brand's own domains. At most 50 per email.
"""

from __future__ import annotations

from typing import Any

from phishlens.detectors.base import DetectorContext
from phishlens.detectors.findings import FindingCollector
from phishlens.intel.iocs import select_iocs
from phishlens.ml.features import FEATURE_VERSION
from phishlens.ml.predict import LoadedModel
from phishlens.models import Finding, ParsedEmail
from phishlens.utils.defang import defang_url

MAX_ML_URLS = 50
DISABLED_NOTE = "ML disabled (--no-ml)"


def ml_urls(email: ParsedEmail, findings: list[Finding], ctx: DetectorContext) -> list[str]:
    selection = select_iocs(email, findings, ctx)
    urls = [ioc.value for ioc in selection.lookups if ioc.type == "url"]
    return urls[:MAX_ML_URLS]


def score_email(
    email: ParsedEmail,
    findings: list[Finding],
    ctx: DetectorContext,
    model: LoadedModel | None,
    skipped_reason: str | None = None,
) -> tuple[dict[str, Any], list[Finding]]:
    """``(ml section for AnalysisResult.ml, ML findings)``. No model → empty, with a reason."""
    if model is None:
        section: dict[str, Any] = {
            "model_version": None,
            "feature_version": FEATURE_VERSION,
            "thresholds": None,
            "scored": [],
            "skipped_reason": skipped_reason or DISABLED_NOTE,
        }
        return section, []
    scores = model.score(ml_urls(email, findings, ctx))
    c = FindingCollector()
    for s in scores:
        if s.band == "low":
            continue
        threshold = model.t_high if s.band == "high" else model.t_medium
        c.add(
            "ML_URL_PHISHY",
            s.url,
            f"ML model: {s.prob:.2f} phishing probability for {defang_url(s.url)} "
            f"(threshold {threshold:.2f})",
            severity="high" if s.band == "high" else "medium",
        )
    section = {
        "model_version": model.version,
        "feature_version": FEATURE_VERSION,
        "thresholds": {"high": model.t_high, "medium": model.t_medium},
        "scored": [{"url": s.url, "prob": s.prob, "band": s.band} for s in scores],
        "skipped_reason": None,
    }
    return section, c.findings
