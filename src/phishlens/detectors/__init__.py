"""Heuristic detectors. Pure functions of a ParsedEmail: no I/O, no network.

``ALL_DETECTORS`` is an explicit list (no auto-discovery). ``run_all`` isolates failures:
a detector that raises produces an ``info`` DETECTOR_ERROR finding instead of killing the run.
"""

from __future__ import annotations

import logging

from phishlens.detectors.attachment_checks import AttachmentChecks
from phishlens.detectors.auth_checks import AuthChecks
from phishlens.detectors.base import Detector, DetectorContext, load_context
from phishlens.detectors.content_checks import ContentChecks
from phishlens.detectors.findings import FINDING_DEFS, make_finding, sort_findings
from phishlens.detectors.header_checks import HeaderChecks
from phishlens.detectors.lookalike import LookalikeChecks
from phishlens.detectors.received_checks import ReceivedChecks
from phishlens.detectors.url_checks import UrlChecks
from phishlens.models import Finding, ParsedEmail
from phishlens.utils.defang import defang_text

log = logging.getLogger(__name__)

ALL_DETECTORS: list[Detector] = [
    AuthChecks(),
    HeaderChecks(),
    ReceivedChecks(),
    UrlChecks(),
    LookalikeChecks(),
    AttachmentChecks(),
    ContentChecks(),
]

__all__ = [
    "ALL_DETECTORS",
    "FINDING_DEFS",
    "Detector",
    "DetectorContext",
    "load_context",
    "run_all",
    "sort_findings",
]


def run_all(
    email: ParsedEmail,
    ctx: DetectorContext | None = None,
    detectors: list[Detector] | None = None,
) -> list[Finding]:
    """Run every detector and return the findings sorted by severity."""
    ctx = ctx if ctx is not None else load_context()
    findings: list[Finding] = []
    for detector in detectors if detectors is not None else ALL_DETECTORS:
        name = type(detector).__name__
        try:
            findings.extend(detector.run(email, ctx))
        except Exception as exc:
            log.exception("detector %s failed", name)
            message = defang_text(str(exc))[:120]
            evidence = f"{name} failed: {type(exc).__name__}" + (f": {message}" if message else "")
            findings.append(make_finding("DETECTOR_ERROR", evidence))
    return sort_findings(findings)
