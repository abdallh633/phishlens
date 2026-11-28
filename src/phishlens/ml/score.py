"""Score an email's URLs with the ML model → ``AnalysisResult.ml`` + ML_URL_PHISHY findings.

Which URLs: the same ones the intel layer would look up (Phase 3 selection): body URLs, form
actions (body and HTML attachments) and QR-code URLs — never ``data:`` URIs or images, never
allowlisted orgs or the DMARC-authenticated sender brand's own domains.

Per-email multiple-comparison control (Phase 6, docs/ml-model.md):
1. **One test per registered domain.** The shipped model only sees the registered domain and
   TLD, so 40 links to one domain are one test, not 40. Each domain is scored once; the
   highest-probability URL is kept as the evidence. At most 50 domains per email.
2. **Skip ESP click-tracker domains** (``esp_trackers.txt``): a domain-only model cannot judge
   a shared tracker. Skipping the DMARC-passing sender's own org was measured too and is **off**
   by default: it cost 4 points of phishing recall (attacker-owned, DMARC-passing domains lose
   their ML signal) for no benefit on the evaluation corpora (docs/evaluation.md).
3. **Stricter threshold for link-heavy mail.** With more than ``STRICT_MIN_DOMAINS`` distinct
   scored domains, only ``prob >= t_strict`` (validation FPR <= 0.2%) raises a finding (high);
   lower probabilities are recorded but raise nothing. A simplified, Bonferroni-style
   family-wise correction: more tests per email, a stricter per-test threshold. (Demoting
   ``t_high``..``t_strict`` to *medium* instead was measured and left the hard_ham firing rate
   unchanged, because a medium finding still fires.)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from phishlens.detectors._domains import org_of
from phishlens.detectors.base import DetectorContext
from phishlens.detectors.findings import FindingCollector
from phishlens.intel.iocs import select_iocs
from phishlens.ml.features import FEATURE_VERSION
from phishlens.ml.predict import LoadedModel, UrlScore
from phishlens.models import Finding, ParsedEmail
from phishlens.parser.urls import host_of
from phishlens.utils.defang import defang_domain, defang_url

MAX_ML_URLS = 50  # distinct domains scored per email
STRICT_MIN_DOMAINS = 5
DISABLED_NOTE = "ML disabled (--no-ml)"


@dataclass(frozen=True)
class MlPolicy:
    """The three Phase 6 steps; all on by default. ``scripts/evaluate.py`` measures each."""

    per_domain: bool = True
    skip_trackers: bool = True
    skip_sender_org: bool = False  # measured, off by default (see the module docstring)
    strict_for_link_heavy: bool = True


POLICY = MlPolicy()  # read at call time so the evaluation script can switch steps off


def domain_key(url: str) -> str:
    host = host_of(url) or url
    return org_of(host) or host


def ml_urls(
    email: ParsedEmail, findings: list[Finding], ctx: DetectorContext, policy: MlPolicy = POLICY
) -> tuple[list[str], dict[str, int]]:
    """URLs to score (one per domain when ``per_domain``) and the counts of skipped domains."""
    selection = select_iocs(email, findings, ctx)
    urls = [ioc.value for ioc in selection.lookups if ioc.type == "url"]
    skipped = {"sender_org": 0, "esp_tracker": 0}
    sender = (
        org_of(email.from_addr) if policy.skip_sender_org and email.auth.dmarc == "pass" else None
    )
    kept: list[str] = []
    seen_skip: set[str] = set()
    for u in urls:
        key = domain_key(u)
        reason = (
            "sender_org" if sender and key == sender
            else "esp_tracker" if policy.skip_trackers and key in ctx.esp_trackers
            else None
        )  # fmt: skip
        if reason is None:
            kept.append(u)
        elif key not in seen_skip:
            seen_skip.add(key)
            skipped[reason] += 1
    urls = kept
    if not policy.per_domain:
        return urls[:MAX_ML_URLS], skipped
    by_domain: dict[str, list[str]] = {}
    for u in urls:
        by_domain.setdefault(domain_key(u), []).append(u)
    return [u for group in list(by_domain.values())[:MAX_ML_URLS] for u in group], skipped


def best_per_domain(scores: list[UrlScore]) -> list[tuple[str, UrlScore]]:
    """``(domain, highest-probability score)`` per domain, in first-seen order."""
    best: dict[str, UrlScore] = {}
    for s in scores:
        key = domain_key(s.url)
        if key not in best or s.prob > best[key].prob:
            best[key] = s
    return list(best.items())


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
            "scored_domains": 0,
            "strict_applied": False,
            "skipped_domains": {"sender_org": 0, "esp_tracker": 0},
            "skipped_reason": skipped_reason or DISABLED_NOTE,
        }
        return section, []
    policy = POLICY
    urls, skipped = ml_urls(email, findings, ctx, policy)
    scores = model.score(urls)
    if policy.per_domain:
        tested = best_per_domain(scores)
    else:
        tested = [(domain_key(s.url), s) for s in scores]
    n_domains = len({d for d, _ in tested})
    strict = policy.strict_for_link_heavy and n_domains > STRICT_MIN_DOMAINS
    c = FindingCollector()
    scored: list[dict[str, Any]] = []
    for domain, s in tested:
        band = s.band
        if strict:  # link-heavy email: only the strict threshold counts
            band = "high" if s.prob >= model.t_strict else "low"
        scored.append({"url": s.url, "domain": domain, "prob": s.prob, "band": band})
        if band == "low":
            continue
        threshold = model.t_strict if strict else model.t_high if band == "high" else model.t_medium
        note = f"; strict threshold: {n_domains} domains in this email" if strict else ""
        c.add(
            "ML_URL_PHISHY",
            s.url,
            f"ML model: {s.prob:.2f} phishing probability for {defang_url(s.url)} "
            f"(domain {defang_domain(domain)}, threshold {threshold:.2f}{note})",
            severity="high" if band == "high" else "medium",
        )
    section = {
        "model_version": model.version,
        "feature_version": FEATURE_VERSION,
        "thresholds": {"high": model.t_high, "medium": model.t_medium, "strict": model.t_strict},
        "scored": scored,
        "scored_domains": n_domains,
        "strict_applied": strict,
        "skipped_domains": skipped,
        "skipped_reason": None,
    }
    return section, c.findings
