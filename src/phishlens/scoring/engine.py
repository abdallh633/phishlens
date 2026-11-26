"""Deterministic, pure scoring: findings + weights → ScoreBreakdown (docs/scoring.md).

1. Drop ``info`` findings (0 points; they still appear in reports).
2. Count each finding ID once: the instance with the highest points. Others are evidence.
3. Per category, sort by points (desc) and apply ``category_multipliers`` (1st ×1.0, 2nd ×0.5,
   3rd+ ×0.25), rounding each contribution half-up.
4. Sum, cap at 100.
5. Any ``force_malicious`` ID present → verdict malicious, score = max(score, floor).
6. Otherwise verdict from ``verdict_thresholds``.

There are no negative ("trust") points: passing SPF/DKIM/DMARC proves who sent a message,
not that it is safe — attackers authenticate their own domains too.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from decimal import ROUND_HALF_UP, Decimal

from phishlens.models import (
    Contribution,
    Finding,
    IntelCoverage,
    IntelResult,
    ScoreBreakdown,
    Verdict,
)
from phishlens.scoring.weights import Weights

MAX_SCORE = 100
MAX_REASONS = 3
MAX_REASON_LEN = 160


def round_half_up(value: float) -> int:
    return int(Decimal(str(value)).quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def reweigh(findings: list[Finding], weights: Weights) -> list[Finding]:
    """Findings with ``score`` taken from these weights (``info`` → 0)."""
    return [replace(f, score=weights.points_for(f.id, f.severity)) for f in findings]


def verdict_for(score: int, weights: Weights) -> Verdict:
    if score >= weights.verdict_thresholds.malicious:
        return "malicious"
    if score >= weights.verdict_thresholds.suspicious:
        return "suspicious"
    return "clean"


def intel_coverage(results: list[IntelResult], intel_ran: bool) -> IntelCoverage:
    """none = offline / no keys; partial = some IOCs skipped (not allowlisted) or errored."""
    if not intel_ran:
        return "none"
    incomplete = any(
        r.status == "error" or (r.status == "skipped" and r.detail != "allowlisted")
        for r in results
    )
    return "partial" if incomplete else "full"


def _reason(finding: Finding) -> str:
    text = f"{finding.title}: {finding.evidence}"
    return text if len(text) <= MAX_REASON_LEN else text[: MAX_REASON_LEN - 1] + "…"


def score_findings(
    findings: list[Finding],
    weights: Weights,
    *,
    coverage: IntelCoverage = "none",
) -> ScoreBreakdown:
    # 1 + 2: non-info findings, best instance per ID
    best: dict[str, Finding] = {}
    instances: dict[str, int] = defaultdict(int)
    for f in findings:
        if f.severity == "info":
            continue
        points = weights.points_for(f.id, f.severity)
        instances[f.id] += 1
        current = best.get(f.id)
        if current is None or points > weights.points_for(current.id, current.severity):
            best[f.id] = f

    # 3: diminishing returns per category
    by_category: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for finding_id, f in best.items():
        by_category[f.category].append((weights.points_for(finding_id, f.severity), finding_id))
    contributions: list[Contribution] = []
    for category in sorted(by_category):
        ranked = sorted(by_category[category], key=lambda item: (-item[0], item[1]))
        for rank, (points, finding_id) in enumerate(ranked):
            multiplier = weights.multiplier(rank)
            contributions.append(
                Contribution(
                    finding_id=finding_id,
                    category=category,
                    base_points=points,
                    multiplier=multiplier,
                    applied_points=round_half_up(points * multiplier),
                    instances=instances[finding_id],
                )
            )
    contributions.sort(key=lambda c: (-c.applied_points, -c.base_points, c.finding_id))

    # 4: sum + cap
    raw_total = sum(c.applied_points for c in contributions)
    score = min(MAX_SCORE, raw_total)

    # 5 + 6: overrides, then thresholds
    overrides = [f"force_malicious: {i}" for i in weights.force_malicious if i in best]
    if overrides:
        floor = weights.force_malicious_score_floor
        if score < floor:
            overrides.append(f"score floor: {score} → {floor}")
            score = floor
        verdict: Verdict = "malicious"
    else:
        verdict = verdict_for(score, weights)

    reasons = [_reason(best[c.finding_id]) for c in contributions[:MAX_REASONS]]
    return ScoreBreakdown(
        contributions=contributions,
        raw_total=raw_total,
        score=score,
        verdict=verdict,
        overrides=overrides,
        intel_coverage=coverage,
        top_reasons=reasons,
    )
