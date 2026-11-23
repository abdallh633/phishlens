"""Brand lookalike detection (URL_LOOKALIKE) for URL, From and Reply-To domains.

Method, per candidate host:
1. A brand's own (legitimate) domain is never a lookalike → stop.
2. Each ``-``/``.``-separated token of the host (and the whole registered label) is reduced
   to a homoglyph *skeleton* (punycode decoded, Cyrillic/Greek/digit look-alikes mapped,
   ``rn``→``m``, ``vv``→``w``).
3. Fire when a token *is* a brand name (``paypal-resolution-center.com``), or when its
   skeleton is within Damerau-Levenshtein distance 1 (labels 5–7 chars) or 2 (≥ 8 chars)
   of a brand label. Labels shorter than 5 characters are only matched exactly.
"""

from __future__ import annotations

from dataclasses import dataclass

from phishlens.detectors._domains import (
    brand_for_domain,
    domain_label,
    host_tokens,
    is_ip,
    org_of,
    skeleton,
)
from phishlens.detectors.base import Brand, DetectorContext
from phishlens.detectors.findings import FindingCollector
from phishlens.models import Finding, ParsedEmail
from phishlens.parser.headers import domain_of
from phishlens.utils.defang import defang_domain

MIN_FUZZY_LEN = 5
LONG_LABEL_LEN = 8
MIN_TOKEN_LEN = 3


def damerau_levenshtein(a: str, b: str) -> int:
    """Optimal-string-alignment distance (insert, delete, substitute, adjacent swap)."""
    if a == b:
        return 0
    rows = [list(range(len(b) + 1))]
    for i in range(1, len(a) + 1):
        row = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            row[j] = min(rows[i - 1][j] + 1, row[j - 1] + 1, rows[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                row[j] = min(row[j], rows[i - 2][j - 2] + 1)
        rows.append(row)
    return rows[-1][-1]


@dataclass(frozen=True)
class _Target:
    brand: Brand
    label: str  # raw brand label / name, e.g. "paypal"
    skeleton: str
    shown_domain: str  # legitimate domain shown in the evidence
    fuzzy: bool  # eligible for edit-distance matching


def _targets(ctx: DetectorContext) -> list[_Target]:
    out: list[_Target] = []
    for brand in ctx.brands:
        primary = sorted(brand.domains)[0] if brand.domains else brand.key
        seen: set[str] = set()
        for domain in sorted(brand.domains):
            label = domain_label(domain)
            if label not in seen:
                seen.add(label)
                out.append(
                    _Target(brand, label, skeleton(label, ctx), domain, len(label) >= MIN_FUZZY_LEN)
                )
        for name in brand.names:
            label = name.replace(" ", "")
            if label not in seen and len(label) >= MIN_TOKEN_LEN:
                seen.add(label)
                out.append(_Target(brand, label, skeleton(label, ctx), primary, False))
    return out


def match_host(host: str, ctx: DetectorContext, targets: list[_Target]) -> str | None:
    """Evidence string when ``host`` imitates a brand, else None."""
    if is_ip(host) or brand_for_domain(host, ctx):
        return None
    org = org_of(host) or host
    tokens = list(dict.fromkeys([*host_tokens(host), domain_label(org)]))
    shown = defang_domain(org)
    for token in tokens:
        token_sk = skeleton(token, ctx)
        for t in targets:
            if token == t.label and len(token) >= MIN_TOKEN_LEN:
                return (
                    f'{defang_domain(host)} contains the brand name "{t.label}" '
                    f"(legitimate: {defang_domain(t.shown_domain)})"
                )
            if token_sk == t.skeleton and len(token_sk) >= MIN_TOKEN_LEN:
                raw = damerau_levenshtein(token.lower(), t.label)
                return (
                    f"{shown} resembles {defang_domain(t.shown_domain)} (identical after "
                    f"homoglyph normalization; raw edit distance {raw})"
                )
            if not t.fuzzy or len(token_sk) < MIN_FUZZY_LEN:
                continue
            limit = 2 if len(t.skeleton) >= LONG_LABEL_LEN else 1
            if abs(len(token_sk) - len(t.skeleton)) > limit:
                continue
            distance = damerau_levenshtein(token_sk, t.skeleton)
            if 1 <= distance <= limit:
                return (
                    f"{shown} resembles {defang_domain(t.shown_domain)} "
                    f"(edit distance {distance} after homoglyph normalization)"
                )
    return None


class LookalikeChecks:
    id_prefix = "URL"

    def run(self, email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
        targets = _targets(ctx)
        c = FindingCollector()
        candidates: list[tuple[str, str]] = []
        for field_name, value in (("From", email.from_addr), ("Reply-To", email.reply_to)):
            domain = domain_of(value)
            if domain:
                candidates.append((f"{field_name} domain ", domain))
        skipped = {"data_uri", "data_uri_href", "html_img"}
        candidates.extend(
            ("", u.domain) for u in email.urls if u.domain and u.source not in skipped
        )
        for prefix, host in candidates:
            evidence = match_host(host.lower(), ctx, targets)
            if evidence:
                c.add("URL_LOOKALIKE", org_of(host) or host, prefix + evidence)
        return c.findings
