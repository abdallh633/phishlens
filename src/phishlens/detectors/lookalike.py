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
    has_phishing_token,
    host_tokens,
    is_ip,
    org_of,
    sender_trust,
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


@dataclass(frozen=True)
class LookalikeMatch:
    brand: str  # brand key
    method: str  # "token" (brand name as a token) | "homoglyph" | "distance"
    evidence: str


def _match_token(host: str, token: str, ctx: DetectorContext, t: _Target) -> LookalikeMatch | None:
    org = org_of(host) or host
    shown = defang_domain(org)
    token_sk = skeleton(token, ctx)
    legit = defang_domain(t.shown_domain)
    if token == t.label and len(token) >= MIN_TOKEN_LEN:
        evidence = (
            f'{defang_domain(host)} contains the brand name "{t.label}" (legitimate: {legit})'
        )
        return LookalikeMatch(t.brand.key, "token", evidence)
    if token_sk == t.skeleton and len(token_sk) >= MIN_TOKEN_LEN:
        raw = damerau_levenshtein(token.lower(), t.label)
        evidence = (
            f"{shown} resembles {legit} (identical after homoglyph normalization; "
            f"raw edit distance {raw})"
        )
        return LookalikeMatch(t.brand.key, "homoglyph", evidence)
    if not t.fuzzy or len(token_sk) < MIN_FUZZY_LEN:
        return None
    limit = 2 if len(t.skeleton) >= LONG_LABEL_LEN else 1
    if abs(len(token_sk) - len(t.skeleton)) > limit:
        return None
    distance = damerau_levenshtein(token_sk, t.skeleton)
    if 1 <= distance <= limit:
        evidence = (
            f"{shown} resembles {legit} (edit distance {distance} after homoglyph normalization)"
        )
        return LookalikeMatch(t.brand.key, "distance", evidence)
    return None


def find_lookalike(
    host: str, ctx: DetectorContext, targets: list[_Target]
) -> LookalikeMatch | None:
    """First brand ``host`` imitates, or None.

    Ambiguous brands (common words such as "apple" or "chase") only match by token or edit
    distance when the host also carries a phishing token (login, verify, account, ...);
    deliberate homoglyph substitutions (``app1e``) always match.
    """
    if is_ip(host) or brand_for_domain(host, ctx):
        return None
    org = org_of(host) or host
    tokens = list(dict.fromkeys([*host_tokens(host), domain_label(org)]))
    phishy = has_phishing_token(host)
    registered_tokens = set(domain_label(org).replace("-", ".").split("."))
    for token in tokens:
        for t in targets:
            match = _match_token(host, token, ctx, t)
            if match is None:
                continue
            if t.brand.ambiguous and match.method != "homoglyph" and not phishy:
                continue
            # A brand word only in a *subdomain* of an unrelated org (citi.umich.edu,
            # outlook.4team.biz) needs a phishing token too (secure-paypal.login-verify...).
            in_subdomain_only = token not in registered_tokens
            if match.method == "token" and in_subdomain_only and not phishy:
                continue
            return match
    return None


def match_host(host: str, ctx: DetectorContext, targets: list[_Target]) -> str | None:
    """Evidence string when ``host`` imitates a brand, else None."""
    match = find_lookalike(host, ctx, targets)
    return match.evidence if match else None


TRUSTED_BRAND_NOTE = "(sender is DMARC-authenticated {brand}; likely brand marketing domain)"


class LookalikeChecks:
    id_prefix = "URL"

    def run(self, email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
        targets = _targets(ctx)
        trust = sender_trust(email, ctx)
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
            match = find_lookalike(host.lower(), ctx, targets)
            if not match:
                continue
            key = org_of(host) or host
            evidence = prefix + match.evidence
            # A URL like paypal-communications.com in mail DMARC-authenticated as paypal.com is
            # most likely the brand's own marketing domain: keep it visible, but at info / 0.
            # Edit-distance / homoglyph matches are never downgraded.
            if (
                not prefix
                and match.method == "token"
                and trust.brand_authenticated
                and match.brand == trust.brand
            ):
                note = TRUSTED_BRAND_NOTE.format(brand=trust.brand)
                c.add("URL_LOOKALIKE", key, f"{evidence} {note}", severity="info", score=0)
            else:
                c.add("URL_LOOKALIKE", key, evidence)
        return c.findings
