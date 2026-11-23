"""Domain helpers shared by detectors: org alignment, homoglyph skeletons, brand lookup."""

from __future__ import annotations

import ipaddress

from phishlens.detectors.base import Brand, DetectorContext
from phishlens.parser.headers import domain_of
from phishlens.parser.urls import registered_domain
from phishlens.utils.defang import TLD_EXTRACT


def org_of(value: str | None) -> str | None:
    """Registered domain of an address, host or domain (``mail.paypal.com`` → ``paypal.com``)."""
    domain = domain_of(value) if value else None
    if not domain:
        return None
    return registered_domain(domain.strip("[]").rstrip(".").lower())


def same_org(a: str | None, b: str | None) -> bool:
    """True when both values resolve to the same registered domain."""
    org_a, org_b = org_of(a), org_of(b)
    return org_a is not None and org_a == org_b


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def decode_punycode(label: str) -> str:
    """``xn--80ak6aa92e`` → its Unicode form (unchanged if not valid punycode)."""
    if not label.startswith("xn--"):
        return label
    try:
        return label.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return label


def skeleton(label: str, ctx: DetectorContext) -> str:
    """Punycode-decode, lower-case, map homoglyphs to ASCII, then collapse rn→m, vv→w."""
    text = ".".join(decode_punycode(part) for part in label.lower().split("."))
    text = "".join(ctx.confusables.get(ch, ch) for ch in text)
    for seq, repl in ctx.confusable_sequences.items():
        text = text.replace(seq, repl)
    return text


def domain_label(domain: str) -> str:
    """Registered label without suffix: ``login.paypa1-account.co.uk`` → ``paypa1-account``."""
    return TLD_EXTRACT(domain).domain or domain.split(".")[0]


def host_tokens(host: str) -> list[str]:
    """Labels of the host minus the public suffix, split on ``-`` and ``.``."""
    ext = TLD_EXTRACT(host)
    head = ".".join(p for p in (ext.subdomain, ext.domain) if p) or host
    return [t for t in head.replace("-", ".").split(".") if t]


def owns_domain(brand: Brand, domain: str | None) -> bool:
    """True when ``domain`` belongs to one of the brand's legitimate registered domains."""
    org = org_of(domain)
    return bool(org) and (org in brand.domains or any(same_org(org, d) for d in brand.domains))


def brand_for_domain(domain: str | None, ctx: DetectorContext) -> str | None:
    """Brand key if ``domain`` is (a subdomain of) one of a brand's legitimate domains."""
    for brand in ctx.brands:
        if owns_domain(brand, domain):
            return brand.key
    return None


def brands_named_in(text: str | None, ctx: DetectorContext) -> list[Brand]:
    """Brands whose ``names`` appear as whole words in ``text`` (case-insensitive)."""
    if not text:
        return []
    padded = f" {_words(text)} "
    return [b for b in ctx.brands if any(f" {_words(n)} " in padded for n in b.names)]


def _words(text: str) -> str:
    """Lower-case, punctuation → spaces, whitespace collapsed (for whole-word matching)."""
    cleaned = "".join(ch if ch.isalnum() else " " for ch in text.lower())
    return " ".join(cleaned.split())
