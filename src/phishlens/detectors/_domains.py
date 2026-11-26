"""Domain helpers shared by detectors: org alignment, homoglyph skeletons, brand lookup."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

from phishlens.detectors.base import Brand, DetectorContext
from phishlens.models import ParsedEmail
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


# Words that may accompany an *ambiguous* brand name in a display name ("Apple Support").
SERVICE_WORDS = frozenset({"support", "id", "account", "security", "billing", "team", "service"})
# Tokens that make a domain containing an ambiguous brand word look like phishing.
PHISHING_TOKENS = frozenset(
    {"login", "signin", "secure", "verify", "account", "support", "update", "billing", "id",
     "auth", "wallet", "recovery"}
)  # fmt: skip


def claims_brand(display: str, brand: Brand) -> bool:
    """Does the display name present itself *as* this brand?

    Non-ambiguous brands: the name appearing anywhere is enough. Ambiguous brands (common
    words like "apple"): the display name must be the brand alone or the brand plus service
    words, so "Apple Support" counts and "Big Apple Bakery" does not.
    """
    words = _words(display).split()
    padded = f" {' '.join(words)} "
    for name in brand.names:
        name_words = _words(name).split()
        if f" {' '.join(name_words)} " not in padded:
            continue
        if not brand.ambiguous:
            return True
        rest = list(words)
        for w in name_words:
            rest.remove(w)
        if all(w in SERVICE_WORDS for w in rest):
            return True
    return False


def brands_claimed_by(display: str | None, ctx: DetectorContext) -> list[Brand]:
    """Brands the display name claims to be (ambiguous-word rule applied)."""
    if not display:
        return []
    return [b for b in brands_named_in(display, ctx) if claims_brand(display, b)]


def has_phishing_token(host: str) -> bool:
    return any(t in PHISHING_TOKENS for t in host_tokens(host))


@dataclass(frozen=True)
class SenderTrust:
    dmarc_pass: bool
    brand: str | None  # brand key when the From domain is owned by a known brand

    @property
    def brand_authenticated(self) -> bool:
        """DMARC passed *and* the From domain belongs to a brand in brands.yaml."""
        return self.dmarc_pass and self.brand is not None


def sender_trust(email: ParsedEmail, ctx: DetectorContext) -> SenderTrust:
    return SenderTrust(
        dmarc_pass=email.auth.dmarc == "pass",
        brand=brand_for_domain(email.from_addr, ctx),
    )


def abused_hosting(url: str, ctx: DetectorContext) -> tuple[str, str] | None:
    """``(pattern, service)`` when the URL is on a commonly abused hosting platform."""
    try:
        parts = urlsplit(url if "://" in url else f"http://{url}")
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    path = parts.path.lower()
    for pattern, service in ctx.abused_hosting:
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".web.app"
            if host.endswith(suffix) and host != suffix[1:]:
                return pattern, service
            continue
        p_host, slash, p_path = pattern.partition("/")
        if host in (p_host, f"www.{p_host}") and (not slash or path.startswith(f"/{p_path}")):
            return pattern, service
    return None


def is_platform_own_mail(
    url_host: str, pattern: str, trust: SenderTrust, from_addr: str | None
) -> bool:
    """Is the sender the platform itself (DMARC-authenticated), or its own SharePoint tenant?"""
    if not trust.dmarc_pass or not from_addr:
        return False
    if same_org(url_host, from_addr):
        return True
    if pattern == "*.sharepoint.com":
        tenant = url_host.split(".", 1)[0].removesuffix("-my")
        sender_label = domain_label(org_of(from_addr) or "")
        return bool(sender_label) and tenant == sender_label
    return False


def _words(text: str) -> str:
    """Lower-case, punctuation → spaces, whitespace collapsed (for whole-word matching)."""
    cleaned = "".join(ch if ch.isalnum() else " " for ch in text.lower())
    return " ".join(cleaned.split())
