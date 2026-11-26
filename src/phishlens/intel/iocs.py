"""Pick, normalise, deduplicate and prioritise the IOCs worth spending lookup quota on.

Priority (lower first): 0 attachment SHA-256, 1 form actions (body + HTML attachments),
2 QR-code URLs, 3 URLs that already have a Phase 2 finding, 4 other body URLs,
5 registered domains of From / Reply-To / Return-Path, 6 first public sender IP.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from phishlens.detectors._domains import abused_hosting, org_of, owns_domain, sender_trust
from phishlens.detectors.base import DetectorContext
from phishlens.models import IOC, ExtractedURL, Finding, IOCType, ParsedEmail
from phishlens.parser.urls import host_of
from phishlens.utils.defang import (
    defang_domain,
    defang_ip,
    defang_url,
    looks_like_domain,
)

P_HASH, P_FORM, P_QR, P_FLAGGED, P_URL, P_SENDER_DOMAIN, P_SENDER_IP = range(7)

# Never looked up: inline resources / payload-less data URIs (QR URLs are handled separately).
_NON_LOOKUP_SOURCES = frozenset({"html_img", "data_uri", "data_uri_href"})


def normalize_url(url: str) -> str:
    """Lower-case scheme and host, drop the fragment; keep path and query (kit paths)."""
    parts = urlsplit(url.strip())
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, host = netloc.rsplit("@", 1)
        netloc = f"{userinfo}@{host.lower()}"
    else:
        netloc = netloc.lower()
    return urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query, ""))


def is_global_ip(value: str) -> bool:
    """Routable on the public internet (private, reserved and documentation ranges are not)."""
    try:
        return ipaddress.ip_address(value.strip("[]")).is_global
    except ValueError:
        return False


ATTACHMENT_ORIGIN = "attachment:"


def safe_filename(name: str) -> str:
    """Attacker-controlled file name for display: control characters replaced, not defanged."""
    return "".join(ch if ch.isprintable() else "?" for ch in name)


def ioc_filename(ioc: IOC) -> str | None:
    """File name of an attachment-hash IOC (origin ``attachment:<filename>``)."""
    if ioc.origin.startswith(ATTACHMENT_ORIGIN):
        return ioc.origin[len(ATTACHMENT_ORIGIN) :]
    return None


def origin_label(ioc: IOC) -> str:
    """Short origin for human output (the file name is already part of the shown IOC)."""
    return "attachment" if ioc_filename(ioc) is not None else ioc.origin


def short_hash(value: str) -> str:
    return f"{value[:8]}…{value[-4:]}" if len(value) > 16 else value


def defang_ioc(ioc: IOC) -> str:
    """Human-readable IOC: URLs/domains/IPs defanged, hashes as ``name (sha256 abcd…wxyz)``."""
    if ioc.type == "url":
        return defang_url(ioc.value)
    if ioc.type == "domain":
        return defang_domain(ioc.value)
    if ioc.type == "ip":
        return defang_ip(ioc.value)
    name = ioc_filename(ioc)
    if name:
        return f"{safe_filename(name)} (sha256 {short_hash(ioc.value)})"
    return ioc.value


@dataclass
class IOCSelection:
    lookups: list[IOC] = field(default_factory=list)
    allowlisted: list[IOC] = field(default_factory=list)
    _seen: set[tuple[str, str]] = field(default_factory=set)

    def add(self, ioc: IOC, allowlisted: bool) -> None:
        key = (ioc.type, ioc.value)
        if key in self._seen:
            return  # the first (highest-priority) occurrence wins
        self._seen.add(key)
        (self.allowlisted if allowlisted else self.lookups).append(ioc)


def _url_ok(url: str) -> bool:
    host = host_of(url)
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return True
    return is_global_ip(host)


def _mentions(evidence: str, needle: str) -> bool:
    """``needle`` appears in the evidence as a whole host (not inside a longer host name)."""
    start = evidence.find(needle)
    while start != -1:
        before = evidence[start - 1] if start else " "
        if not (before.isalnum() or before in "-.]"):
            return True
        start = evidence.find(needle, start + 1)
    return False


def _flagged(url: ExtractedURL, findings: list[Finding]) -> bool:
    """Does a (non-info) URL finding's evidence mention this URL or host?

    Lookalike evidence names the registered domain, so for URL_LOOKALIKE the organisation
    counts too; for other findings it does not (``example[.]net`` in one finding must not
    promote every other ``*.example.net`` link).
    """
    host_needles = [defang_url(url.raw), defang_domain(url.domain)]
    org = defang_domain(url.registered_domain) if url.registered_domain else None
    for f in findings:
        if f.category != "url" or f.severity == "info":
            continue
        if any(_mentions(f.evidence, n) for n in host_needles):
            return True
        if f.id == "URL_LOOKALIKE" and org and _mentions(f.evidence, org):
            return True
    return False


def select_iocs(email: ParsedEmail, findings: list[Finding], ctx: DetectorContext) -> IOCSelection:
    trust = sender_trust(email, ctx)
    trusted_brand = next((b for b in ctx.brands if b.key == trust.brand), None)
    selection = IOCSelection()

    def allowlisted(org: str | None) -> bool:
        if not org:
            return False
        if org in ctx.intel_allowlist:
            return True
        return bool(trust.brand_authenticated and trusted_brand and owns_domain(trusted_brand, org))

    def add_url(raw: str, origin: str, priority: int) -> None:
        if not _url_ok(raw):
            return
        value = normalize_url(raw)
        # Abused hosting (Google Forms, Firebase, Pages, IPFS, ...) overrides the allowlist.
        skip = allowlisted(org_of(host_of(value))) and abused_hosting(value, ctx) is None
        selection.add(IOC("url", value, origin, priority), skip)

    def add_domain(domain: str | None, origin: str, priority: int) -> None:
        org = org_of(domain)
        if not org or not looks_like_domain(org):
            return
        selection.add(IOC("domain", org, origin, priority), allowlisted(org))

    def add(kind: IOCType, value: str, origin: str, priority: int) -> None:
        selection.add(IOC(kind, value, origin, priority), False)

    # 0. attachment hashes
    for att in email.attachments:
        if att.size:
            add("sha256", att.sha256.lower(), f"{ATTACHMENT_ORIGIN}{att.filename}", P_HASH)
    # 1. form actions: the credential-exfiltration endpoint
    for url in email.urls:
        if url.source == "html_form":
            add_url(url.raw, "form_action", P_FORM)
            add_domain(url.domain, "form_action", P_FORM)
    for att in email.attachments:
        action = att.details.get("form_action")
        if isinstance(action, str) and host_of(action):
            add_url(action, "form_action", P_FORM)
            add_domain(host_of(action), "form_action", P_FORM)
    # 2. QR codes: nothing else inspects them
    for url in email.urls:
        if url.source == "qr_code":
            add_url(url.raw, "qr_code", P_QR)
    # 3 / 4. body URLs, those with a Phase 2 finding first
    body_urls = [
        u for u in email.urls if u.domain and u.source not in _NON_LOOKUP_SOURCES | {"qr_code"}
    ]
    for url in body_urls:
        if _flagged(url, findings):
            add_url(url.raw, url.source, P_FLAGGED)
    for url in body_urls:
        add_url(url.raw, url.source, P_URL)
    # 5. sender domains
    for origin, value in (
        ("from", email.from_addr),
        ("reply_to", email.reply_to),
        ("return_path", email.return_path),
    ):
        add_domain(value, origin, P_SENDER_DOMAIN)
    # 6. first public sender IP (hops are ordered origin → destination)
    sender_ip = next((h.ip for h in email.received if h.ip and is_global_ip(h.ip)), None)
    if sender_ip:
        add("ip", sender_ip, "sender_ip", P_SENDER_IP)

    selection.lookups.sort(key=lambda i: i.priority)  # stable: keeps order within a priority
    return selection
