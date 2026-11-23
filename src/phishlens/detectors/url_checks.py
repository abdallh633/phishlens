"""Per-URL checks (URL_*), except lookalikes which live in lookalike.py.

SAFETY: URLs are only inspected as strings — nothing here resolves or fetches them.
"""

from __future__ import annotations

import re

from phishlens.detectors._domains import is_ip, org_of, same_org
from phishlens.detectors.base import DetectorContext
from phishlens.detectors.findings import FindingCollector
from phishlens.models import ExtractedURL, Finding, ParsedEmail
from phishlens.parser.urls import host_of
from phishlens.utils.defang import defang_domain, defang_text, defang_url, looks_like_domain

# Sources that only load resources (no click) — skipped by every check but URL_DATA_URI_HTML.
SKIPPED_SOURCES = frozenset({"data_uri", "data_uri_href", "html_img"})

# Anchor text that is just a URL or a domain, e.g. "https://paypal.com", "www.paypal.com/help".
_URLISH_RE = re.compile(
    r"^\s*(?:(?:https?|ftp)://)?(?:www\.)?[\w-]+(?:\.[\w-]+)+(?::\d+)?(?:[/?#]\S*)?\s*$",
    re.IGNORECASE | re.UNICODE,
)


def display_domain(text: str | None) -> str | None:
    """Host shown by anchor text when the text itself is a URL or domain, else None."""
    if not text or not _URLISH_RE.match(text):
        return None
    candidate = text.strip()
    if "://" not in candidate:
        candidate = "http://" + candidate
    host = host_of(candidate)
    return host if host and looks_like_domain(host) else None


def is_idn(host: str) -> bool:
    return not host.isascii() or any(label.startswith("xn--") for label in host.split("."))


def _ascii_host(host: str) -> str:
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def _wrapper_note(url: ExtractedURL) -> str:
    if not url.wrapped_url:
        return ""
    wrapper_host = host_of(url.wrapped_url) or "a link wrapper"
    return f" (unwrapped from {defang_domain(wrapper_host)})"


def _sender(from_org: str | None) -> str:
    return f" (From {defang_domain(from_org)})" if from_org else ""


def check_url(
    url: ExtractedURL,
    from_org: str | None,
    ctx: DetectorContext,
    c: FindingCollector,
    dmarc_pass: bool = False,
) -> None:
    shown = defang_url(url.raw)
    host = url.domain
    org = url.registered_domain or host

    shown_host = display_domain(url.display_text)
    if url.source == "html_href" and shown_host and not same_org(shown_host, host):
        evidence = (
            f'link text "{defang_text(url.display_text or "")}" → actually goes to '
            f"{defang_domain(host)}{_wrapper_note(url)}"
        )
        # Authenticated newsletter: text shows the sender's own domain, link goes through
        # its mail provider's click tracker. Keep it visible at info / 0.
        if dmarc_pass and same_org(shown_host, from_org) and org in ctx.esp_trackers:
            c.add(
                "URL_TEXT_MISMATCH",
                url.raw,
                f"{evidence} via ESP click tracker {defang_domain(org)}",
                severity="info",
                score=0,
            )
        else:
            c.add("URL_TEXT_MISMATCH", url.raw, evidence)
    if is_ip(host):
        c.add("URL_IP_HOST", url.raw, shown)
    elif host.rsplit(".", 1)[-1] in ctx.suspicious_tlds:
        c.add("URL_SUSPICIOUS_TLD", host, f"{shown} (TLD .{host.rsplit('.', 1)[-1]})")
    if org in ctx.shorteners or host in ctx.shorteners:
        c.add("URL_SHORTENER", url.raw, shown)
    if is_idn(host):
        c.add("URL_PUNYCODE", host, f"{shown} (ASCII form {defang_domain(_ascii_host(host))})")
    if url.source == "html_form" and not same_org(host, from_org):
        c.add("URL_FORM_ACTION", url.raw, f"form posts to {shown}{_sender(from_org)}")
    if url.source == "qr_code":
        evidence = f"QR code → {shown}{_sender(from_org)}"
        if same_org(host, from_org):
            c.add("URL_QR_CODE", url.raw, evidence, severity="info", score=0)
        else:
            c.add("URL_QR_CODE", url.raw, evidence)


class UrlChecks:
    id_prefix = "URL"

    def run(self, email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
        c = FindingCollector()
        from_org = org_of(email.from_addr)
        for url in email.urls:
            if url.source == "data_uri_href" and url.raw.lower().startswith("data:text/html"):
                c.add("URL_DATA_URI_HTML", url.raw, f"link to {url.raw}")
            if url.source in SKIPPED_SOURCES or not url.domain:
                continue
            check_url(url, from_org, ctx, c, dmarc_pass=email.auth.dmarc == "pass")
        return c.findings
