"""Defanging of IOCs for human-readable output (PLAN §2 rule 3).

``https://evil.com/x`` → ``hxxps://evil[.]com/x``, ``evil.com`` → ``evil[.]com``,
``bob@evil.com`` → ``bob@evil[.]com``. JSON output keeps raw values; only text meant for
people goes through these helpers. Everything here is pure string manipulation.
"""

from __future__ import annotations

import re

import tldextract

# Bundled public-suffix snapshot only: no network fetch, works offline / in CI.
TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

TEXT_URL_RE = re.compile(r"(?:\b(?:https?|ftp)://|\bwww\.)[^\s<>\"'`]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[\w.+-]+@(?:[\w-]+\.)+[\w-]{2,}", re.UNICODE)
_DOMAIN_RE = re.compile(r"(?<![\w@.-])(?:[\w-]+\.)+[\w-]{2,}(?![\w-])", re.UNICODE)
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
# One pass, left to right: URL, e-mail address, IPv4, then bare domain.
_IOC_RE = re.compile(
    f"(?P<url>{TEXT_URL_RE.pattern})"
    f"|(?P<email>{_EMAIL_RE.pattern})"
    f"|(?P<ip>{_IPV4_RE.pattern})"
    f"|(?P<domain>{_DOMAIN_RE.pattern})",
    re.IGNORECASE | re.UNICODE,
)
_DEFANG_SPLIT_RE = re.compile(r"^([a-z][a-z0-9+.-]*)://([^/?#]*)(.*)$", re.IGNORECASE | re.DOTALL)
_DEFANG_SCHEMES = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}


def defang_domain(domain: str) -> str:
    """``evil.com`` → ``evil[.]com`` (idempotent: already-defanged dots are left alone)."""
    return re.sub(r"(?<!\[)\.(?!\])", "[.]", domain)


def defang_ip(ip: str) -> str:
    """``198.51.100.23`` → ``198.51.100[.]23``; IPv6 ``2001:db8::1`` → ``2001[:]db8[:][:]1``.

    Only the last IPv4 dot is bracketed (the common convention), which already breaks
    auto-linking and copy-paste use.
    """
    if ":" in ip:
        return re.sub(r"(?<!\[):(?!\])", "[:]", ip)
    if "[.]" in ip:
        return ip
    head, dot, tail = ip.rpartition(".")
    return f"{head}[.]{tail}" if dot else ip


def defang_email(address: str) -> str:
    """``bob@evil.com`` → ``bob@evil[.]com`` (only the domain part is defanged)."""
    local, sep, domain = address.rpartition("@")
    if not sep:
        return defang_domain(address)
    return f"{local}@{defang_domain(domain)}"


def defang_url(url: str) -> str:
    """``https://evil.com/a.b`` → ``hxxps://evil[.]com/a.b`` (dots defanged in the host only)."""
    m = _DEFANG_SPLIT_RE.match(url)
    if m:
        scheme, netloc, rest = m.groups()
        scheme = _DEFANG_SCHEMES.get(scheme.lower(), scheme)
        return f"{scheme}://{defang_domain(netloc)}{rest}"
    cut = len(url)
    for sep in "/?#":
        idx = url.find(sep)
        if idx != -1:
            cut = min(cut, idx)
    return defang_domain(url[:cut]) + url[cut:]


def looks_like_domain(token: str) -> bool:
    """True when ``token`` ends in a known public suffix (so ``v1.2`` / ``a.b`` are not)."""
    ext = TLD_EXTRACT(token.lower())
    return bool(ext.domain and ext.suffix)


def _defang_match(m: re.Match[str]) -> str:
    if m.group("url"):
        return defang_url(m.group("url"))
    if m.group("email"):
        return defang_email(m.group("email"))
    if m.group("ip"):
        return defang_ip(m.group("ip"))
    token = m.group("domain")
    return defang_domain(token) if looks_like_domain(token) else token


def defang_text(text: str) -> str:
    """Defang every URL, e-mail address and domain inside free text."""
    return _IOC_RE.sub(_defang_match, text)


def defang_host(host: str | None) -> str | None:
    """Defang a host name for display; ``None`` passes through."""
    return defang_domain(host) if host else host
