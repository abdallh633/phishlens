"""URL extraction from text and HTML bodies, wrapper unwrapping, and defanging.

SAFETY: this module only parses strings. It never resolves, fetches or opens a URL.
"""

from __future__ import annotations

import base64
import html as html_lib
import ipaddress
import re
from urllib.parse import parse_qs, unquote, urlsplit

import tldextract
from bs4 import BeautifulSoup, Tag

from phishlens.models import ExtractedURL

# Bundled public-suffix snapshot only: no network fetch, works offline / in CI.
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_TEXT_URL_RE = re.compile(r"(?:\b(?:https?|ftp)://|\bwww\.)[^\s<>\"'`]+", re.IGNORECASE)
_SCHEME_RE = re.compile(r"^([a-z][a-z0-9+.-]*):", re.IGNORECASE)
_DEFANG_SPLIT_RE = re.compile(r"^([a-z][a-z0-9+.-]*)://([^/?#]*)(.*)$", re.IGNORECASE | re.DOTALL)
_META_URL_RE = re.compile(r"url\s*=\s*['\"]?([^'\"\s>]+)", re.IGNORECASE)
_PP_V3_RE = re.compile(
    r"^https?://urldefense(?:\.proofpoint)?\.com/v3/__(?P<url>.+?)__;(?P<enc>[^!]*)!!",
    re.IGNORECASE | re.DOTALL,
)
_PP_V2_HOST = "urldefense.proofpoint.com"
_SKIP_SCHEMES = {"mailto", "cid", "tel", "javascript", "about", "sms", "callto", "file"}
_ALLOWED_SCHEMES = {"http", "https", "ftp"}
_TRAILING_PUNCT = ".,;:!?'\"*"
_CLOSERS = {")": "(", "]": "[", "}": "{"}
_DEFANG_SCHEMES = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}


# ------------------------------------------------------------------ normalisation


def strip_trailing_punctuation(url: str) -> str:
    """Drop sentence punctuation and *unbalanced* closing brackets from the end."""
    while url:
        ch = url[-1]
        if ch in _TRAILING_PUNCT:
            url = url[:-1]
            continue
        if ch in _CLOSERS and url.count(_CLOSERS[ch]) < url.count(ch):
            url = url[:-1]
            continue
        break
    return url


def _decode_proofpoint_v3(inner: str, enc: str) -> str:
    """Proofpoint v3: each '*' in the URL is replaced by the next char of base64url(enc)."""
    if "*" not in inner:
        return inner
    if "**" in inner:  # run-length encoded form: not worth decoding, keep as-is
        return inner
    try:
        padded = enc + "=" * (-len(enc) % 4)
        replacements = list(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return inner
    if len(replacements) < inner.count("*"):
        return inner
    out: list[str] = []
    for c in inner:
        out.append(replacements.pop(0) if c == "*" else c)
    return "".join(out)


def unwrap_url(url: str) -> tuple[str, str | None]:
    """Unwrap Microsoft SafeLinks and Proofpoint urldefense (v2/v3).

    Returns ``(effective_url, original_wrapper_or_None)``. Nested wrappers are peeled
    (max 3 layers). Unknown wrappers are returned unchanged.
    """
    original = url
    for _ in range(3):
        m = _PP_V3_RE.match(url)
        if m:
            url = _decode_proofpoint_v3(m.group("url"), m.group("enc"))
            continue
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
        except ValueError:
            break
        if host.endswith("safelinks.protection.outlook.com"):
            target = parse_qs(parts.query).get("url")
            if target:
                url = target[0]
                continue
        if host == _PP_V2_HOST and parts.path.startswith("/v2/url"):
            target = parse_qs(parts.query).get("u")
            if target:
                url = unquote(target[0].replace("-", "%").replace("_", "/"))
                continue
        break
    return url, (original if url != original else None)


def _with_scheme(url: str) -> str:
    if url.lower().startswith("www."):
        return "http://" + url
    return url


def host_of(url: str) -> str | None:
    """Lower-cased host (no port / userinfo) of an http(s)/ftp or ``www.`` URL, else None."""
    full = _with_scheme(url.strip())
    m = _SCHEME_RE.match(full)
    if not m or m.group(1).lower() not in _ALLOWED_SCHEMES:
        return None
    try:
        host = urlsplit(full).hostname
    except ValueError:
        return None
    return host.rstrip(".").lower() if host else None


def registered_domain(host: str) -> str:
    """``mail.login.example.co.uk`` → ``example.co.uk``; IPs and unknown suffixes → host."""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    ext = _TLD_EXTRACT(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return host


def defang_url(url: str) -> str:
    """``https://evil.com/a.b`` → ``hxxps://evil[.]com/a.b`` (dots defanged in the host only)."""
    m = _DEFANG_SPLIT_RE.match(url)
    if m:
        scheme, netloc, rest = m.groups()
        scheme = _DEFANG_SCHEMES.get(scheme.lower(), scheme)
        return f"{scheme}://{netloc.replace('.', '[.]')}{rest}"
    cut = len(url)
    for sep in "/?#":
        idx = url.find(sep)
        if idx != -1:
            cut = min(cut, idx)
    return url[:cut].replace(".", "[.]") + url[cut:]


def defang_text(text: str) -> str:
    """Defang every URL-looking token inside free text (for human-readable output)."""
    return _TEXT_URL_RE.sub(lambda m: defang_url(m.group(0)), text)


def make_extracted_url(
    raw: str, source: str, display_text: str | None = None
) -> ExtractedURL | None:
    """Normalise one candidate URL; return None for skipped schemes / host-less values."""
    raw = html_lib.unescape(raw).strip()
    if not raw or raw.startswith("#"):
        return None
    if raw.startswith("//"):  # protocol-relative: make it explicit so it defangs properly
        raw = "http:" + raw
    scheme_m = _SCHEME_RE.match(raw)
    scheme = scheme_m.group(1).lower() if scheme_m else ""

    if scheme == "data":
        # Keep only the media-type header; never store the payload.
        header = raw[5:].split(",", 1)[0][:80]
        summary = f"data:{header},<{len(raw)} chars omitted>"
        return ExtractedURL(
            raw=summary,
            defanged=summary,
            domain="",
            registered_domain="",
            display_text=display_text,
            source="data_uri",
        )
    if scheme in _SKIP_SCHEMES:
        return None

    effective, wrapper = unwrap_url(raw)
    host = host_of(effective)
    if not host:
        return None
    return ExtractedURL(
        raw=effective,
        defanged=defang_url(effective),
        domain=host,
        registered_domain=registered_domain(host),
        display_text=display_text or None,
        source=source,
        wrapped_url=wrapper,
    )


# ------------------------------------------------------------------ extraction


def extract_text_urls(text: str) -> list[ExtractedURL]:
    out: list[ExtractedURL] = []
    for m in _TEXT_URL_RE.finditer(text):
        candidate = strip_trailing_punctuation(html_lib.unescape(m.group(0)))
        url = make_extracted_url(candidate, "text_body")
        if url:
            out.append(url)
    return out


def _attr(tag: Tag, name: str) -> str | None:
    value = tag.get(name)
    if isinstance(value, list):
        value = " ".join(value)
    return value if isinstance(value, str) and value.strip() else None


_TAG_SOURCES = (
    ("a", "href", "html_href"),
    ("area", "href", "html_href"),
    ("img", "src", "html_img"),
    ("form", "action", "html_form"),
    ("iframe", "src", "html_iframe"),
)


def extract_html_urls(html: str) -> list[ExtractedURL]:
    soup = BeautifulSoup(html, "html.parser")
    out: list[ExtractedURL] = []

    def add(raw: str | None, source: str, display: str | None = None) -> None:
        if raw:
            url = make_extracted_url(raw, source, display)
            if url:
                out.append(url)

    for tag_name, attr, source in _TAG_SOURCES:
        for tag in soup.find_all(tag_name):
            if not isinstance(tag, Tag):  # pragma: no cover - find_all yields Tags
                continue
            display = (tag.get_text(" ", strip=True) or None) if tag_name == "a" else None
            add(_attr(tag, attr), source, display)

    for meta in soup.find_all("meta"):
        if not isinstance(meta, Tag):  # pragma: no cover
            continue
        if (_attr(meta, "http-equiv") or "").lower() == "refresh":
            m = _META_URL_RE.search(_attr(meta, "content") or "")
            if m:
                add(m.group(1), "html_meta_refresh")
    return out


def dedupe(urls: list[ExtractedURL]) -> list[ExtractedURL]:
    """Deduplicate on (raw URL, source), keeping first occurrence order."""
    seen: set[tuple[str, str]] = set()
    out: list[ExtractedURL] = []
    for u in urls:
        key = (u.raw, u.source)
        if key not in seen:
            seen.add(key)
            out.append(u)
    return out


def extract_urls(text: str | None, html: str | None) -> list[ExtractedURL]:
    """URLs from the plain-text body (regex) and the HTML body (tags), deduplicated.

    Pass ``text=None`` when the text body was derived from the HTML, so every link is
    not reported twice (once as ``html_href`` and again as ``text_body``).
    """
    found: list[ExtractedURL] = []
    if text:
        found.extend(extract_text_urls(text))
    if html:
        found.extend(extract_html_urls(html))
    return dedupe(found)
