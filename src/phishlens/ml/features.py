"""Lexical URL features — pure, deterministic, no network (PLAN §8).

``extract_features(url)`` returns an ordered ``dict[str, float]`` whose keys are exactly
:data:`FEATURE_NAMES`. The same function is used for training and inference, so they always
match; the names are stored in the model manifest and checked at load time.

Feature sets:
- ``full``: every feature.
- ``host_tokens``: host features plus *path token* features that do not reward mere length
  (suspicious tokens, has-query, ``@`` / ``//`` tricks). Used to counter the homepage bias of
  URL datasets, where "legitimate" URLs are mostly bare homepages (docs/ml-model.md).

Reference data (shorteners, suspicious TLDs, brands) is shared with the Phase 2 detectors.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from functools import lru_cache
from urllib.parse import urlsplit

from phishlens.detectors._domains import brand_for_domain, host_tokens
from phishlens.detectors.base import DetectorContext, load_context
from phishlens.utils.defang import TLD_EXTRACT

FEATURE_VERSION = 1

SUSPICIOUS_TOKENS = (
    "login", "signin", "verify", "secure", "account", "update", "banking", "confirm",
    "wallet", "password", "invoice", "auth",
)  # fmt: skip
TOP_TLDS = ("com", "net", "org", "info", "io", "co", "uk", "de", "ru", "br", "in", "xyz",
            "top", "app")  # fmt: skip
_VOWELS = frozenset("aeiou")
_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")

HOST_FEATURES = (
    "host_len", "longest_label_len", "host_dots", "host_hyphens", "host_digits",
    "subdomains", "host_digit_letter_ratio", "host_vowel_ratio", "host_entropy",
    "is_ip", "is_idn", "is_https", "nonstandard_port", "is_shortener", "suspicious_tld",
    "brand_token_nonbrand", "susp_tokens_host",
    *(f"tld_{t}" for t in TOP_TLDS), "tld_other",
)  # fmt: skip
# Registered-domain features: the label in front of the public suffix ("paypa1-account").
DOMAIN_FEATURES = (
    "reg_len", "reg_hyphens", "reg_digits", "reg_digit_ratio", "reg_vowel_ratio",
    "reg_entropy", "reg_susp_tokens", "reg_brand_token",
)  # fmt: skip
PATH_TOKEN_FEATURES = ("susp_tokens_path", "has_query", "n_at", "double_slash_path")
PATH_LENGTH_FEATURES = (
    "url_len", "path_len", "query_len", "url_dots", "url_hyphens", "url_digits",
    "n_percent", "n_equals", "n_amp", "n_tilde", "query_params", "path_depth", "path_entropy",
)  # fmt: skip

FEATURE_NAMES: tuple[str, ...] = (
    HOST_FEATURES + DOMAIN_FEATURES + PATH_TOKEN_FEATURES + PATH_LENGTH_FEATURES
)
FEATURE_SETS: dict[str, tuple[str, ...]] = {
    "full": FEATURE_NAMES,
    "host_tokens": HOST_FEATURES + DOMAIN_FEATURES + PATH_TOKEN_FEATURES,
    # Host-only, without the scheme: every "legitimate" PhiUSIIL URL is https (an artifact).
    "host": tuple(f for f in HOST_FEATURES + DOMAIN_FEATURES if f != "is_https"),
    # Registered domain only. PhiUSIIL's legitimate URLs are all https://www.<domain> with no
    # path: the registered domain is the only part both classes share, so it is the only part
    # the model can learn without shortcuts (path, subdomains, scheme, "www.").
    "domain": DOMAIN_FEATURES
    + (
        "is_ip",
        "is_idn",
        "is_shortener",
        "suspicious_tld",
        *(f"tld_{t}" for t in TOP_TLDS),
        "tld_other",
    ),  # fmt: skip
}


def entropy(text: str) -> float:
    """Shannon entropy in bits per character (0.0 for an empty string)."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def normalize(url: str) -> str:
    """Strip whitespace, add ``http://`` when there is no scheme, lower-case scheme + host."""
    url = url.strip()
    if "://" not in url[:12]:
        url = "http://" + url
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, host = netloc.rsplit("@", 1)
        netloc = f"{userinfo}@{host.lower()}"
    else:
        netloc = netloc.lower()
    return f"{parts.scheme.lower()}://{netloc}{parts.path}" + (
        f"?{parts.query}" if parts.query else ""
    )


def _split(url: str) -> tuple[str, str, str, str, int | None, str]:
    """(scheme, host, path, query, port, netloc) — tolerant of malformed URLs."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
        try:
            port = parts.port
        except ValueError:
            port = -1  # unparsable port: treat as non-standard
        return parts.scheme, host, parts.path, parts.query, port, parts.netloc
    except ValueError:
        return "", "", "", "", None, ""


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


@lru_cache(maxsize=1)
def _brand_tokens() -> frozenset[str]:
    ctx = load_context()
    tokens = set()
    for brand in ctx.brands:
        if brand.ambiguous:
            continue  # common words (apple, chase...) would add noise
        for name in brand.names:
            label = name.replace(" ", "")
            if len(label) >= 4:
                tokens.add(label)
    return frozenset(tokens)


def _token_count(text: str) -> float:
    tokens = _TOKEN_SPLIT.split(text.lower())
    return float(sum(1 for t in tokens for s in SUSPICIOUS_TOKENS if s in t))


def extract_features(url: str, ctx: DetectorContext | None = None) -> dict[str, float]:
    ctx = ctx or load_context()
    url = normalize(url)
    scheme, host, path, query, port, _netloc = _split(url)
    # "www." carries no signal on the real web but every "legitimate" PhiUSIIL URL has it:
    # drop it so the model cannot learn that shortcut (docs/ml-model.md, dataset traps).
    host = host.removeprefix("www.")
    is_ip = _is_ip(host)
    labels = [label for label in host.split(".") if label] if host and not is_ip else []
    ext = TLD_EXTRACT(host) if host and not is_ip else None
    suffix = (ext.suffix.rsplit(".", 1)[-1] if ext and ext.suffix else "").lower()
    letters = sum(ch.isalpha() for ch in host)
    host_alpha = [ch for ch in host.lower() if ch.isalpha()]
    org = f"{ext.domain}.{ext.suffix}" if ext and ext.domain and ext.suffix else host
    tokens = set(host_tokens(host)) if host and not is_ip else set()
    default_port = {"http": 80, "https": 443, "ftp": 21}.get(scheme)

    f: dict[str, float] = {
        "host_len": float(len(host)),
        "longest_label_len": float(max((len(label) for label in labels), default=0)),
        "host_dots": float(host.count(".")),
        "host_hyphens": float(host.count("-")),
        "host_digits": float(sum(ch.isdigit() for ch in host)),
        "subdomains": float(len(ext.subdomain.split(".")) if ext and ext.subdomain else 0),
        "host_digit_letter_ratio": sum(ch.isdigit() for ch in host) / letters if letters else 0.0,
        "host_vowel_ratio": (
            sum(ch in _VOWELS for ch in host_alpha) / len(host_alpha) if host_alpha else 0.0
        ),
        "host_entropy": entropy(host),
        "is_ip": float(is_ip),
        "is_idn": float(not host.isascii() or any(lb.startswith("xn--") for lb in labels)),
        "is_https": float(scheme == "https"),
        "nonstandard_port": float(port is not None and port != default_port),
        "is_shortener": float(org in ctx.shorteners or host in ctx.shorteners),
        "suspicious_tld": float(bool(suffix) and suffix in ctx.suspicious_tlds),
        "brand_token_nonbrand": float(
            bool(tokens & _brand_tokens()) and brand_for_domain(host, ctx) is None
        ),
        "susp_tokens_host": _token_count(host),
    }
    reg = (ext.domain if ext and ext.domain else "").lower()
    reg_letters = [ch for ch in reg if ch.isalpha()]
    reg_tokens = {tok for tok in _TOKEN_SPLIT.split(reg) if tok}
    f.update(
        {
            "reg_len": float(len(reg)),
            "reg_hyphens": float(reg.count("-")),
            "reg_digits": float(sum(ch.isdigit() for ch in reg)),
            "reg_digit_ratio": (
                sum(ch.isdigit() for ch in reg) / len(reg_letters) if reg_letters else 0.0
            ),
            "reg_vowel_ratio": (
                sum(ch in _VOWELS for ch in reg_letters) / len(reg_letters) if reg_letters else 0.0
            ),
            "reg_entropy": entropy(reg),
            "reg_susp_tokens": _token_count(reg),
            "reg_brand_token": float(
                bool(reg_tokens & _brand_tokens()) and brand_for_domain(host, ctx) is None
            ),
        }
    )
    for tld in TOP_TLDS:
        f[f"tld_{tld}"] = float(suffix == tld)
    f["tld_other"] = float(suffix not in TOP_TLDS)
    f.update(
        {
            "susp_tokens_path": _token_count(f"{path}?{query}"),
            "has_query": float(bool(query)),
            "n_at": float(url.count("@")),
            "double_slash_path": float(path.count("//")),
            "url_len": float(len(url)),
            "path_len": float(len(path)),
            "query_len": float(len(query)),
            "url_dots": float(url.count(".")),
            "url_hyphens": float(url.count("-")),
            "url_digits": float(sum(ch.isdigit() for ch in url)),
            "n_percent": float(url.count("%")),
            "n_equals": float(url.count("=")),
            "n_amp": float(url.count("&")),
            "n_tilde": float(url.count("~")),
            "query_params": float(len([p for p in query.split("&") if p])),
            "path_depth": float(len([p for p in path.split("/") if p])),
            "path_entropy": entropy(path),
        }
    )
    return {name: f[name] for name in FEATURE_NAMES}


def feature_vector(
    url: str, names: tuple[str, ...], ctx: DetectorContext | None = None
) -> list[float]:
    """Features of ``url`` in the order of ``names`` (a subset of FEATURE_NAMES)."""
    values = extract_features(url, ctx)
    return [values[name] for name in names]
