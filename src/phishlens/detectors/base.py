"""Detector protocol and the reference-data context every detector receives."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from typing import Any, Protocol

import yaml

from phishlens.models import Finding, ParsedEmail


@dataclass(frozen=True)
class Brand:
    key: str
    names: tuple[str, ...]  # lower-case display-name keywords
    domains: frozenset[str]  # legitimate registered domains
    ambiguous: bool = False  # brand name is also a common word (apple, chase, visa, ...)


@dataclass(frozen=True)
class DetectorContext:
    """Loaded reference data. Build once with :func:`load_context`, or by hand in tests."""

    brands: tuple[Brand, ...] = ()
    freemail: frozenset[str] = frozenset()
    shorteners: frozenset[str] = frozenset()
    suspicious_tlds: frozenset[str] = frozenset()
    esp_trackers: frozenset[str] = frozenset()  # click-tracking domains of mail services
    intel_allowlist: frozenset[str] = frozenset()  # orgs never sent to intel providers
    # (pattern, service name): abused hosting, always looked up (intel_never_allowlist.txt)
    abused_hosting: tuple[tuple[str, str], ...] = ()
    keywords: dict[str, tuple[str, ...]] = field(default_factory=dict)
    confusables: dict[str, str] = field(default_factory=dict)  # single char -> ASCII
    confusable_sequences: dict[str, str] = field(default_factory=dict)  # "rn" -> "m"


class Detector(Protocol):
    id_prefix: str

    def run(self, email: ParsedEmail, ctx: DetectorContext) -> list[Finding]: ...


# ------------------------------------------------------------------ loading


def _read(name: str) -> str:
    return resources.files("phishlens.data").joinpath(name).read_text(encoding="utf-8")


def parse_list(text: str) -> frozenset[str]:
    """One lower-case entry per line; blank lines and ``#`` comments ignored."""
    items = (line.split("#", 1)[0].strip().lower() for line in text.splitlines())
    return frozenset(i.lstrip(".") for i in items if i)


def parse_patterns(text: str) -> tuple[tuple[str, str], ...]:
    """``<pattern>  <service name>`` per line; ``#`` comments ignored."""
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        pattern, _, name = line.partition(" ")
        out.append((pattern.lower(), name.strip() or pattern.lower()))
    return tuple(out)


def parse_brands(raw: dict[str, Any]) -> tuple[Brand, ...]:
    brands = []
    for key, spec in raw.items():
        names = tuple(str(n).lower().strip() for n in spec.get("names", []) if str(n).strip())
        domains = frozenset(str(d).lower().strip() for d in spec.get("domains", []))
        ambiguous = bool(spec.get("ambiguous", False))
        brands.append(Brand(key=str(key), names=names, domains=domains, ambiguous=ambiguous))
    return tuple(brands)


def parse_keywords(raw: dict[str, Any]) -> dict[str, tuple[str, ...]]:
    return {
        str(group): tuple(" ".join(str(p).lower().split()) for p in phrases or [])
        for group, phrases in raw.items()
    }


@lru_cache(maxsize=1)
def load_context() -> DetectorContext:
    """Load the bundled reference data from ``phishlens/data`` (cached)."""
    confusables = json.loads(_read("confusables.json"))
    return DetectorContext(
        brands=parse_brands(yaml.safe_load(_read("brands.yaml")) or {}),
        freemail=parse_list(_read("freemail.txt")),
        shorteners=parse_list(_read("shorteners.txt")),
        suspicious_tlds=parse_list(_read("suspicious_tlds.txt")),
        esp_trackers=parse_list(_read("esp_trackers.txt")),
        intel_allowlist=parse_list(_read("intel_allowlist.txt")),
        abused_hosting=parse_patterns(_read("intel_never_allowlist.txt")),
        keywords=parse_keywords(yaml.safe_load(_read("keywords.yaml")) or {}),
        confusables=dict(confusables.get("chars", {})),
        confusable_sequences=dict(confusables.get("sequences", {})),
    )
