"""Threat-intel enrichment (VirusTotal, URLhaus, MalwareBazaar) — lookups only.

Only URLs, domains, IPs and SHA-256 hashes are sent; attachment content never leaves the
machine, and nothing is ever submitted for scanning. See docs/intel.md.
"""

from __future__ import annotations

from phishlens.intel.base import IntelProvider
from phishlens.intel.cache import IntelCache
from phishlens.intel.enrich import NO_KEYS_NOTE, OFFLINE_NOTE, build_providers, enrich
from phishlens.intel.iocs import defang_ioc, select_iocs

__all__ = [
    "NO_KEYS_NOTE",
    "OFFLINE_NOTE",
    "IntelCache",
    "IntelProvider",
    "build_providers",
    "defang_ioc",
    "enrich",
    "select_iocs",
]
