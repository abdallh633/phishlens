"""VirusTotal API v3 — lookups only.

SAFETY: this provider never POSTs. Submitting a URL (``POST /urls``) makes VirusTotal fetch it,
which can alert the attacker and burn one-time tokens embedded in the link; uploading a file
(``POST /files``) leaks its content. The HTTP client is created with ``allowed_methods={"GET"}``
so a POST raises before anything is sent. Only existing reports are read.

Note from the VT docs: anything queried is added to the VirusTotal dataset, so do not look up
URLs that carry the victim's personal data — use ``--offline`` for sensitive mail.
"""

from __future__ import annotations

import base64
from typing import Any

from pydantic import SecretStr

from phishlens.intel.base import ProviderError
from phishlens.intel.http import HttpClient, json_or_error
from phishlens.models import IOC, IntelResult, IntelStatus, IOCType
from phishlens.scoring.weights import IntelThresholds, Thresholds, default_weights

API = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui"

_PATHS: dict[str, tuple[str, str]] = {  # ioc type -> (API collection, GUI collection)
    "url": ("urls", "url"),
    "domain": ("domains", "domain"),
    "ip": ("ip_addresses", "ip-address"),
    "sha256": ("files", "file"),
}


def url_id(url: str) -> str:
    """VT URL identifier: unpadded URL-safe base64 of the URL (RFC 4648 §5)."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def verdict(stats: dict[str, Any], thresholds: Thresholds) -> IntelStatus:
    """Per-IOC-type thresholds from weights.yaml (``intel_thresholds``).

    malicious engines >= ``malicious`` → malicious; malicious + suspicious engines >=
    ``suspicious`` → suspicious; else clean (even with one engine: see intel_checks).
    """
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    if malicious >= thresholds.malicious:
        return "malicious"
    if malicious + suspicious >= thresholds.suspicious:
        return "suspicious"
    return "clean"


class VirusTotal:
    name = "virustotal"
    supports: frozenset[IOCType] = frozenset({"url", "domain", "ip", "sha256"})
    per_minute = 4.0
    daily_limit: int | None = 500

    def __init__(
        self,
        api_key: SecretStr,
        http: HttpClient | None = None,
        thresholds: IntelThresholds | None = None,
    ) -> None:
        self._key = api_key
        self.thresholds = thresholds or default_weights().intel_thresholds
        self.http = http or HttpClient(
            "VirusTotal",
            auth_message="VirusTotal key rejected, check VT_API_KEY in .env",
            allowed_methods=frozenset({"GET"}),
        )
        if self.http.allowed_methods != frozenset({"GET"}):
            raise ValueError("VirusTotal client must be GET-only (lookups, never submissions)")

    def lookup(self, ioc: IOC) -> IntelResult:
        collection, gui = _PATHS[ioc.type]
        ident = url_id(ioc.value) if ioc.type == "url" else ioc.value
        response = self.http.get(
            f"{API}/{collection}/{ident}", headers={"x-apikey": self._key.get_secret_value()}
        )
        if response.status_code == 404:
            return IntelResult(self.name, ioc, "unknown", detail="not in VirusTotal")
        if response.status_code != 200:
            raise ProviderError(f"VirusTotal: unexpected HTTP {response.status_code}")
        body = json_or_error(response, "VirusTotal")
        data = body.get("data")
        attributes = data.get("attributes", {}) if isinstance(data, dict) else {}
        stats = attributes.get("last_analysis_stats") or {}
        if not isinstance(stats, dict):
            raise ProviderError("VirusTotal: response has no last_analysis_stats")
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        total = sum(int(v or 0) for v in stats.values() if isinstance(v, int | float))
        detail = f"{malicious}/{total} engines"
        if suspicious:
            detail += f", {suspicious} suspicious"
        vt_id = data.get("id") if isinstance(data, dict) and data.get("id") else ident
        return IntelResult(
            provider=self.name,
            ioc=ioc,
            status=verdict(stats, self.thresholds.for_type(ioc.type)),
            malicious=malicious,
            suspicious=suspicious,
            total=total,
            detail=detail,
            permalink=f"{GUI}/{gui}/{vt_id}",
            raw={
                "last_analysis_stats": stats,
                "reputation": attributes.get("reputation"),
                "last_analysis_date": attributes.get("last_analysis_date"),
            },
        )
