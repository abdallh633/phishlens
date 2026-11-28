"""abuse.ch URLhaus bulk-query API (https://urlhaus-api.abuse.ch/), lookups only.

Verified against the docs on 2026-11-23 (see docs/dev-log/PROGRESS.md): POST form requests with an
``Auth-Key`` header; ``/v1/url/`` (``url``), ``/v1/host/`` (``host``: domain or IPv4) and
``/v1/payload/`` (``sha256_hash``). ``query_status`` ``ok`` = listed, ``no_results`` = unknown,
anything else (``invalid_url``, ``invalid_host``, ``invalid_sha256``, …) = error. The docs do
not say how a bad key is reported, so 401/403 *and* key-related ``query_status`` values are
treated as an auth failure.
"""

from __future__ import annotations

from typing import Any

from pydantic import SecretStr

from phishlens.intel.base import ProviderAuthError, ProviderError
from phishlens.intel.http import HttpClient, json_or_error
from phishlens.models import IOC, IntelResult, IOCType

API = "https://urlhaus-api.abuse.ch/v1"
AUTH_MESSAGE = "abuse.ch key rejected, check URLHAUS_AUTH_KEY in .env"

_ENDPOINTS: dict[str, tuple[str, str]] = {  # ioc type -> (path, form field)
    "url": ("url", "url"),
    "domain": ("host", "host"),
    "ip": ("host", "host"),
    "sha256": ("payload", "sha256_hash"),
}


def is_auth_status(query_status: str) -> bool:
    lowered = query_status.lower()
    return any(word in lowered for word in ("auth", "api_key", "unauthori", "blacklist"))


def _detail(kind: str, body: dict[str, Any]) -> str:
    if kind == "url":
        tags = ", ".join(str(t) for t in body.get("tags") or [])
        parts = [str(body.get("url_status") or "unknown status"), str(body.get("threat") or "")]
        return ", ".join(p for p in parts if p) + (f", tags: {tags}" if tags else "")
    if kind == "host":
        urls = body.get("urls") or []
        online = sum(1 for u in urls if isinstance(u, dict) and u.get("url_status") == "online")
        return f"{body.get('url_count', len(urls))} URLs listed, {online} online"
    signature = body.get("signature") or "no signature"
    return f"{body.get('file_type') or 'unknown type'}, {signature}"


class URLhaus:
    name = "urlhaus"
    supports: frozenset[IOCType] = frozenset({"url", "domain", "ip", "sha256"})
    per_minute = 60.0
    daily_limit: int | None = None

    def __init__(self, auth_key: SecretStr, http: HttpClient | None = None) -> None:
        self._key = auth_key
        self.http = http or HttpClient("URLhaus", auth_message=AUTH_MESSAGE)

    def lookup(self, ioc: IOC) -> IntelResult:
        kind, field = _ENDPOINTS[ioc.type]
        response = self.http.post(
            f"{API}/{kind}/",
            headers={"Auth-Key": self._key.get_secret_value()},
            data={field: ioc.value},
        )
        body = json_or_error(response, "URLhaus")
        status = str(body.get("query_status", ""))
        if status == "ok":
            reference = body.get("urlhaus_reference")
            if not reference and kind == "payload":
                reference = f"https://urlhaus.abuse.ch/browse.php?search={ioc.value}"
            return IntelResult(
                provider=self.name,
                ioc=ioc,
                status="malicious",
                malicious=1,
                total=1,
                detail=_detail(kind, body),
                permalink=str(reference) if reference else None,
                raw={
                    k: body.get(k)
                    for k in (
                        "url_status",
                        "threat",
                        "tags",
                        "url_count",
                        "firstseen",
                        "date_added",
                        "file_type",
                        "signature",
                    )
                    if k in body
                },  # fmt: skip
            )
        if status == "no_results":
            return IntelResult(self.name, ioc, "unknown", detail="not in URLhaus")
        if is_auth_status(status):
            raise ProviderAuthError(AUTH_MESSAGE)
        raise ProviderError(f"URLhaus: query_status {status or 'missing'}")
