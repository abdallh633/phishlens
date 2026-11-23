"""Small HTTP wrapper shared by the intel providers.

- One ``requests.Session`` per provider, 10 s timeout.
- Retries twice with exponential backoff on connection errors and 5xx only.
- 401/403 → :class:`ProviderAuthError` (the caller disables the provider).
- 429 → honour ``Retry-After`` if ≤ 60 s and retry once, else :class:`RateLimitedError`.
- ``allowed_methods`` lets a provider forbid methods outright (VirusTotal: GET only).

Error messages never include request headers, so API keys cannot leak through them.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping

import requests

from phishlens import __version__
from phishlens.intel.base import ProviderAuthError, ProviderError, RateLimitedError

DEFAULT_TIMEOUT = 10.0
MAX_RETRY_AFTER = 60.0
USER_AGENT = f"phishlens/{__version__} (+lookup-only)"


def _retry_after(response: requests.Response) -> float | None:
    value = response.headers.get("Retry-After")
    if value is None:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        return None  # HTTP-date form: treat as "unknown", i.e. do not wait


class HttpClient:
    def __init__(
        self,
        label: str,
        *,
        auth_message: str,
        allowed_methods: frozenset[str] = frozenset({"GET", "POST"}),
        timeout: float = DEFAULT_TIMEOUT,
        retries: int = 2,
        backoff: float = 1.0,
        sleep: Callable[[float], None] = time.sleep,
        session: requests.Session | None = None,
    ) -> None:
        self.label = label
        self.auth_message = auth_message
        self.allowed_methods = allowed_methods
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff
        self.sleep = sleep
        self.session = session or requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        data: Mapping[str, str] | None = None,
    ) -> requests.Response:
        method = method.upper()
        if method not in self.allowed_methods:
            raise ValueError(f"{self.label}: HTTP {method} is not allowed for this provider")
        attempt = 0
        waited_for_429 = False
        while True:
            try:
                response = self.session.request(
                    method, url, headers=dict(headers or {}), data=data, timeout=self.timeout
                )
            except (requests.ConnectionError, requests.Timeout) as exc:
                if attempt < self.retries:
                    self.sleep(self.backoff * 2**attempt)
                    attempt += 1
                    continue
                raise ProviderError(f"{self.label}: network error ({type(exc).__name__})") from None

            status = response.status_code
            if status in (401, 403):
                raise ProviderAuthError(self.auth_message)
            if status == 429:
                delay = _retry_after(response)
                if not waited_for_429 and delay is not None and delay <= MAX_RETRY_AFTER:
                    self.sleep(delay)
                    waited_for_429 = True
                    continue
                raise RateLimitedError(f"{self.label}: rate limited")
            if status >= 500:
                if attempt < self.retries:
                    self.sleep(self.backoff * 2**attempt)
                    attempt += 1
                    continue
                raise ProviderError(f"{self.label}: HTTP {status} after {attempt + 1} attempts")
            return response

    def get(self, url: str, *, headers: Mapping[str, str] | None = None) -> requests.Response:
        return self.request("GET", url, headers=headers)

    def post(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        data: Mapping[str, str] | None = None,
    ) -> requests.Response:
        return self.request("POST", url, headers=headers, data=data)


def json_or_error(response: requests.Response, label: str) -> dict[str, object]:
    """Decode a JSON object body or raise :class:`ProviderError`."""
    try:
        body = response.json()
    except ValueError:
        raise ProviderError(
            f"{label}: response was not JSON (HTTP {response.status_code})"
        ) from None
    if not isinstance(body, dict):
        raise ProviderError(f"{label}: unexpected JSON shape")
    return body
