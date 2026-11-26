"""VirusTotal, URLhaus and MalwareBazaar providers + the shared HTTP client (all mocked)."""

from __future__ import annotations

import base64
import re
from urllib.parse import parse_qs

import pytest
import requests
import responses
from pydantic import SecretStr

from phishlens.intel.base import ProviderAuthError, ProviderError, RateLimitedError
from phishlens.intel.http import HttpClient
from phishlens.intel.malwarebazaar import MalwareBazaar
from phishlens.intel.urlhaus import URLhaus
from phishlens.intel.virustotal import VirusTotal, url_id, verdict
from phishlens.models import IOC
from phishlens.scoring.weights import default_weights

VT = "https://www.virustotal.com/api/v3"
UH = "https://urlhaus-api.abuse.ch/v1"
MB = "https://mb-api.abuse.ch/api/v1/"
KEY = "test-key-not-real-0000"
URL_IOC = IOC("url", "https://secure-login.paypa1-account.com/verify?id=1", "html_href", 4)
HASH = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


class Sleeps(list[float]):
    def __call__(self, seconds: float) -> None:
        self.append(seconds)


def _vt(sleeps: Sleeps | None = None) -> VirusTotal:
    http = HttpClient(
        "VirusTotal",
        auth_message="VirusTotal key rejected, check VT_API_KEY in .env",
        allowed_methods=frozenset({"GET"}),
        sleep=sleeps if sleeps is not None else Sleeps(),
    )
    return VirusTotal(SecretStr(KEY), http)


def _stats(malicious: int = 0, suspicious: int = 0, harmless: int = 60, undetected: int = 30):
    return {
        "data": {
            "id": "vt-object-id",
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                    "timeout": 0,
                },
                "reputation": -12,
            },
        }
    }


# ------------------------------------------------------------------ VirusTotal


def test_url_id_is_unpadded_urlsafe_base64() -> None:
    assert url_id("http://www.virustotal.com/") == "aHR0cDovL3d3dy52aXJ1c3RvdGFsLmNvbS8"
    tricky = "https://a.example/?q=>>>???~~~"
    ident = url_id(tricky)
    assert "=" not in ident and "+" not in ident and "/" not in ident
    assert base64.urlsafe_b64decode(ident + "=" * (-len(ident) % 4)).decode() == tricky


@pytest.mark.parametrize(
    ("stats", "expected"),
    [
        ({"malicious": 3}, "malicious"),
        ({"malicious": 2}, "suspicious"),
        ({"malicious": 0, "suspicious": 1}, "suspicious"),
        ({"malicious": 0, "suspicious": 0, "harmless": 70}, "clean"),
    ],
)
def test_vt_verdict(stats: dict[str, int], expected: str) -> None:
    assert verdict(stats, default_weights().intel_thresholds.url) == expected


@pytest.mark.parametrize(
    ("ioc_type", "malicious", "suspicious", "expected"),
    [
        ("domain", 1, 0, "clean"),  # example.net regression: one engine is noise
        ("domain", 1, 1, "suspicious"),
        ("domain", 3, 0, "malicious"),
        ("ip", 1, 0, "clean"),
        ("ip", 3, 0, "suspicious"),
        ("ip", 4, 0, "malicious"),
        ("sha256", 1, 0, "suspicious"),
        ("url", 0, 1, "suspicious"),
    ],
)
def test_vt_thresholds_per_ioc_type(
    ioc_type: str, malicious: int, suspicious: int, expected: str
) -> None:
    thresholds = default_weights().intel_thresholds.for_type(ioc_type)
    assert verdict({"malicious": malicious, "suspicious": suspicious}, thresholds) == expected


@responses.activate
def test_vt_malicious_url() -> None:
    responses.get(f"{VT}/urls/{url_id(URL_IOC.value)}", json=_stats(malicious=7, harmless=57))
    r = _vt().lookup(URL_IOC)
    assert (r.status, r.malicious, r.total) == ("malicious", 7, 94)
    assert r.detail == "7/94 engines"
    assert r.permalink == "https://www.virustotal.com/gui/url/vt-object-id"
    assert r.raw["reputation"] == -12
    assert responses.calls[0].request.headers["x-apikey"] == KEY


@responses.activate
@pytest.mark.parametrize(
    ("ioc", "path", "gui"),
    [
        (IOC("domain", "paypa1-account.com", "from", 5), "domains/paypa1-account.com", "domain"),
        (IOC("ip", "45.33.32.156", "sender_ip", 6), "ip_addresses/45.33.32.156", "ip-address"),
        (IOC("sha256", HASH, "attachment", 0), f"files/{HASH}", "file"),
    ],
)
def test_vt_other_types(ioc: IOC, path: str, gui: str) -> None:
    responses.get(f"{VT}/{path}", json=_stats(suspicious=2))
    r = _vt().lookup(ioc)
    assert r.status == "suspicious" and r.detail == "0/92 engines, 2 suspicious"
    assert r.permalink == f"https://www.virustotal.com/gui/{gui}/vt-object-id"


@responses.activate
def test_vt_clean() -> None:
    responses.get(f"{VT}/domains/example.com", json=_stats())
    assert _vt().lookup(IOC("domain", "example.com", "from", 5)).status == "clean"


@responses.activate
def test_vt_404_is_unknown_never_clean() -> None:
    responses.get(f"{VT}/urls/{url_id(URL_IOC.value)}", status=404, json={"error": {}})
    r = _vt().lookup(URL_IOC)
    assert r.status == "unknown" and r.detail == "not in VirusTotal"


@responses.activate
def test_vt_401_raises_auth_error_without_key() -> None:
    responses.get(f"{VT}/urls/{url_id(URL_IOC.value)}", status=401)
    with pytest.raises(ProviderAuthError) as exc:
        _vt().lookup(URL_IOC)
    assert "VT_API_KEY" in str(exc.value) and KEY not in str(exc.value)


@responses.activate
def test_vt_429_then_success_honours_retry_after() -> None:
    target = f"{VT}/urls/{url_id(URL_IOC.value)}"
    responses.get(target, status=429, headers={"Retry-After": "7"})
    responses.get(target, json=_stats(malicious=5))
    sleeps = Sleeps()
    assert _vt(sleeps).lookup(URL_IOC).status == "malicious"
    assert sleeps == [7.0] and len(responses.calls) == 2


@responses.activate
@pytest.mark.parametrize("retry_after", [None, "120", "Wed, 21 Oct 2015 07:28:00 GMT"])
def test_vt_429_without_usable_retry_after(retry_after: str | None) -> None:
    headers = {"Retry-After": retry_after} if retry_after else {}
    responses.get(f"{VT}/urls/{url_id(URL_IOC.value)}", status=429, headers=headers)
    with pytest.raises(RateLimitedError):
        _vt().lookup(URL_IOC)
    assert len(responses.calls) == 1


@responses.activate
def test_vt_429_twice_gives_up() -> None:
    target = f"{VT}/urls/{url_id(URL_IOC.value)}"
    responses.get(target, status=429, headers={"Retry-After": "1"})
    responses.get(target, status=429, headers={"Retry-After": "1"})
    with pytest.raises(RateLimitedError):
        _vt().lookup(URL_IOC)
    assert len(responses.calls) == 2


@responses.activate
def test_vt_5xx_retries_then_errors() -> None:
    target = f"{VT}/urls/{url_id(URL_IOC.value)}"
    for _ in range(3):
        responses.get(target, status=503)
    sleeps = Sleeps()
    with pytest.raises(ProviderError, match="HTTP 503 after 3 attempts"):
        _vt(sleeps).lookup(URL_IOC)
    assert sleeps == [1.0, 2.0] and len(responses.calls) == 3


@responses.activate
def test_vt_5xx_then_success() -> None:
    target = f"{VT}/urls/{url_id(URL_IOC.value)}"
    responses.get(target, status=502)
    responses.get(target, json=_stats())
    assert _vt().lookup(URL_IOC).status == "clean"


@responses.activate
def test_connection_error_retries_then_errors() -> None:
    target = f"{VT}/urls/{url_id(URL_IOC.value)}"
    for _ in range(3):
        responses.get(target, body=requests.ConnectionError("boom"))
    with pytest.raises(ProviderError, match="network error"):
        _vt().lookup(URL_IOC)
    assert len(responses.calls) == 3


@responses.activate
def test_vt_unexpected_responses() -> None:
    target = f"{VT}/urls/{url_id(URL_IOC.value)}"
    responses.get(target, status=400, json={})
    with pytest.raises(ProviderError, match="unexpected HTTP 400"):
        _vt().lookup(URL_IOC)
    responses.replace(responses.GET, target, body="<html>not json</html>")
    with pytest.raises(ProviderError, match="not JSON"):
        _vt().lookup(URL_IOC)
    responses.replace(responses.GET, target, json=[1, 2])
    with pytest.raises(ProviderError, match="unexpected JSON shape"):
        _vt().lookup(URL_IOC)
    responses.replace(
        responses.GET, target, json={"data": {"attributes": {"last_analysis_stats": 3}}}
    )
    with pytest.raises(ProviderError, match="no last_analysis_stats"):
        _vt().lookup(URL_IOC)


@responses.activate
def test_vt_never_posts() -> None:
    """Safety rule: VirusTotal is lookup-only. No POST to /urls or /files, ever."""
    responses.add(responses.POST, re.compile(r"https://www\.virustotal\.com/.*"), status=200)
    responses.add(responses.GET, re.compile(r"https://www\.virustotal\.com/.*"), json=_stats())
    vt = _vt()
    for ioc in (URL_IOC, IOC("domain", "a.com", "from", 5), IOC("sha256", HASH, "attachment", 0)):
        vt.lookup(ioc)
    assert {c.request.method for c in responses.calls} == {"GET"}
    with pytest.raises(ValueError, match="POST is not allowed"):
        vt.http.post(f"{VT}/urls", data={"url": URL_IOC.value})
    assert {c.request.method for c in responses.calls} == {"GET"}
    permissive = HttpClient("VT", auth_message="x")  # allows POST
    with pytest.raises(ValueError, match="GET-only"):
        VirusTotal(SecretStr(KEY), permissive)


def test_vt_default_client_is_get_only() -> None:
    assert VirusTotal(SecretStr(KEY)).http.allowed_methods == frozenset({"GET"})


# ------------------------------------------------------------------ URLhaus


def _uh() -> URLhaus:
    return URLhaus(SecretStr(KEY), HttpClient("URLhaus", auth_message="abuse.ch key rejected",
                                              sleep=Sleeps()))  # fmt: skip


def _form(call_index: int = 0) -> dict[str, list[str]]:
    body = responses.calls[call_index].request.body
    text = body.decode() if isinstance(body, bytes) else str(body)
    return parse_qs(text)


@responses.activate
def test_urlhaus_url_hit() -> None:
    responses.post(
        f"{UH}/url/",
        json={
            "query_status": "ok",
            "url_status": "online",
            "threat": "malware_download",
            "tags": ["emotet", "doc"],
            "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/",
            "payloads": [{"huge": "x" * 100}],
        },
    )
    r = _uh().lookup(URL_IOC)
    assert r.status == "malicious"
    assert r.detail == "online, malware_download, tags: emotet, doc"
    assert r.permalink == "https://urlhaus.abuse.ch/url/123/"
    assert "payloads" not in r.raw  # trimmed
    assert _form() == {"url": [URL_IOC.value]}
    assert responses.calls[0].request.headers["Auth-Key"] == KEY


@responses.activate
def test_urlhaus_host_and_payload_hits() -> None:
    responses.post(
        f"{UH}/host/",
        json={
            "query_status": "ok",
            "url_count": "3",
            "urls": [{"url_status": "online"}, {"url_status": "offline"}, "junk"],
            "urlhaus_reference": "https://urlhaus.abuse.ch/host/evil.example/",
        },
    )
    responses.post(
        f"{UH}/payload/", json={"query_status": "ok", "file_type": "exe", "signature": "Emotet"}
    )
    host = _uh().lookup(IOC("domain", "evil.example", "from", 5))
    assert host.detail == "3 URLs listed, 1 online" and _form(0) == {"host": ["evil.example"]}
    payload = _uh().lookup(IOC("sha256", HASH, "attachment", 0))
    assert payload.detail == "exe, Emotet"
    assert payload.permalink == f"https://urlhaus.abuse.ch/browse.php?search={HASH}"
    assert _form(1) == {"sha256_hash": [HASH]}


@responses.activate
def test_urlhaus_no_results_is_unknown() -> None:
    responses.post(f"{UH}/url/", json={"query_status": "no_results"})
    assert _uh().lookup(URL_IOC).status == "unknown"


@responses.activate
def test_urlhaus_invalid_is_error() -> None:
    responses.post(f"{UH}/url/", json={"query_status": "invalid_url"})
    with pytest.raises(ProviderError, match="invalid_url"):
        _uh().lookup(URL_IOC)
    responses.replace(responses.POST, f"{UH}/url/", json={})
    with pytest.raises(ProviderError, match="query_status missing"):
        _uh().lookup(URL_IOC)


@responses.activate
@pytest.mark.parametrize(
    ("status", "body"),
    [(401, {}), (403, {}), (200, {"query_status": "unknown_auth_key"})],
)
def test_urlhaus_auth_failure(status: int, body: dict[str, str]) -> None:
    responses.post(f"{UH}/url/", status=status, json=body)
    with pytest.raises(ProviderAuthError):
        _uh().lookup(URL_IOC)


# ------------------------------------------------------------------ MalwareBazaar


def _mb() -> MalwareBazaar:
    return MalwareBazaar(SecretStr(KEY), HttpClient("MalwareBazaar", auth_message="rejected",
                                                    sleep=Sleeps()))  # fmt: skip


@responses.activate
def test_malwarebazaar_hit() -> None:
    responses.post(
        MB,
        json={
            "query_status": "ok",
            "data": [{"signature": "AgentTesla", "file_type": "exe", "tags": ["rat"]}],
        },
    )
    r = _mb().lookup(IOC("sha256", HASH, "attachment", 0))
    assert r.status == "malicious" and r.detail == "AgentTesla (exe)"
    assert r.permalink == f"https://bazaar.abuse.ch/sample/{HASH}/"
    assert _form() == {"query": ["get_info"], "hash": [HASH]}


@responses.activate
def test_malwarebazaar_hit_without_ok_status_or_fields() -> None:
    responses.post(MB, json={"data": [{}]})
    assert _mb().lookup(IOC("sha256", HASH, "attachment", 0)).detail == (
        "unknown family (unknown type)"
    )


@responses.activate
@pytest.mark.parametrize(
    ("query_status", "outcome"),
    [
        ("hash_not_found", "unknown"),
        ("illegal_hash", ProviderError),
        ("no_api_key", ProviderAuthError),
        ("user_blacklisted", ProviderAuthError),
    ],
)
def test_malwarebazaar_statuses(query_status: str, outcome: object) -> None:
    responses.post(MB, json={"query_status": query_status})
    ioc = IOC("sha256", HASH, "attachment", 0)
    if outcome == "unknown":
        assert _mb().lookup(ioc).status == "unknown"
    else:
        with pytest.raises(outcome):  # type: ignore[call-overload]
            _mb().lookup(ioc)
