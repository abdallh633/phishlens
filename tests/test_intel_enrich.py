"""Enrichment pipeline: cache-first, rate limits, wait budget, offline, keys never leak."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path

import pytest
import responses
from pydantic import SecretStr
from typer.testing import CliRunner

from phishlens.cli import app
from phishlens.config import Settings
from phishlens.intel import NO_KEYS_NOTE, OFFLINE_NOTE, IntelCache, build_providers, enrich
from phishlens.intel.http import HttpClient
from phishlens.intel.urlhaus import URLhaus
from phishlens.intel.virustotal import VirusTotal, url_id
from phishlens.models import IOC, IntelResult, ParsedEmail
from tests.conftest import FakeClock, make_email, url

VT_KEY = "VT-SECRET-KEY-must-never-leak"
AB_KEY = "ABUSE-SECRET-KEY-must-never-leak"
VT_ANY = re.compile(r"https://www\.virustotal\.com/api/v3/.*")
UH_ANY = re.compile(r"https://urlhaus-api\.abuse\.ch/v1/.*")
runner = CliRunner(env={"COLUMNS": "200"})


def _settings(tmp_path: Path, **kw: object) -> Settings:
    return Settings(cache_dir=tmp_path, vt_api_key=SecretStr(VT_KEY), **kw)  # type: ignore[arg-type]


def _vt(clock: FakeClock) -> VirusTotal:
    http = HttpClient(
        "VirusTotal",
        auth_message="VirusTotal key rejected, check VT_API_KEY in .env",
        allowed_methods=frozenset({"GET"}),
        sleep=clock.sleep,
    )
    return VirusTotal(SecretStr(VT_KEY), http)


def _uh(clock: FakeClock) -> URLhaus:
    return URLhaus(SecretStr(AB_KEY), HttpClient("URLhaus", auth_message="abuse.ch key rejected, "
                   "check URLHAUS_AUTH_KEY in .env", sleep=clock.sleep))  # fmt: skip


def _stats(malicious: int) -> dict[str, object]:
    stats = {"malicious": malicious, "suspicious": 0, "harmless": 60, "undetected": 30}
    return {"data": {"id": "x", "attributes": {"last_analysis_stats": stats}}}


def _urls_email(n: int) -> ParsedEmail:
    return make_email(
        from_addr="a@intel-test.example.net",
        urls=[url(f"https://site{i}.example.net/") for i in range(n)],
    )


def _run(email: ParsedEmail, tmp_path: Path, clock: FakeClock, providers: list, **kw: object):
    cache = IntelCache(tmp_path / "intel.db", clock=clock)
    try:
        return enrich(email, [], _settings(tmp_path), providers, cache, clock=clock,
                      sleep=clock.sleep, **kw)  # type: ignore[arg-type]  # fmt: skip
    finally:
        cache.close()


# ------------------------------------------------------------------ offline / no keys


@responses.activate
def test_offline_makes_zero_calls(tmp_path: Path) -> None:
    notes: list[str] = []
    assert enrich(_urls_email(3), [], _settings(tmp_path), offline=True, notes=notes) == []
    assert notes == [OFFLINE_NOTE] and len(responses.calls) == 0
    assert enrich(_urls_email(3), [], _settings(tmp_path, offline=True), notes=notes) == []
    assert len(responses.calls) == 0


@responses.activate
def test_missing_keys_makes_zero_calls(tmp_path: Path) -> None:
    notes: list[str] = []
    assert enrich(_urls_email(3), [], Settings(cache_dir=tmp_path), notes=notes) == []
    assert notes == [NO_KEYS_NOTE] and len(responses.calls) == 0


def test_build_providers_respects_keys_and_flags(tmp_path: Path) -> None:
    both = Settings(cache_dir=tmp_path, vt_api_key="v", urlhaus_auth_key="u")  # type: ignore[arg-type]
    assert [p.name for p in build_providers(both)] == ["virustotal", "urlhaus", "malwarebazaar"]
    assert [p.name for p in build_providers(both, use_vt=False, use_malwarebazaar=False)] == [
        "urlhaus"
    ]
    assert build_providers(Settings(cache_dir=tmp_path)) == []


# ------------------------------------------------------------------ cache-first


@responses.activate
def test_cache_hit_skips_http(tmp_path: Path, clock: FakeClock) -> None:
    responses.add(responses.GET, VT_ANY, json=_stats(5))
    email = _urls_email(1)
    first = _run(email, tmp_path, clock, [_vt(clock)])
    assert [(r.status, r.cached) for r in first if r.provider == "virustotal"] == [
        ("malicious", False),
        ("malicious", False),  # the URL and the From domain
    ]
    calls = len(responses.calls)
    second = _run(email, tmp_path, clock, [_vt(clock)])
    assert len(responses.calls) == calls  # no new HTTP
    assert all(r.cached for r in second if r.provider == "virustotal")


@responses.activate
def test_errors_are_not_cached(tmp_path: Path, clock: FakeClock) -> None:
    responses.add(responses.GET, VT_ANY, status=500)
    email = make_email(from_addr=None, urls=[url("https://a.example.net/")])
    results = _run(email, tmp_path, clock, [_vt(clock)])
    assert [r.status for r in results] == ["error"]
    _run(email, tmp_path, clock, [_vt(clock)])
    assert len(responses.calls) == 6  # 3 attempts per run, nothing served from cache


# ------------------------------------------------------------------ rate limits / budget


@responses.activate
def test_wait_cap_skips_lowest_priority_iocs(tmp_path: Path, clock: FakeClock) -> None:
    responses.add(responses.GET, VT_ANY, json=_stats(0))
    email = make_email(from_addr=None, urls=[url(f"https://s{i}.example.net/") for i in range(6)])
    results = _run(email, tmp_path, clock, [_vt(clock)], intel_wait=20)
    statuses = [(r.ioc.value, r.status, r.detail) for r in results]
    # 4 tokens up front, the 5th waits 15 s, the 6th would need 15 s more (> 20 s budget)
    assert [s[1] for s in statuses] == ["clean"] * 5 + ["skipped"]
    assert statuses[-1] == ("https://s5.example.net/", "skipped", "rate limit budget")
    assert clock.sleeps == [pytest.approx(15.0)]


@responses.activate
def test_daily_budget_exhausted(tmp_path: Path, clock: FakeClock) -> None:
    cache = IntelCache(tmp_path / "intel.db", clock=clock)
    cache.add_budget("virustotal", 500)
    cache.close()
    results = _run(_urls_email(1), tmp_path, clock, [_vt(clock)])
    assert {r.detail for r in results} == {"daily budget exhausted"}
    assert len(responses.calls) == 0


@responses.activate
def test_daily_budget_counts_real_lookups_only(tmp_path: Path, clock: FakeClock) -> None:
    responses.add(responses.GET, VT_ANY, json=_stats(0))
    _run(_urls_email(1), tmp_path, clock, [_vt(clock)])
    _run(_urls_email(1), tmp_path, clock, [_vt(clock)])  # all cached
    cache = IntelCache(tmp_path / "intel.db", clock=clock)
    assert cache.budget_used("virustotal") == 2
    cache.close()


@responses.activate
def test_max_lookups(tmp_path: Path, clock: FakeClock) -> None:
    responses.add(responses.GET, VT_ANY, json=_stats(0))
    results = _run(_urls_email(4), tmp_path, clock, [_vt(clock)], max_lookups=2)
    skipped = [r for r in results if r.status == "skipped"]
    assert len(skipped) == 3 and {r.detail for r in skipped} == {"max lookups (2) reached"}
    assert len(responses.calls) == 2


@responses.activate
def test_429_marks_ioc_skipped(tmp_path: Path, clock: FakeClock) -> None:
    responses.add(responses.GET, VT_ANY, status=429)
    email = make_email(from_addr=None, urls=[url("https://a.example.net/")])
    assert [(r.status, r.detail) for r in _run(email, tmp_path, clock, [_vt(clock)])] == [
        ("skipped", "rate limited")
    ]


# ------------------------------------------------------------------ provider failures


@responses.activate
def test_401_disables_provider_with_one_message(tmp_path: Path, clock: FakeClock) -> None:
    responses.add(responses.GET, VT_ANY, status=401)
    responses.add(responses.POST, UH_ANY, json={"query_status": "no_results"})
    notes: list[str] = []
    results = _run(_urls_email(3), tmp_path, clock, [_vt(clock), _uh(clock)], notes=notes)
    vt = [r for r in results if r.provider == "virustotal"]
    assert vt[0].status == "error" and "check VT_API_KEY" in vt[0].detail
    assert {r.detail for r in vt[1:]} == {"provider disabled (key rejected)"}
    assert notes == ["VirusTotal key rejected, check VT_API_KEY in .env"]
    vt_calls = [c for c in responses.calls if "virustotal" in c.request.url]
    assert len(vt_calls) == 1  # disabled after the first 401
    assert all(r.status == "unknown" for r in results if r.provider == "urlhaus")


def test_provider_crash_becomes_error(tmp_path: Path, clock: FakeClock) -> None:
    class Broken:
        name = "broken"
        supports = frozenset({"url"})
        per_minute = 60.0
        daily_limit = None

        def lookup(self, ioc: IOC) -> IntelResult:
            raise KeyError("bug")

    email = make_email(from_addr=None, urls=[url("https://a.example.net/")])
    assert [(r.status, r.detail) for r in _run(email, tmp_path, clock, [Broken()])] == [
        ("error", "KeyError")
    ]


@responses.activate
def test_progress_callback(tmp_path: Path, clock: FakeClock) -> None:
    responses.add(responses.GET, VT_ANY, json=_stats(0))
    seen: list[tuple[int, int]] = []
    _run(_urls_email(2), tmp_path, clock, [_vt(clock)],
         progress=lambda done, total, label: seen.append((done, total)))  # fmt: skip
    assert seen == [(0, 3), (1, 3), (2, 3), (3, 3)]


# ------------------------------------------------------------------ key leak


@responses.activate
def test_keys_never_leak(
    tmp_path: Path, clock: FakeClock, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    responses.add(responses.GET, VT_ANY, status=401)
    responses.add(responses.POST, re.compile(r"https://urlhaus-api\.abuse\.ch/v1/url/"), status=500)
    responses.add(responses.POST, re.compile(r"https://urlhaus-api\.abuse\.ch/v1/host/"),
                  body="not json")  # fmt: skip
    notes: list[str] = []
    results = _run(_urls_email(2), tmp_path, clock, [_vt(clock), _uh(clock)], notes=notes)
    blob = json.dumps([r.detail for r in results] + notes) + caplog.text
    blob += repr(results) + repr(_vt(clock).__dict__) + repr(_settings(tmp_path))
    for key in (VT_KEY, AB_KEY):
        assert key not in blob
    assert any(r.status == "error" for r in results)  # failures did happen


# ------------------------------------------------------------------ end to end (CLI)


def _mock_world() -> None:
    lure = "https://secure-login.paypa1-account.com/verify?id=8842&s=1"

    def vt(request):  # type: ignore[no-untyped-def]
        if request.url.endswith(f"/urls/{url_id(lure)}"):
            return (200, {}, json.dumps(_stats(7)))
        return (404, {}, json.dumps({"error": {"code": "NotFoundError"}}))

    responses.add_callback(responses.GET, VT_ANY, callback=vt)
    responses.add(responses.POST, UH_ANY, json={"query_status": "no_results"})
    responses.add(responses.POST, "https://mb-api.abuse.ch/api/v1/",
                  json={"query_status": "hash_not_found"})  # fmt: skip


@responses.activate
def test_analyze_json_end_to_end(fixture_path, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("VT_API_KEY", VT_KEY)
    monkeypatch.setenv("URLHAUS_AUTH_KEY", AB_KEY)
    _mock_world()
    result = runner.invoke(app, ["analyze", "--json", "--intel-wait", "0",
                                 str(fixture_path("html_mismatch.eml"))])  # fmt: skip
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    intel_findings = [f for f in data["findings"] if f["id"].startswith("INTEL_")]
    assert [f["id"] for f in intel_findings] == ["INTEL_VT_MALICIOUS"]
    assert intel_findings[0]["evidence"] == (
        "VirusTotal: 7/97 engines flag "
        "hxxps://secure-login[.]paypa1-account[.]com/verify?id=8842&s=1 (origin: html_href)"
    )
    assert data["findings"][0]["severity"] == "critical"  # sorted first
    vt_hit = next(r for r in data["intel"] if r["status"] == "malicious")
    assert vt_hit["permalink"] == "https://www.virustotal.com/gui/url/x"  # JSON only
    assert {c.request.method for c in responses.calls if "virustotal" in c.request.url} == {"GET"}
    assert VT_KEY not in result.output and AB_KEY not in result.output


@responses.activate
def test_analyze_table_end_to_end(fixture_path, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("VT_API_KEY", VT_KEY)
    monkeypatch.setenv("URLHAUS_AUTH_KEY", AB_KEY)
    _mock_world()
    out = runner.invoke(app, ["analyze", "--no-malwarebazaar", "--intel-wait", "0",
                              str(fixture_path("html_mismatch.eml"))]).output  # fmt: skip
    assert "Threat intel" in out and "INTEL_VT_MALICIOUS" in out
    assert "secure-login[.]paypa1-account[.]com" in out and "malicious" in out
    assert "virustotal.com/gui" not in out  # permalinks stay in JSON
    assert VT_KEY not in out


@responses.activate
def test_analyze_offline_flag_and_no_keys(fixture_path, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    out = runner.invoke(app, ["analyze", str(fixture_path("html_mismatch.eml"))]).output
    assert NO_KEYS_NOTE in out
    monkeypatch.setenv("VT_API_KEY", VT_KEY)
    out = runner.invoke(app, ["analyze", "--offline", str(fixture_path("html_mismatch.eml"))])
    assert out.exit_code == 0 and OFFLINE_NOTE in out.output
    assert len(responses.calls) == 0


@responses.activate
def test_analyze_eicar_end_to_end(fixture_path, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("VT_API_KEY", VT_KEY)
    eicar = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    responses.get(f"https://www.virustotal.com/api/v3/files/{eicar}", json=_stats(60))
    responses.add(responses.GET, VT_ANY, status=404, json={})
    result = runner.invoke(app, ["analyze", "--json", str(fixture_path("eicar_attachment.eml"))])
    data = json.loads(result.output)
    hit = next(f for f in data["findings"] if f["id"] == "INTEL_VT_MALICIOUS")
    assert hit["evidence"] == (
        "VirusTotal: 60/150 engines flag eicar.com.txt (sha256 275a021b…fd0f) (origin: attachment)"
    )
    ioc = next(r["ioc"] for r in data["intel"] if r["ioc"]["type"] == "sha256")
    assert ioc == {"type": "sha256", "value": eicar, "origin": "attachment:eicar.com.txt",
                   "priority": 0}  # fmt: skip


def test_cache_commands(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PHISHLENS_CACHE_DIR", str(tmp_path))
    out = runner.invoke(app, ["cache", "stats"]).output
    assert "(empty)" in out and "0/500 used today" in out
    cache = IntelCache(tmp_path / "intel.db")
    cache.put(IntelResult("virustotal", IOC("domain", "a.example", "from", 5), "clean"))
    cache.add_budget("virustotal", 3)
    cache.close()
    out = runner.invoke(app, ["cache", "stats"]).output
    assert "virustotal" in out and "3/500 used today" in out
    assert "Removed 1 cached intel result(s)." in runner.invoke(app, ["cache", "clear"]).output
