"""Phase 4 §0 follow-ups: per-type VT thresholds, attachment names on hashes, TTLs and
--refresh, abused hosting."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import responses
from pydantic import SecretStr

from phishlens.config import Settings
from phishlens.detectors import load_context, run_all
from phishlens.detectors._domains import abused_hosting
from phishlens.detectors.intel_checks import intel_findings
from phishlens.intel import IntelCache, enrich
from phishlens.intel.http import HttpClient
from phishlens.intel.iocs import defang_ioc, origin_label, safe_filename, select_iocs
from phishlens.intel.virustotal import VirusTotal
from phishlens.models import IOC, IntelResult
from tests.conftest import FakeClock, attachment, auth, make_email, url

VT_ANY = re.compile(r"https://www\.virustotal\.com/api/v3/.*")


def _body(stats: dict[str, int]) -> dict[str, object]:
    return {"data": {"id": "x", "attributes": {"last_analysis_stats": stats}}}


def _vt(clock: FakeClock) -> VirusTotal:
    http = HttpClient("VT", auth_message="x", allowed_methods=frozenset({"GET"}), sleep=clock.sleep)
    return VirusTotal(SecretStr("k"), http)


# ------------------------------------------------------------------ Q1: below-threshold noise


def test_example_net_single_engine_is_info_noise() -> None:
    """Regression: one engine flagged the reserved domain example.net in the live smoke test."""
    result = IntelResult("virustotal", IOC("domain", "example.net", "from", 5), "clean",
                         malicious=1, total=92)  # fmt: skip
    (f,) = intel_findings([result])
    assert (f.id, f.severity, f.score) == ("INTEL_VT_SUSPICIOUS", "info", 0)
    assert f.evidence == (
        "VirusTotal: 1/92 engines flag example[.]net (below threshold for domain; likely noise) "
        "(origin: from)"
    )


def test_clean_with_zero_engines_has_no_finding() -> None:
    assert intel_findings([IntelResult("virustotal", IOC("domain", "a.example", "from", 5),
                                       "clean", total=92)]) == []  # fmt: skip


@responses.activate
def test_live_shape_example_net_end_to_end(tmp_path: Path, clock: FakeClock) -> None:
    stats = {"malicious": 1, "suspicious": 0, "harmless": 60, "undetected": 31}
    responses.add(responses.GET, VT_ANY, json=_body(stats))
    vt = _vt(clock)
    email = make_email(from_addr="a@example.net")
    cache = IntelCache(tmp_path / "i.db", clock=clock)
    settings = Settings(cache_dir=tmp_path)
    results = enrich(email, [], settings, [vt], cache, clock=clock, sleep=clock.sleep)
    assert [r.status for r in results] == ["clean"]
    assert intel_findings(results)[0].severity == "info"


# ------------------------------------------------------------------ Q2: file names on hashes


def test_attachment_hash_shows_file_name() -> None:
    h = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    ioc = IOC("sha256", h, "attachment:invoice.pdf.exe", 0)
    assert defang_ioc(ioc) == "invoice.pdf.exe (sha256 275a021b…fd0f)"
    assert origin_label(ioc) == "attachment"
    (f,) = intel_findings([IntelResult("virustotal", ioc, "malicious", malicious=50, total=70)])
    assert f.evidence == (
        "VirusTotal: 50/70 engines flag invoice.pdf.exe (sha256 275a021b…fd0f) (origin: attachment)"
    )


def test_attachment_file_names_are_not_defanged_but_made_printable() -> None:
    assert safe_filename("statement.zip") == "statement.zip"  # not statement[.]zip
    assert safe_filename("a\nb\x00c.exe") == "a?b?c.exe"
    email = make_email(attachments=[attachment("report.zip")])
    (ioc,) = [i for i in select_iocs(email, [], load_context()).lookups if i.type == "sha256"]
    assert ioc.origin == "attachment:report.zip"


# ------------------------------------------------------------------ Q4: TTLs and --refresh


def test_ttls_are_configurable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PHISHLENS_TTL_UNKNOWN", "60")
    s = Settings(cache_dir=tmp_path)
    assert s.intel_ttls() == {"malicious": 86400, "suspicious": 86400, "clean": 21600,
                              "unknown": 60}  # fmt: skip
    assert Settings(cache_dir=tmp_path, ttl_unknown=3600).ttl_unknown == 3600  # type: ignore[call-arg]


def test_unknown_expires_after_one_hour_by_default(clock: FakeClock) -> None:
    cache = IntelCache(":memory:", clock=clock)
    ioc = IOC("url", "https://fresh.example.net/", "html_href", 4)
    cache.put(IntelResult("virustotal", ioc, "unknown"))
    clock.advance(3599)
    assert cache.get("virustotal", ioc) is not None
    clock.advance(1)
    assert cache.get("virustotal", ioc) is None


@responses.activate
def test_refresh_bypasses_cache_reads_but_writes(tmp_path: Path, clock: FakeClock) -> None:
    stats = {"malicious": 0, "suspicious": 0, "harmless": 90}
    responses.add(responses.GET, VT_ANY, json=_body(stats))
    vt = _vt(clock)
    email = make_email(from_addr=None, urls=[url("https://a.example.net/")])
    cache = IntelCache(tmp_path / "i.db", clock=clock)

    def run(refresh: bool) -> list[IntelResult]:
        return enrich(email, [], Settings(cache_dir=tmp_path), [vt], cache, clock=clock,
                      sleep=clock.sleep, refresh=refresh)  # fmt: skip

    assert not run(False)[0].cached
    assert run(False)[0].cached and len(responses.calls) == 1
    fresh = run(True)
    assert not fresh[0].cached and len(responses.calls) == 2  # read bypassed
    assert run(False)[0].cached  # ...but the fresh result was written


# ------------------------------------------------------------------ abused hosting


@pytest.mark.parametrize(
    ("link", "service"),
    [
        ("https://docs.google.com/forms/d/e/1FAIp/viewform", "Google Forms"),
        ("https://forms.gle/abc123", "Google Forms"),
        ("https://login-verify.web.app/", "Firebase Hosting"),
        ("https://x.pages.dev/o365", "Cloudflare Pages"),
        ("https://contoso.sharepoint.com/:b:/s/x", "SharePoint / OneDrive"),
        ("https://www.dropbox.com/s/abc/invoice.zip", "Dropbox shared link"),
        ("https://bafy.ipfs.dweb.link/", "IPFS gateway"),
    ],
)
def test_abused_hosting_matches(link: str, service: str) -> None:
    match = abused_hosting(link, load_context())
    assert match is not None and match[1] == service


@pytest.mark.parametrize(
    "link",
    [
        "https://docs.google.com/spreadsheets/d/1x",  # path not listed
        "https://www.google.com/search?q=x",
        "https://web.app/",  # the bare suffix itself
        "https://notweb.app.example.net/",
        "https://example.com/forms",
    ],
)
def test_abused_hosting_non_matches(link: str) -> None:
    assert abused_hosting(link, load_context()) is None


def _ids(email) -> list[str]:  # type: ignore[no-untyped-def]
    return [f.id for f in run_all(email, load_context())]


def test_abused_hosting_finding_evidence_names_service() -> None:
    email = make_email(urls=[url("https://login-verify.web.app/m365", "html_form")])
    f = next(f for f in run_all(email, load_context()) if f.id == "URL_ABUSED_HOSTING")
    assert (
        f.evidence
        == "hxxps://login-verify[.]web[.]app/m365 (form action) is hosted on Firebase Hosting"
    )
    assert (f.severity, f.score, f.attack_id) == ("low", 5, "T1566.002")


def test_abused_hosting_in_html_attachment_form() -> None:
    att = attachment("login.html", ["html_credential_form"],
                     {"form_action": "https://x.workers.dev/collect"})  # fmt: skip
    assert "URL_ABUSED_HOSTING" in _ids(make_email(attachments=[att]))


def test_platform_own_authenticated_mail_is_not_abused_hosting() -> None:
    google = make_email(from_addr="forms-receipts-noreply@google.com",
                        auth=auth(dmarc="pass", dmarc_domain="google.com"),
                        urls=[url("https://docs.google.com/forms/d/e/x/viewform")])  # fmt: skip
    assert "URL_ABUSED_HOSTING" not in _ids(google)
    spoofed = make_email(from_addr="forms-receipts-noreply@google.com", auth=auth(dmarc="fail"),
                         urls=[url("https://docs.google.com/forms/d/e/x/viewform")])  # fmt: skip
    assert "URL_ABUSED_HOSTING" in _ids(spoofed)


def test_sharepoint_own_tenant_vs_other_tenant() -> None:
    sender = {"from_addr": "it@contoso.com", "auth": auth(dmarc="pass", dmarc_domain="contoso.com")}
    own = make_email(urls=[url("https://contoso.sharepoint.com/:x:/s/hr/doc")], **sender)
    own_my = make_email(urls=[url("https://contoso-my.sharepoint.com/personal/x")], **sender)
    other = make_email(urls=[url("https://fabrikam.sharepoint.com/:x:/s/hr/doc")], **sender)
    assert "URL_ABUSED_HOSTING" not in _ids(own) and "URL_ABUSED_HOSTING" not in _ids(own_my)
    assert "URL_ABUSED_HOSTING" in _ids(other)


def test_abused_hosting_overrides_intel_allowlist() -> None:
    email = make_email(
        from_addr=None,
        urls=[url("https://docs.google.com/forms/d/e/x/viewform"),
              url("https://www.google.com/search?q=x")],
    )  # fmt: skip
    selection = select_iocs(email, [], load_context())
    assert [i.value for i in selection.lookups] == ["https://docs.google.com/forms/d/e/x/viewform"]
    assert [i.value for i in selection.allowlisted] == ["https://www.google.com/search?q=x"]
