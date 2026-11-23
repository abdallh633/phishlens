from __future__ import annotations

import pytest

from phishlens.detectors import ALL_DETECTORS, FINDING_DEFS, load_context, run_all
from phishlens.detectors._domains import (
    brand_for_domain,
    brands_named_in,
    decode_punycode,
    org_of,
    same_org,
    skeleton,
)
from phishlens.detectors.base import Brand, DetectorContext, parse_list
from phishlens.detectors.findings import (
    SEVERITY_ORDER,
    FindingCollector,
    make_finding,
    sort_findings,
)
from phishlens.detectors.lookalike import LookalikeChecks, damerau_levenshtein
from phishlens.models import Finding, ParsedEmail
from tests.conftest import make_email, url

# ------------------------------------------------------------------ registry / run_all


class _Boom:
    id_prefix = "BOOM"

    def run(self, email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
        raise ValueError("bad host evil.example.com")


class _One:
    id_prefix = "AUTH"

    def run(self, email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
        return [make_finding("AUTH_MISSING", "none")]


def test_registry_is_explicit_and_complete() -> None:
    names = {type(d).__name__ for d in ALL_DETECTORS}
    assert names == {
        "AuthChecks",
        "HeaderChecks",
        "ReceivedChecks",
        "UrlChecks",
        "LookalikeChecks",
        "AttachmentChecks",
        "ContentChecks",
    }
    assert all(d.id_prefix for d in ALL_DETECTORS)


def test_failing_detector_does_not_kill_the_run(caplog: pytest.LogCaptureFixture) -> None:
    findings = run_all(make_email(), DetectorContext(), detectors=[_Boom(), _One()])
    ids = [f.id for f in findings]
    assert ids == ["AUTH_MISSING", "DETECTOR_ERROR"]  # sorted: medium before info
    error = findings[1]
    assert error.severity == "info" and error.score == 0
    assert "_Boom failed: ValueError" in error.evidence
    assert "evil[.]example[.]com" in error.evidence  # exception text is defanged
    assert "detector _Boom failed" in caplog.text


def test_clean_run_has_no_detector_error() -> None:
    assert "DETECTOR_ERROR" not in [f.id for f in run_all(make_email())]


# ------------------------------------------------------------------ findings table


def test_finding_table_is_consistent() -> None:
    for d in FINDING_DEFS.values():
        assert d.severity in SEVERITY_ORDER
        assert d.category in {"auth", "header", "url", "attachment", "content", "intel", "meta"}
        assert d.logic and d.fp_note and d.example
        assert d.points >= 0
    assert FINDING_DEFS["URL_DATA_URI_HTML"].attack_id == "T1027.006"
    assert FINDING_DEFS["ATT_HTML_CREDENTIAL_FORM"].points == 20
    assert FINDING_DEFS["ATT_DOUBLE_EXT"].severity == "critical"


def test_make_finding_overrides_and_sort() -> None:
    f = make_finding("URL_QR_CODE", "x", severity="info", score=0)
    assert (f.severity, f.score, f.attack_id) == ("info", 0, "T1566.002")
    ordered = sort_findings(
        [make_finding("CNT_URGENCY", "a"), make_finding("ATT_DOUBLE_EXT", "b"), f]
    )
    assert [x.severity for x in ordered] == ["critical", "low", "info"]


def test_collector_dedupes_per_ioc() -> None:
    c = FindingCollector()
    c.add("URL_IP_HOST", "http://1.2.3.4", "a")
    c.add("URL_IP_HOST", "http://1.2.3.4", "a again")
    c.add("URL_IP_HOST", "http://5.6.7.8", "b")
    assert [f.evidence for f in c.findings] == ["a", "b"]


# ------------------------------------------------------------------ reference data


def test_bundled_context_loads() -> None:
    ctx = load_context()
    keys = {b.key for b in ctx.brands}
    assert len(ctx.brands) >= 40
    assert {"paypal", "microsoft", "cib", "aramex"} <= keys
    assert {"gmail.com", "proton.me"} <= ctx.freemail
    assert {"bit.ly", "t.co"} <= ctx.shorteners
    assert {"zip", "xyz", "tk"} <= ctx.suspicious_tlds
    assert "كلمة المرور" in ctx.keywords["credential"]
    assert "تم تعليق حسابك" in ctx.keywords["urgency"]
    assert ctx.confusables["а"] == "a" and ctx.confusable_sequences["rn"] == "m"
    assert load_context() is ctx  # cached


def test_parse_list_ignores_comments() -> None:
    assert parse_list("# c\nA.com  # trailing\n\n.b.org\n") == frozenset({"a.com", "b.org"})


def test_custom_context_injection() -> None:
    ctx = DetectorContext(
        brands=(Brand("contoso", ("contoso",), frozenset({"contoso.com"})),),
        confusables={"0": "o"},
    )
    email = make_email(urls=[url("https://c0nt0so.example.net/login")])
    findings = LookalikeChecks().run(email, ctx)
    assert [f.id for f in findings] == ["URL_LOOKALIKE"]
    assert "contoso[.]com" in findings[0].evidence


# ------------------------------------------------------------------ domain helpers


def test_same_org_and_org_of() -> None:
    assert same_org("mail.paypal.com", "paypal.com")
    assert same_org("Bob <bob@Mail.Example.co.uk>", "example.co.uk")
    assert not same_org("paypal.com", "paypa1.com")
    assert not same_org(None, "paypal.com")
    assert org_of("<>") is None


def test_skeleton_maps_homoglyphs_and_punycode() -> None:
    ctx = load_context()
    assert skeleton("раураl", ctx) == "paypal"  # Cyrillic
    assert skeleton("PAYPA1", ctx) == "paypal"  # digit look-alike
    assert skeleton("rnicrosoft", ctx) == "microsoft"  # rn -> m
    assert skeleton("xn--80ak6aa92e", ctx) == "apple"  # punycode of Cyrillic "аррӏе"
    assert decode_punycode("xn--invalid-!!") == "xn--invalid-!!"


def test_brand_lookup() -> None:
    ctx = load_context()
    assert brand_for_domain("www.paypal.com", ctx) == "paypal"
    assert brand_for_domain("login.microsoftonline.com", ctx) == "microsoft"
    assert brand_for_domain("paypa1.com", ctx) is None
    assert brand_for_domain(None, ctx) is None
    assert [b.key for b in brands_named_in("Microsoft 365 Team", ctx)] == ["microsoft"]
    assert brands_named_in("Upstairs Cafe", ctx) == []  # "ups" only as a whole word
    assert brands_named_in(None, ctx) == []


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("paypal", "paypal", 0),
        ("paypal", "paypa", 1),
        ("paypal", "payapl", 1),  # adjacent transposition
        ("paypal", "pyapal", 1),
        ("micorsoft", "microsoft", 1),
        ("amazon", "amaz0n", 1),
        ("", "abc", 3),
        ("kitten", "sitting", 3),
    ],
)
def test_damerau_levenshtein(a: str, b: str, expected: int) -> None:
    assert damerau_levenshtein(a, b) == expected
