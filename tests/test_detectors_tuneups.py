"""Phase 3 Part A tune-ups: authenticated brands, ESP trackers, ambiguous brands, OLE scan."""

from __future__ import annotations

import pytest

from phishlens.detectors import load_context, run_all
from phishlens.detectors._domains import claims_brand, sender_trust
from phishlens.models import Finding, ParsedEmail
from phishlens.parser import attachments as att_mod
from phishlens.parser.attachments import build_attachment, macro_details
from tests.conftest import auth, make_email, url


def _run(email: ParsedEmail) -> list[Finding]:
    return run_all(email, load_context())


def _one(email: ParsedEmail, finding_id: str) -> Finding:
    found = [f for f in _run(email) if f.id == finding_id]
    assert len(found) == 1, found
    return found[0]


def _none(email: ParsedEmail, finding_id: str) -> None:
    assert finding_id not in [f.id for f in _run(email)]


def _paypal_mail(dmarc: str, link: str) -> ParsedEmail:
    return make_email(
        from_display="PayPal",
        from_addr="service@paypal.com",
        auth=auth(dmarc=dmarc, dmarc_domain="paypal.com", dkim_domain="paypal.com"),
        urls=[url(link)],
    )


# ------------------------------------------------------------------ 1. authenticated brand


def test_sender_trust() -> None:
    ctx = load_context()
    assert sender_trust(_paypal_mail("pass", "https://x.example.net"), ctx).brand_authenticated
    assert not sender_trust(_paypal_mail("fail", "https://x.example.net"), ctx).brand_authenticated
    plain = make_email()  # example.com: DMARC passes but it is not a brand
    assert not sender_trust(plain, ctx).brand_authenticated


def test_authenticated_brand_token_is_downgraded() -> None:
    f = _one(_paypal_mail("pass", "https://paypal-communications.com/x"), "URL_LOOKALIKE")
    assert (f.severity, f.score) == ("info", 0)
    assert f.evidence.endswith(
        "(sender is DMARC-authenticated paypal; likely brand marketing domain)"
    )


def test_unauthenticated_brand_token_stays_high() -> None:
    f = _one(_paypal_mail("fail", "https://paypal-communications.com/x"), "URL_LOOKALIKE")
    assert (f.severity, f.score) == ("high", 25)


def test_authenticated_sender_never_downgrades_homoglyphs_or_other_brands() -> None:
    homoglyph = _one(_paypal_mail("pass", "https://paypa1.com/login"), "URL_LOOKALIKE")
    assert homoglyph.severity == "high"
    other_brand = _one(
        _paypal_mail("pass", "https://netflix-billing.example.net/"), "URL_LOOKALIKE"
    )
    assert other_brand.severity == "high"


# ------------------------------------------------------------------ 2. ESP click trackers


def _newsletter(dmarc: str, display: str, href: str) -> ParsedEmail:
    return make_email(
        from_addr="news@contoso-outdoors.com",
        from_display="Contoso Outdoors",
        auth=auth(dmarc=dmarc, dmarc_domain="contoso-outdoors.com"),
        urls=[url(href, display=display)],
    )


def test_esp_tracker_mismatch_is_downgraded() -> None:
    email = _newsletter(
        "pass", "www.contoso-outdoors.com", "https://u44.ct.sendgrid.net/ls/click?u=1"
    )
    f = _one(email, "URL_TEXT_MISMATCH")
    assert (f.severity, f.score) == ("info", 0)
    assert f.evidence.endswith("via ESP click tracker sendgrid[.]net")


@pytest.mark.parametrize(
    ("dmarc", "display", "href"),
    [
        ("fail", "www.contoso-outdoors.com", "https://u44.ct.sendgrid.net/ls/click?u=1"),
        ("pass", "www.paypal.com", "https://u44.ct.sendgrid.net/ls/click?u=1"),  # not own domain
        ("pass", "www.contoso-outdoors.com", "https://login.evil.example.net/"),  # not a tracker
    ],
)
def test_esp_tracker_conditions(dmarc: str, display: str, href: str) -> None:
    f = _one(_newsletter(dmarc, display, href), "URL_TEXT_MISMATCH")
    assert (f.severity, f.score) == ("high", 20)


def test_benign_newsletter_fixture_still_clean(parsed) -> None:  # type: ignore[no-untyped-def]
    assert all(f.severity in ("low", "info") for f in _run(parsed("benign_newsletter.eml")))


# ------------------------------------------------------------------ 3. ambiguous brands


@pytest.mark.parametrize(
    ("display", "claims"),
    [
        ("Apple", True),
        ("Apple Support", True),
        ("APPLE ID", True),
        ("Apple Security Team", True),
        ("Big Apple Bakery", False),
        ("Apple Valley Farms", False),
        ("Chase Account Services", False),  # "services" is not a service word
    ],
)
def test_ambiguous_display_names(display: str, claims: bool) -> None:
    apple_or_chase = [b for b in load_context().brands if b.key in {"apple", "chase"}]
    assert any(claims_brand(display, b) for b in apple_or_chase) is claims


def test_ambiguous_displayname_spoof() -> None:
    email = make_email(from_display="Apple Support", from_addr="help@care.example.net")
    assert "not a apple domain" in _one(email, "HDR_DISPLAYNAME_SPOOF").evidence
    _none(make_email(from_display="Big Apple Bakery", from_addr="o@bakery.example.net"),
          "HDR_DISPLAYNAME_SPOOF")  # fmt: skip


def test_non_ambiguous_brand_matches_anywhere() -> None:
    email = make_email(from_display="Your PayPal receipt", from_addr="r@shop.example.net")
    assert _one(email, "HDR_DISPLAYNAME_SPOOF")


def test_ambiguous_freemail_needs_a_claim() -> None:
    _none(make_email(from_display="Big Apple Bakery", from_addr="bigapple@gmail.com"),
          "HDR_FREEMAIL_BRAND")  # fmt: skip
    assert _one(make_email(from_display="Apple ID", from_addr="x@gmail.com"), "HDR_FREEMAIL_BRAND")


@pytest.mark.parametrize(
    ("host", "fires"),
    [
        ("apple-id-verify.example.net", True),
        ("secure-chase.example.net", True),
        ("app1e.com", True),  # homoglyph: always fires
        ("apple-pie-recipes.example.org", False),
        ("chase-the-sunset.example.org", False),
        ("phase-one.example.org", False),  # distance 1 to "chase" but no phishing token
        ("visa-application.example.org", False),
        ("paypal-recipes.com", True),  # paypal is not ambiguous
        ("paypal.campus-news.example.org", False),  # brand only in a subdomain, no lure token
        ("paypal.login-check.example.org", True),  # brand in a subdomain + phishing token
        ("outlook.4team.example.org", False),
    ],
)
def test_ambiguous_brand_lookalikes(host: str, fires: bool) -> None:
    email = make_email(urls=[url(f"https://{host}/")])
    assert ("URL_LOOKALIKE" in [f.id for f in _run(email)]) is fires


# ------------------------------------------------------------------ 4. OLE string scan


OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 504


@pytest.mark.parametrize(
    "marker", ["_VBA_PROJECT".encode("utf-16-le"), b"_VBA_PROJECT", b"Attribute VB_Name = 1"]
)
def test_ole_string_scan_finds_macros(monkeypatch: pytest.MonkeyPatch, marker: bytes) -> None:
    monkeypatch.setattr(att_mod, "_load_vba_parser", lambda: None)
    data = OLE + b"\x00" * 64 + marker + b"\x00" * 64
    assert macro_details("invoice.doc", data) == {"macro_source": "ole_string_scan"}
    att = build_attachment("invoice.doc", "application/msword", data)
    assert "macro" in att.flags
    f = _one(make_email(attachments=[att]), "ATT_MACRO")
    assert f.evidence == "invoice.doc appears to contain VBA macros (OLE string scan, heuristic)"


def test_ole_without_vba_markers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(att_mod, "_load_vba_parser", lambda: None)
    assert macro_details("plain.doc", OLE + b"WordDocument") == {}
    # the marker alone, without the OLE signature, is not enough
    assert macro_details("notes.txt", b"_VBA_PROJECT") == {}
