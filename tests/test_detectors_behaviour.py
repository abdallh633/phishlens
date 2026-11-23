"""Detector edge cases and evidence wording (beyond the positive/negative table)."""

from __future__ import annotations

import pytest

from phishlens.detectors import load_context, run_all
from phishlens.detectors.lookalike import match_host
from phishlens.models import Finding, ParsedEmail
from phishlens.parser.urls import make_extracted_url
from tests.conftest import attachment, auth, hops, make_email, url


def _run(email: ParsedEmail) -> list[Finding]:
    return run_all(email, load_context())


def _by_id(findings: list[Finding], finding_id: str) -> list[Finding]:
    return [f for f in findings if f.id == finding_id]


# ------------------------------------------------------------------ auth


def test_auth_evidence_is_defanged() -> None:
    f = _by_id(_run(make_email(auth=auth(dmarc="fail", dmarc_domain="evil.example.net"))),
               "AUTH_DMARC_FAIL")[0]  # fmt: skip
    assert f.evidence == "dmarc=fail for header.from evil[.]example[.]net"


def test_auth_failure_without_domain() -> None:
    findings = _run(make_email(auth=auth(spf="fail", spf_domain=None)))
    assert _by_id(findings, "AUTH_SPF_FAIL")[0].evidence == "spf=fail"


def test_dkim_misalignment_needs_a_from_domain() -> None:
    email = make_email(from_addr=None, auth=auth(dkim_domain="sendgrid.net"))
    assert not _by_id(_run(email), "AUTH_DKIM_DOMAIN_MISALIGNED")


# ------------------------------------------------------------------ headers


def test_displayname_with_foreign_address() -> None:
    email = make_email(from_display="support@paypal.com", from_addr="x@mailer.example.net")
    f = _by_id(_run(email), "HDR_DISPLAYNAME_SPOOF")
    assert len(f) == 1  # case (a) reported once even though "paypal" also matches
    assert "support@paypal[.]com" in f[0].evidence


def test_displayname_with_own_domain_is_fine() -> None:
    email = make_email(from_display="news.example.com", from_addr="news@example.com")
    assert not _by_id(_run(email), "HDR_DISPLAYNAME_SPOOF")


def test_freemail_brand_and_spoof_both_fire() -> None:
    ids = [f.id for f in _run(make_email(from_display="PayPal", from_addr="pp@outlook.com"))]
    assert "HDR_FREEMAIL_BRAND" in ids and "HDR_DISPLAYNAME_SPOOF" in ids


def test_brand_freemail_owned_by_brand_is_not_spoof() -> None:
    # outlook.com is both freemail and a Microsoft domain: freemail fires, spoof does not.
    ids = [f.id for f in _run(make_email(from_display="Outlook", from_addr="x@outlook.com"))]
    assert "HDR_FREEMAIL_BRAND" in ids and "HDR_DISPLAYNAME_SPOOF" not in ids


def test_header_checks_skip_without_from() -> None:
    email = make_email(from_addr=None, reply_to="a@other.example.org")
    assert not _by_id(_run(email), "HDR_REPLYTO_MISMATCH")


def test_empty_return_path_is_skipped() -> None:
    assert not _by_id(_run(make_email(return_path="<>")), "HDR_RETURNPATH_MISMATCH")


def test_received_long_delay() -> None:
    f = _by_id(_run(make_email(received=hops(60, 90000))), "RCV_TIME_ANOMALY")
    assert len(f) == 1
    assert "25h 0m after the previous hop" in f[0].evidence
    assert "relay3[.]example[.]net" in f[0].evidence


def test_received_backwards_evidence() -> None:
    f = _by_id(_run(make_email(received=hops(-400))), "RCV_TIME_ANOMALY")
    assert "6m 40s earlier" in f[0].evidence


# ------------------------------------------------------------------ urls


def test_text_mismatch_mentions_wrapper() -> None:
    wrapped = (
        "https://eur01.safelinks.protection.outlook.com/?url="
        "https%3A%2F%2Flogin.evil.example.net%2F&data=x"
    )
    email = make_email(urls=[url(wrapped, display="https://www.paypal.com")])
    f = _by_id(_run(email), "URL_TEXT_MISMATCH")[0]
    assert "login[.]evil[.]example[.]net" in f.evidence
    assert "unwrapped from eur01[.]safelinks[.]protection[.]outlook[.]com" in f.evidence


def test_text_mismatch_same_org_and_non_url_text() -> None:
    email = make_email(
        urls=[
            url("https://links.example.com/c?id=1", display="www.example.com"),
            url("https://links.example.com/c?id=2", display="Read more at example"),
            url("https://links.example.com/c?id=3", display="v1.2"),  # no valid suffix
        ]
    )
    assert not _by_id(_run(email), "URL_TEXT_MISMATCH")


def test_img_and_data_sources_are_skipped() -> None:
    email = make_email(
        urls=[url("http://203.0.113.9/pixel.gif", "html_img"), url("data:image/png;base64,AAA")]
    )
    ids = [f.id for f in _run(email)]
    assert "URL_IP_HOST" not in ids and "URL_DATA_URI_HTML" not in ids


def test_data_uri_href_keeps_source() -> None:
    built = make_extracted_url("data:text/html;base64,AAAA", "html_href", "open")
    assert built is not None and built.source == "data_uri_href"
    img = make_extracted_url("data:text/html;base64,AAAA", "html_img")
    assert img is not None and img.source == "data_uri"


def test_qr_code_same_org_is_info() -> None:
    f = _by_id(_run(make_email(urls=[url("https://www.example.com/t", "qr_code")])), "URL_QR_CODE")
    assert (f[0].severity, f[0].score) == ("info", 0)


def test_unicode_host_counts_as_punycode() -> None:
    f = _by_id(_run(make_email(urls=[url("https://раураl.com/login")])), "URL_PUNYCODE")
    assert "xn--" in f[0].evidence


def test_form_action_without_from() -> None:
    email = make_email(from_addr=None, urls=[url("https://c.example.net/p", "html_form")])
    assert _by_id(_run(email), "URL_FORM_ACTION")


def test_url_findings_dedupe_per_url() -> None:
    email = make_email(
        urls=[url("http://203.0.113.5/a", "html_href"), url("http://203.0.113.5/a", "text_body")]
    )
    assert len(_by_id(_run(email), "URL_IP_HOST")) == 1


# ------------------------------------------------------------------ lookalike


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("paypa1-account.com", "(identical after homoglyph normalization; raw edit distance 1)"),
        ("micros0ftt.com", "(edit distance 1 after homoglyph normalization)"),
        ("payypal.com", "(edit distance 1 after homoglyph normalization)"),
        ("secure-paypal.login-verify.xyz", 'contains the brand name "paypal"'),
        ("amazon-prime-billing.com", 'contains the brand name "amazon"'),
        ("rnicrosoft.com", "(identical after homoglyph normalization; raw edit distance 2)"),
    ],
)
def test_lookalike_methods(host: str, expected: str) -> None:
    from phishlens.detectors.lookalike import _targets

    ctx = load_context()
    evidence = match_host(host, ctx, _targets(ctx))
    assert evidence is not None and expected in evidence


@pytest.mark.parametrize(
    "host",
    [
        "paypal.com",
        "www.paypal.com",
        "login.microsoftonline.com",
        "contoso-outdoors.com",
        "sendgrid.net",
        "example.com",
        "203.0.113.5",
        "chas.example.org",  # 4-char label: never fuzzy-matched
        "amazing-deals.example.org",  # distance 2 to "amazon" but label < 8 chars
    ],
)
def test_lookalike_negatives(host: str) -> None:
    from phishlens.detectors.lookalike import _targets

    ctx = load_context()
    assert match_host(host, ctx, _targets(ctx)) is None


def test_lookalike_on_from_and_reply_to() -> None:
    email = make_email(from_addr="a@paypa1.com", reply_to="b@paypal-support.example.net")
    evidence = [f.evidence for f in _by_id(_run(email), "URL_LOOKALIKE")]
    assert any(e.startswith("From domain paypa1[.]com") for e in evidence)
    assert any(e.startswith("Reply-To domain paypal-support") for e in evidence)


# ------------------------------------------------------------------ attachments


def test_double_ext_supersedes_executable() -> None:
    email = make_email(
        attachments=[attachment("invoice.pdf.exe", ["double_extension", "executable_ext"])]
    )
    ids = [f.id for f in _run(email)]
    assert "ATT_DOUBLE_EXT" in ids and "ATT_EXECUTABLE" not in ids


def test_archive_executable_evidence() -> None:
    details: dict[str, str | int | list[str]] = {
        "archive_members": ["a.txt", "b.exe", "c.js", "d.lnk", "e.scr"],
        "archive_executables": ["b.exe", "c.js", "d.lnk", "e.scr"],
    }
    att = attachment("docs.zip", ["archive_executable"], details)
    f = _by_id(_run(make_email(attachments=[att])), "ATT_EXECUTABLE")[0]
    assert f.evidence == "docs.zip contains b.exe, c.js, d.lnk (+1 more) (inside archive)"


def test_macro_autoexec_is_critical() -> None:
    details: dict[str, str | int | list[str]] = {
        "macro_source": "oletools",
        "macro_modules": 2,
        "macro_autoexec": ["AutoOpen"],
        "macro_suspicious": ["Shell", "CreateObject"],
    }
    f = _by_id(_run(make_email(attachments=[attachment("a.doc", ["macro"], details)])), "ATT_MACRO")
    assert f[0].severity == "critical"
    assert "2 VBA module(s); auto-exec: AutoOpen; suspicious: Shell, CreateObject" in f[0].evidence


def test_macro_without_autoexec_stays_high() -> None:
    details: dict[str, str | int | list[str]] = {"macro_source": "oletools", "macro_modules": 1}
    f = _by_id(_run(make_email(attachments=[attachment("a.doc", ["macro"], details)])), "ATT_MACRO")
    assert f[0].severity == "high" and "1 VBA module(s)" in f[0].evidence


@pytest.mark.parametrize(
    ("body", "mentions"),
    [
        ("The password is 1234", True),
        ("pwd: 1234", True),
        ("كلمة المرور هي 1234", True),
        ("See attached.", False),
    ],
)
def test_encrypted_archive_password_note(body: str, mentions: bool) -> None:
    att = attachment("docs.zip", ["encrypted_archive"])
    f = _by_id(_run(make_email(body_text=body, attachments=[att])), "ATT_ENCRYPTED_ARCHIVE")[0]
    assert ("mentions a password" in f.evidence) is mentions


def test_type_mismatch_evidence() -> None:
    att = attachment("a.pdf", ["type_mismatch"], declared="application/pdf",
                     detected="application/x-dosexec")  # fmt: skip
    f = _by_id(_run(make_email(attachments=[att])), "ATT_TYPE_MISMATCH")[0]
    assert f.evidence == "a.pdf declared application/pdf, detected application/x-dosexec"


def test_credential_form_evidence_defangs_action() -> None:
    att = attachment(
        "login.html", ["html_credential_form"], {"form_action": "https://c.evil.example.net/p"}
    )
    f = _by_id(_run(make_email(attachments=[att])), "ATT_HTML_CREDENTIAL_FORM")[0]
    assert "hxxps://c[.]evil[.]example[.]net/p" in f.evidence


# ------------------------------------------------------------------ content


def test_content_limits_phrases_and_matches_arabic() -> None:
    body = "urgent: act immediately, final notice, last warning. تم تعليق حسابك"
    f = _by_id(_run(make_email(body_text=body)), "CNT_URGENCY")
    assert len(f) == 1
    assert f[0].evidence.count('"') == 6  # three quoted phrases
    assert "(+2 more)" in f[0].evidence
    arabic = _by_id(_run(make_email(body_text="يرجى تحديث الحساب")), "CNT_CREDENTIAL_REQUEST")
    assert arabic


def test_content_whole_words_only() -> None:
    assert not _by_id(_run(make_email(body_text="This is nonurgentish.")), "CNT_URGENCY")
