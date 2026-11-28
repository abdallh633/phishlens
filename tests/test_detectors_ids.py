"""One positive and one negative case for every finding ID (built in code, no fixtures)."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from phishlens.detectors import FINDING_DEFS, load_context, run_all
from phishlens.models import Finding, ParsedEmail
from tests.conftest import attachment, auth, hops, make_email, url

E = Callable[[], ParsedEmail]

# finding id -> (positive email, negative email)
CASES: dict[str, tuple[E, E]] = {
    # ---------------------------------------------------------------- auth
    "AUTH_SPF_FAIL": (
        lambda: make_email(auth=auth(spf="fail")),
        lambda: make_email(auth=auth(spf="softfail")),
    ),
    "AUTH_SPF_SOFTFAIL": (
        lambda: make_email(auth=auth(spf="softfail")),
        lambda: make_email(auth=auth(spf="pass")),
    ),
    "AUTH_DKIM_FAIL": (
        lambda: make_email(auth=auth(dkim="fail")),
        lambda: make_email(auth=auth(dkim="none")),
    ),
    "AUTH_DMARC_FAIL": (
        lambda: make_email(auth=auth(dmarc="fail")),
        lambda: make_email(auth=auth(dmarc="pass")),
    ),
    "AUTH_MISSING": (
        lambda: make_email(auth=auth(spf=None, dkim="none", dmarc=None)),
        lambda: make_email(auth=auth(spf=None, dkim="pass", dmarc=None)),
    ),
    "AUTH_DKIM_DOMAIN_MISALIGNED": (
        lambda: make_email(auth=auth(dkim_domain="sendgrid.net")),
        lambda: make_email(auth=auth(dkim_domain="mail.example.com")),
    ),
    # ---------------------------------------------------------------- headers
    "HDR_REPLYTO_MISMATCH": (
        lambda: make_email(reply_to="help@other-org.example.org"),
        lambda: make_email(reply_to="support@help.example.com"),
    ),
    "HDR_RETURNPATH_MISMATCH": (
        lambda: make_email(return_path="bounce@sendgrid.net"),
        lambda: make_email(return_path="bounce@bounces.example.com"),
    ),
    "HDR_DISPLAYNAME_SPOOF": (
        lambda: make_email(from_display="PayPal", from_addr="service@account-help.example.net"),
        lambda: make_email(from_display="PayPal", from_addr="service@mail.paypal.com"),
    ),
    "HDR_FREEMAIL_BRAND": (
        lambda: make_email(from_display="Netflix Support", from_addr="nf.support@gmail.com"),
        lambda: make_email(from_display="Jane Smith", from_addr="jane.smith@gmail.com"),
    ),
    "RCV_TIME_ANOMALY": (
        lambda: make_email(received=hops(5, -7200)),
        lambda: make_email(received=hops(5, -120, 3600)),  # -120 s is clock skew
    ),
    # ---------------------------------------------------------------- urls
    "URL_TEXT_MISMATCH": (
        lambda: make_email(urls=[url("https://login.evil.example.net/x", display="paypal.com")]),
        lambda: make_email(urls=[url("https://login.evil.example.net/x", display="Click here")]),
    ),
    "URL_IP_HOST": (
        lambda: make_email(urls=[url("http://203.0.113.5/login")]),
        lambda: make_email(urls=[url("http://www.example.com/login")]),
    ),
    "URL_SHORTENER": (
        lambda: make_email(urls=[url("https://bit.ly/3xYz")]),
        lambda: make_email(urls=[url("https://www.example.com/3xYz")]),
    ),
    "URL_PUNYCODE": (
        lambda: make_email(urls=[url("https://xn--pypal-4ve.com/login")]),
        lambda: make_email(urls=[url("https://www.paypal.com/login")]),
    ),
    "URL_LOOKALIKE": (
        lambda: make_email(urls=[url("https://secure-paypal.login-verify.example.net/")]),
        lambda: make_email(urls=[url("https://www.paypal.com/help")]),
    ),
    "URL_SUSPICIOUS_TLD": (
        lambda: make_email(urls=[url("https://login-verify.xyz/")]),
        lambda: make_email(urls=[url("https://login-verify.example.com/")]),
    ),
    "URL_FORM_ACTION": (
        lambda: make_email(urls=[url("https://collect.other.example.net/p", "html_form")]),
        lambda: make_email(urls=[url("https://www.example.com/subscribe", "html_form")]),
    ),
    "URL_QR_CODE": (
        lambda: make_email(urls=[url("https://mfa-reset.other.example.net/k", "qr_code")]),
        lambda: make_email(urls=[url("https://mfa-reset.other.example.net/k", "html_href")]),
    ),
    "URL_DATA_URI_HTML": (
        lambda: make_email(urls=[url("data:text/html;base64,PGgxPkhpPC9oMT4=")]),
        lambda: make_email(urls=[url("data:text/html;base64,PGgxPkhpPC9oMT4=", "html_img")]),
    ),
    "URL_ABUSED_HOSTING": (
        lambda: make_email(urls=[url("https://docs.google.com/forms/d/e/1FAIp/viewform")]),
        lambda: make_email(urls=[url("https://docs.google.com/spreadsheets/d/1x/edit")]),
    ),
    # ---------------------------------------------------------------- attachments
    "ATT_DOUBLE_EXT": (
        lambda: make_email(
            attachments=[attachment("invoice.pdf.exe", ["double_extension", "executable_ext"])]
        ),
        lambda: make_email(attachments=[attachment("invoice.exe", ["executable_ext"])]),
    ),
    "ATT_EXECUTABLE": (
        lambda: make_email(attachments=[attachment("update.hta", ["executable_ext"])]),
        lambda: make_email(attachments=[attachment("notes.txt")]),
    ),
    "ATT_TYPE_MISMATCH": (
        lambda: make_email(attachments=[attachment("a.pdf", ["type_mismatch"])]),
        lambda: make_email(attachments=[attachment("a.pdf")]),
    ),
    "ATT_MACRO": (
        lambda: make_email(
            attachments=[attachment("r.docm", ["macro"], {"macro_source": "ooxml_member"})]
        ),
        lambda: make_email(attachments=[attachment("r.docx", ["office_ooxml"])]),
    ),
    "ATT_HTML_SMUGGLING": (
        lambda: make_email(
            attachments=[
                attachment(
                    "pay.html",
                    ["html_file", "html_smuggling"],
                    {"smuggling_indicators": ["atob(", "new Blob("]},
                )
            ]
        ),
        lambda: make_email(attachments=[attachment("pay.html", ["html_file"])]),
    ),
    "ATT_HTML_CREDENTIAL_FORM": (
        lambda: make_email(
            attachments=[attachment("login.html", ["html_file", "html_credential_form"])]
        ),
        lambda: make_email(attachments=[attachment("login.html", ["html_file"])]),
    ),
    "ATT_ENCRYPTED_ARCHIVE": (
        lambda: make_email(attachments=[attachment("docs.zip", ["encrypted_archive"])]),
        lambda: make_email(attachments=[attachment("docs.zip")]),
    ),
    # ---------------------------------------------------------------- content
    "CNT_URGENCY": (
        lambda: make_email(subject="Action required", body_text="Respond immediately."),
        lambda: make_email(subject="Lunch?", body_text="Want to grab lunch on Friday?"),
    ),
    "CNT_CREDENTIAL_REQUEST": (
        lambda: make_email(body_text="Please verify your account to continue."),
        lambda: make_email(body_text="Your order has shipped."),
    ),
    "CNT_PAYMENT_REQUEST": (
        lambda: make_email(body_text="Buy four gift cards and send me the codes."),
        lambda: make_email(body_text="Your invoice is attached; payment is due in 30 days."),
    ),
}


def _ids(findings: list[Finding]) -> list[str]:
    return [f.id for f in findings]


def test_every_finding_id_has_cases() -> None:
    # INTEL_* / ML_* come from intel results / the model: see test_intel_checks.py, test_ml.py.
    model_based = {i for i in FINDING_DEFS if i.startswith(("INTEL_", "ML_"))}
    heuristic = set(FINDING_DEFS) - model_based - {"DETECTOR_ERROR"}
    assert set(CASES) == heuristic


@pytest.mark.parametrize("finding_id", sorted(CASES))
def test_positive(finding_id: str) -> None:
    findings = run_all(CASES[finding_id][0](), load_context())
    assert finding_id in _ids(findings)
    for f in findings:
        if f.id == finding_id:
            assert f.evidence  # evidence is always present


@pytest.mark.parametrize("finding_id", sorted(CASES))
def test_negative(finding_id: str) -> None:
    assert finding_id not in _ids(run_all(CASES[finding_id][1](), load_context()))
