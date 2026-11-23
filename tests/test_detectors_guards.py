"""Fixture-level guards: no false positives on benign mail, full coverage on phishing."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from phishlens.detectors import load_context, run_all
from phishlens.detectors.findings import SEVERITY_ORDER
from phishlens.models import Finding, ParsedEmail
from phishlens.parser import qr

Parse = Callable[[str], ParsedEmail]


def _ids(findings: list[Finding]) -> set[str]:
    return {f.id for f in findings}


@pytest.mark.parametrize("fixture", ["benign_newsletter.eml", "auth_pass.eml"])
def test_false_positive_guard(parsed: Parse, fixture: str) -> None:
    """The test that matters most: legitimate mail gets nothing medium or worse."""
    findings = run_all(parsed(fixture), load_context())
    serious = [f for f in findings if SEVERITY_ORDER[f.severity] <= SEVERITY_ORDER["medium"]]
    assert serious == [], [(f.id, f.evidence) for f in serious]


def test_phishing_guard(parsed: Parse) -> None:
    findings = run_all(parsed("html_mismatch.eml"), load_context())
    assert {
        "AUTH_DMARC_FAIL",
        "HDR_REPLYTO_MISMATCH",
        "HDR_DISPLAYNAME_SPOOF",
        "URL_TEXT_MISMATCH",
        "URL_LOOKALIKE",
    } <= _ids(findings)


def test_evidence_never_contains_live_iocs(parsed: Parse) -> None:
    for fixture in ("html_mismatch.eml", "auth_fail.eml", "html_extras.eml"):
        for f in run_all(parsed(fixture), load_context()):
            assert "https://" not in f.evidence and "http://" not in f.evidence, f
            assert "paypa1-account.com" not in f.evidence, f


@pytest.mark.parametrize(
    ("fixture", "expected"),
    [
        ("lookalike_from.eml", "URL_LOOKALIKE"),
        ("freemail_brand.eml", "HDR_FREEMAIL_BRAND"),
        ("html_smuggling.eml", "ATT_HTML_SMUGGLING"),
        ("html_login_attachment.eml", "ATT_HTML_CREDENTIAL_FORM"),
        ("docm_macro.eml", "ATT_MACRO"),
        ("zip_with_exe.eml", "ATT_EXECUTABLE"),
        ("encrypted_zip_password_in_body.eml", "ATT_ENCRYPTED_ARCHIVE"),
        ("attachment_double_ext.eml", "ATT_DOUBLE_EXT"),
        ("html_extras.eml", "URL_FORM_ACTION"),
        ("auth_fail.eml", "AUTH_SPF_FAIL"),
        ("received_chain.eml", "AUTH_SPF_SOFTFAIL"),
        ("no_auth.eml", "AUTH_MISSING"),
    ],
)
def test_fixture_findings(parsed: Parse, fixture: str, expected: str) -> None:
    assert expected in _ids(run_all(parsed(fixture), load_context()))


def test_lookalike_from_evidence(parsed: Parse) -> None:
    f = [
        x for x in run_all(parsed("lookalike_from.eml"), load_context()) if x.id == "URL_LOOKALIKE"
    ]
    assert f[0].evidence.startswith("From domain раураl[.]com resembles paypal[.]com")


def test_zip_with_exe_inside_archive(parsed: Parse) -> None:
    email = parsed("zip_with_exe.eml")
    assert email.attachments[0].details["archive_executables"] == ["docs/invoice.exe"]
    f = [x for x in run_all(email, load_context()) if x.id == "ATT_EXECUTABLE"]
    assert f[0].evidence.endswith("(inside archive)")


def test_encrypted_zip_mentions_password(parsed: Parse) -> None:
    f = [
        x
        for x in run_all(parsed("encrypted_zip_password_in_body.eml"), load_context())
        if x.id == "ATT_ENCRYPTED_ARCHIVE"
    ]
    assert f[0].evidence == "secure_docs.zip is encrypted; the body mentions a password"


def test_qr_only_with_fake_decoder(parsed: Parse, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        qr, "_load_backend", lambda: lambda data: ["https://mfa-reset.attacker.example.net/k"]
    )
    email = parsed("qr_only.eml")
    assert [u.source for u in email.urls] == ["qr_code"]
    f = [x for x in run_all(email, load_context()) if x.id == "URL_QR_CODE"]
    assert f[0].severity == "medium"
    assert f[0].evidence.startswith("QR code → hxxps://mfa-reset[.]attacker[.]example[.]net/k")


def test_qr_only_without_decoder_has_no_qr_finding(
    parsed: Parse, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(qr, "_load_backend", lambda: None)
    assert "URL_QR_CODE" not in _ids(run_all(parsed("qr_only.eml"), load_context()))
