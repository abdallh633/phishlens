"""Detector changes driven by the Phase 5 email-level evaluation (docs/evaluation.md)."""

from __future__ import annotations

import pytest

from phishlens.detectors import load_context, run_all
from phishlens.models import ParsedEmail
from phishlens.parser.urls import extract_html_urls
from tests.conftest import make_email


def _ids(email: ParsedEmail) -> list[str]:
    return [f.id for f in run_all(email, load_context())]


@pytest.mark.parametrize(
    ("form", "source"),
    [
        ('<form action="https://search.example.net/q"><input name="q"></form>', "html_form_get"),
        ('<form action="https://s.example.net/q" method="GET"><input name="query"></form>',
         "html_form_get"),
        ('<form action="https://c.example.net/p" method="post"><input name="q"></form>',
         "html_form"),
        ('<form action="https://c.example.net/p"><input type="password" name="x"></form>',
         "html_form"),
        ('<form action="https://c.example.net/p"><input name="user_email"></form>', "html_form"),
        ('<form action="https://c.example.net/p"><input id="login"></form>', "html_form"),
    ],
)  # fmt: skip
def test_form_classification(form: str, source: str) -> None:
    (url,) = extract_html_urls(f"<html><body>{form}</body></html>")
    assert url.source == source


def test_search_box_is_not_a_form_action_finding() -> None:
    html = '<form action="https://www.search-partner.example.org/r"><input name="q"></form>'
    email = make_email(urls=extract_html_urls(html))
    assert "URL_FORM_ACTION" not in _ids(email)
    post = '<form action="https://collect.example.org/p" method="post"><input name="q"></form>'
    assert "URL_FORM_ACTION" in _ids(make_email(urls=extract_html_urls(post)))


@pytest.mark.parametrize(
    ("display", "to", "fires"),
    [
        ("CNET News.com Daily Dispatch", ["reader@example.com"], False),  # product name
        ("PayPal.com Support", ["reader@example.com"], True),  # brand domain
        ("support@helpdesk.example.org", ["reader@example.com"], True),  # e-mail address
        ("example.com Server Administrator", ["victim@example.com"], True),  # recipient's org
        ("mail.example.com IT", ["victim@sub.example.com"], True),  # same org, subdomains
    ],
)
def test_display_name_domains(display: str, to: list[str], fires: bool) -> None:
    email = make_email(from_display=display, from_addr="x@sender.example.net", to=to)
    assert ("HDR_DISPLAYNAME_SPOOF" in _ids(email)) is fires


def test_recipient_impersonation_evidence() -> None:
    email = make_email(from_display="example.com Password Expiry", from_addr="x@evil.example.net",
                       to=["victim@example.com"])  # fmt: skip
    f = next(x for x in run_all(email, load_context()) if x.id == "HDR_DISPLAYNAME_SPOOF")
    assert "shows example[.]com but From domain is example[.]net" in f.evidence
