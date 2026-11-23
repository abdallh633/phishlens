from __future__ import annotations

from phishlens.parser.body import decode_bytes, extract_bodies, html_to_text
from tests.conftest import msg_from_bytes


def test_multipart_alternative(parsed) -> None:
    e = parsed("multipart_alt.eml")
    assert "Track your parcel" in e.body_text
    assert e.body_html is not None and "<a href" in e.body_html  # base64 decoded


def test_html_only_derives_text(parsed) -> None:
    e = parsed("html_mismatch.eml")
    assert e.body_html is not None
    assert "unusual activity" in e.body_text
    assert "<p>" not in e.body_text
    assert "PayPal" not in e.body_text.splitlines()[0]  # <title> in <head> is dropped


def test_quoted_printable_latin1(parsed) -> None:
    assert "Grüße" in parsed("encoded_subject.eml").body_text


def test_bad_charsets(parsed) -> None:
    text = parsed("bad_charset.eml").body_text
    assert "café menu" in text  # unknown charset → utf-8 fails → latin-1
    assert "Invalid utf-8: �� ok" in text  # invalid bytes replaced


def test_attachments_are_not_bodies(parsed) -> None:
    e = parsed("attachment_double_ext.eml")
    assert e.body_text.strip() == "Please review the attached invoice today."
    assert e.body_html is None


def test_no_body() -> None:
    parts = extract_bodies(msg_from_bytes(b"From: a@example.com\nContent-Type: image/png\n\n"))
    assert parts.text == "" and parts.html is None and not parts.has_plain


def test_decode_bytes() -> None:
    assert decode_bytes(b"caf\xc3\xa9", None) == "café"
    assert decode_bytes(b"caf\xc3\xa9", '"UTF-8"') == "café"
    assert decode_bytes(b"caf\xe9", "nope") == "café"
    assert decode_bytes(b"\xff", "utf-8") == "�"


def test_html_to_text_strips_scripts() -> None:
    assert html_to_text("<script>evil()</script><style>x{}</style><p>hi</p>") == "hi"
