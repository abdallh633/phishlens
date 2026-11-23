from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

from phishlens.parser.headers import (
    clean_header_value,
    decode_rfc2047,
    domain_of,
    parse_address,
    parse_date,
)


def test_basic_fields(parsed) -> None:
    e = parsed("auth_fail.eml")
    assert e.subject == "Your account has been suspended"
    assert e.from_display == "PayPal Security"
    assert e.from_addr == "service@paypal.com"
    assert e.reply_to == "support@paypal-help-desk.com"
    assert e.return_path == "bounce@mailer.paypa1-billing.com"
    assert e.to == ["victim@example.com"]
    assert e.message_id == "<fail-123@paypa1-billing.com>"
    assert e.date == datetime(2024, 11, 7, 3, 14, tzinfo=UTC)


def test_headers_multidict_keeps_repeats(parsed) -> None:
    e = parsed("auth_fail.eml")
    assert len(e.headers["authentication-results"]) == 2
    # folded headers are unfolded into a single line
    assert "\n" not in e.headers["authentication-results"][0]


def test_multiple_recipients(parsed) -> None:
    e = parsed("received_chain.eml")
    assert e.to == ["victim@example.com", "second@example.com"]


def test_rfc2047_subject_and_display_name(parsed) -> None:
    e = parsed("encoded_subject.eml")
    assert e.subject == "Ihre Rechnung ist fällig✅"
    assert e.from_display == "Jürgen Müller"
    assert e.from_addr == "juergen@example.de"
    assert e.date is not None
    assert e.date.utcoffset() == timedelta(hours=1)


def test_8bit_header_falls_back_to_latin1(parsed) -> None:
    assert parsed("bad_charset.eml").subject == "Café invoice"


def test_decode_rfc2047_edge_cases() -> None:
    assert decode_rfc2047("plain") == "plain"
    assert decode_rfc2047("=?unknown-cs?q?caf=C3=A9?=") == "café"
    assert decode_rfc2047("=?unknown-cs?q?caf=E9?=") == "café"
    assert decode_rfc2047("=?utf-8?q?bad=FF?=") == "bad�"


def test_clean_header_value_unfolds() -> None:
    assert clean_header_value("a\r\n   b\n\tc") == "a b c"


def test_parse_address_variants() -> None:
    assert parse_address(None) == (None, None)
    assert parse_address("Bob <BOB@Example.COM>") == ("Bob", "bob@example.com")
    assert parse_address("bob@example.com") == (None, "bob@example.com")
    assert parse_address("Totally Legit Bank") == ("Totally Legit Bank", None)
    name, _ = parse_address('"=?utf-8?q?Caf=C3=A9?=" <c@example.com>')
    assert name == "Café"


def test_parse_date() -> None:
    assert parse_date(None) is None
    assert parse_date("garbage") is None
    naive = parse_date("Mon, 04 Nov 2024 10:00:00 -0000")
    assert naive is not None and naive.tzinfo is not None
    aware = parse_date("Mon, 04 Nov 2024 10:00:00 +0530")
    assert aware is not None
    assert aware.utcoffset() == timezone(timedelta(hours=5, minutes=30)).utcoffset(None)


def test_domain_of() -> None:
    assert domain_of(None) is None
    assert domain_of("") is None
    assert domain_of("<a@Example.com>") == "example.com"
    assert domain_of("example.com.") == "example.com"
    assert domain_of("x@") is None
