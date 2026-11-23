from __future__ import annotations

import pytest

from phishlens.utils.defang import (
    defang_domain,
    defang_email,
    defang_host,
    defang_ip,
    defang_text,
    defang_url,
    looks_like_domain,
)


def test_defang_domain_is_idempotent() -> None:
    assert defang_domain("paypa1-account.com") == "paypa1-account[.]com"
    assert defang_domain("paypa1-account[.]com") == "paypa1-account[.]com"


def test_defang_email() -> None:
    assert defang_email("service@paypa1-account.com") == "service@paypa1-account[.]com"
    assert defang_email("first.last@mail.evil.com") == "first.last@mail[.]evil[.]com"
    assert defang_email("evil.com") == "evil[.]com"


def test_defang_url() -> None:
    assert defang_url("https://a.b.com/x.php?q=1.2") == "hxxps://a[.]b[.]com/x.php?q=1.2"
    assert defang_url("www.evil.com/a.b") == "www[.]evil[.]com/a.b"


def test_defang_ip() -> None:
    assert defang_ip("198.51.100.23") == "198.51.100[.]23"
    assert defang_ip("198.51.100[.]23") == "198.51.100[.]23"
    assert defang_ip("2001:db8::1") == "2001[:]db8[:][:]1"
    assert defang_ip("2001[:]db8[:][:]1") == "2001[:]db8[:][:]1"
    assert defang_ip("localhost") == "localhost"


def test_defang_host() -> None:
    assert defang_host("mx.example.net") == "mx[.]example[.]net"
    assert defang_host(None) is None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("visit https://evil.com/x now", "visit hxxps://evil[.]com/x now"),
        ("mail bob@evil.com today", "mail bob@evil[.]com today"),
        ("your account at paypal.com", "your account at paypal[.]com"),
        ("version 1.2.3 and file report.pdf", "version 1.2.3 and file report.pdf"),
        ("<a1b2@paypa1-account.com>", "<a1b2@paypa1-account[.]com>"),
        ("IP 198.51.100.23 here", "IP 198.51.100[.]23 here"),
        ("not an ip 1.2.3.4.5", "not an ip 1.2.3.4.5"),
        ("already evil[.]com", "already evil[.]com"),
    ],
)
def test_defang_text(text: str, expected: str) -> None:
    assert defang_text(text) == expected


def test_looks_like_domain() -> None:
    assert looks_like_domain("paypal.com")
    assert looks_like_domain("example.co.uk")
    assert not looks_like_domain("v1.2")
    assert not looks_like_domain("localhost")
