from __future__ import annotations

import pytest

from phishlens.parser.urls import (
    defang_text,
    defang_url,
    extract_text_urls,
    extract_urls,
    host_of,
    make_extracted_url,
    registered_domain,
    strip_trailing_punctuation,
    unwrap_url,
)


def by_source(urls, source):
    return [u for u in urls if u.source == source]


def test_html_mismatch(parsed) -> None:
    urls = parsed("html_mismatch.eml").urls
    hrefs = by_source(urls, "html_href")
    assert len(hrefs) == 2  # mailto: skipped
    lure = hrefs[0]
    assert lure.display_text == "https://paypal.com"
    assert lure.raw == "https://secure-login.paypa1-account.com/verify?id=8842&s=1"
    assert lure.domain == "secure-login.paypa1-account.com"
    assert lure.registered_domain == "paypa1-account.com"
    assert lure.defanged == "hxxps://secure-login[.]paypa1-account[.]com/verify?id=8842&s=1"
    assert hrefs[1].registered_domain == "paypal.com"
    # derived text body must not duplicate the links as text_body URLs
    assert by_source(urls, "text_body") == []


def test_html_extras(parsed) -> None:
    urls = parsed("html_extras.eml").urls
    sources = {u.source: u for u in urls}
    assert sources["html_meta_refresh"].raw == "https://redirect.example.net/landing"
    assert sources["html_img"].domain == "tracker.example.net"
    assert sources["html_iframe"].domain == "frames.example.net"  # protocol-relative
    assert sources["html_form"].domain == "203.0.113.50"
    assert sources["html_form"].registered_domain == "203.0.113.50"
    data = sources["data_uri"]
    assert data.raw.startswith("data:image/png;base64,<")
    assert "iVBOR" not in data.raw  # payload not stored
    hrefs = by_source(urls, "html_href")
    assert [u.raw for u in hrefs] == ["https://docs-portal.example.net/view?doc=1"]
    assert hrefs[0].display_text is None  # image-only anchor
    # cid:, #, javascript:, tel:, relative links are all skipped
    assert all(u.domain or u.source == "data_uri" for u in urls)


def test_multipart_alt_text_and_html(parsed) -> None:
    urls = parsed("multipart_alt.eml").urls
    text = by_source(urls, "text_body")
    assert [u.raw for u in text] == [
        "https://track.shop.example.com/p/12345",
        "www.shop.example.com",
    ]
    assert text[1].defanged == "www[.]shop[.]example[.]com"
    assert text[1].registered_domain == "example.com"
    assert by_source(urls, "html_href")[0].display_text == "Track parcel"


def test_safelinks_and_proofpoint(parsed) -> None:
    urls = parsed("safelinks.eml").urls
    raws = {u.raw: u for u in urls}
    sl = raws["https://evil-login.example.net/signin?u=1"]
    assert sl.wrapped_url is not None and "safelinks" in sl.wrapped_url
    assert sl.source == "text_body"
    assert "https://phish.example.org/a#b" in raws  # proofpoint v3, '*' → '#'
    assert "https://docs.example.org/share/file" in raws  # proofpoint v2


def test_dedupe_on_raw_and_source() -> None:
    urls = extract_urls("see https://a.example/x and https://a.example/x", None)
    assert len(urls) == 1
    both = extract_urls("https://a.example/x", '<a href="https://a.example/x">x</a>')
    assert {u.source for u in both} == {"text_body", "html_href"}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Go to https://example.com/path.", "https://example.com/path"),
        ("(see https://en.example.org/wiki/Foo_(bar))", "https://en.example.org/wiki/Foo_(bar)"),
        ("link: https://example.com/a?b=1&amp;c=2,", "https://example.com/a?b=1&c=2"),
        ('"http://example.com/q"', "http://example.com/q"),
        ("ftp://files.example.com/x!", "ftp://files.example.com/x"),
    ],
)
def test_text_regex_normalisation(text: str, expected: str) -> None:
    assert [u.raw for u in extract_text_urls(text)] == [expected]


def test_strip_trailing_punctuation() -> None:
    assert strip_trailing_punctuation("https://a.example/x)].,") == "https://a.example/x"
    assert strip_trailing_punctuation("") == ""


def test_make_extracted_url_skips() -> None:
    for raw in ("mailto:a@b.example", "cid:x", "tel:123", "javascript:x()", "#top", "", "/rel"):
        assert make_extracted_url(raw, "html_href") is None
    assert make_extracted_url("http://[::1", "html_href") is None  # invalid IPv6 host
    assert make_extracted_url("https:///nohost", "html_href") is None


def test_userinfo_trick_uses_real_host() -> None:
    u = make_extracted_url("https://paypal.com@evil.example.net/login", "text_body")
    assert u is not None and u.domain == "evil.example.net"


def test_unwrap_url() -> None:
    assert unwrap_url("https://example.com") == ("https://example.com", None)
    rle = "https://urldefense.com/v3/__https://x.example/a**Ab__;JSU!!x"
    assert unwrap_url(rle)[0] == "https://x.example/a**Ab"  # run-length form left as-is
    bad = "https://urldefense.com/v3/__https://x.example/a*b__;@@@!!x"
    assert unwrap_url(bad)[0] == "https://x.example/a*b"
    plain = "https://urldefense.com/v3/__https://x.example/ab__;!!x"
    assert unwrap_url(plain)[0] == "https://x.example/ab"
    assert unwrap_url("https://eu.safelinks.protection.outlook.com/?data=1")[1] is None
    assert unwrap_url("http://[bad")[0] == "http://[bad"


def test_host_and_registered_domain() -> None:
    assert host_of("HTTPS://Login.Example.CO.UK:8443/x") == "login.example.co.uk"
    assert host_of("www.example.com/x") == "www.example.com"
    assert host_of("gopher://x.example") is None
    assert registered_domain("a.b.example.co.uk") == "example.co.uk"
    assert registered_domain("2001:db8::1") == "2001:db8::1"
    assert registered_domain("localhost") == "localhost"
    assert registered_domain("xn--pypal-4ve.com") == "xn--pypal-4ve.com"


def test_defang() -> None:
    assert defang_url("http://evil.com/a.php") == "hxxp://evil[.]com/a.php"
    assert defang_url("HTTPS://evil.com") == "hxxps://evil[.]com"
    assert defang_url("ftp://f.evil.com/x") == "fxp://f[.]evil[.]com/x"
    assert defang_url("www.evil.com/a.b?c.d") == "www[.]evil[.]com/a.b?c.d"
    assert defang_text("go to https://a.example now") == "go to hxxps://a[.]example now"
