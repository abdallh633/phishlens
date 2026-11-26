from __future__ import annotations

from datetime import UTC, datetime

from phishlens.detectors import load_context, run_all
from phishlens.intel.iocs import defang_ioc, is_global_ip, normalize_url, select_iocs
from phishlens.models import IOC, ParsedEmail, ReceivedHop
from tests.conftest import attachment, auth, make_email, url

T = datetime(2024, 11, 1, tzinfo=UTC)


def _email() -> ParsedEmail:
    return make_email(
        from_addr="billing@paypa1-account.com",
        reply_to="help@resolution.example.net",
        return_path="bounce@mailer.example.org",
        auth=auth(dmarc="fail"),
        attachments=[
            attachment(
                "invoice.html",
                ["html_file", "html_credential_form"],
                {"form_action": "https://collect.attacker.example.net/p.php"},
            ),
            attachment("empty.txt"),
        ],  # fmt: skip
        urls=[
            url("https://secure-login.paypa1-account.com/verify?id=1#frag", display="paypal.com"),
            url("https://secure-login.paypa1-account.com/verify?id=1", "text_body"),  # dup
            url("https://news.example.net/article"),
            url("https://cdn.example.net/logo.png", "html_img"),  # image: skipped
            url("data:text/html;base64,AAAA"),  # data URI: skipped
            url("http://192.168.1.10/admin"),  # private IP host: skipped
            url("https://www.google.com/search?q=x"),  # allowlisted
            url("https://mfa.attacker.example.net/enrol", "qr_code"),
            url("https://form.attacker.example.net/collect", "html_form"),
        ],
        received=[
            ReceivedHop(1, "a", "b", "10.1.2.3", T, None),
            ReceivedHop(2, "c", "d", "45.33.32.156", T, 1.0),
            ReceivedHop(3, "e", "f", "8.8.8.8", T, 1.0),
        ],
    )


def _ids(iocs: list[IOC]) -> list[tuple[int, str, str, str]]:
    return [(i.priority, i.type, i.value, i.origin) for i in iocs]


def test_priorities_dedupe_and_skips() -> None:
    email = _email()
    attachment_hash = email.attachments[0].sha256
    selection = select_iocs(email, run_all(email), load_context())
    assert _ids(selection.lookups) == [
        (0, "sha256", attachment_hash, "attachment:invoice.html"),
        (1, "url", "https://form.attacker.example.net/collect", "form_action"),
        (1, "domain", "example.net", "form_action"),
        (1, "url", "https://collect.attacker.example.net/p.php", "form_action"),
        (2, "url", "https://mfa.attacker.example.net/enrol", "qr_code"),
        (3, "url", "https://secure-login.paypa1-account.com/verify?id=1", "html_href"),
        (4, "url", "https://news.example.net/article", "html_href"),
        (5, "domain", "paypa1-account.com", "from"),
        (5, "domain", "example.org", "return_path"),
        (6, "ip", "45.33.32.156", "sender_ip"),
    ]
    assert _ids(selection.allowlisted) == [
        (4, "url", "https://www.google.com/search?q=x", "html_href")
    ]


def test_empty_attachments_are_not_hashed() -> None:
    selection = select_iocs(make_email(attachments=[attachment("x", size_zero := [])]),
                            [], load_context())  # fmt: skip
    assert size_zero == [] and selection.lookups[0].type == "sha256"  # size=1 in the builder
    att = attachment("empty")
    att.size = 0
    assert all(i.type != "sha256" for i in select_iocs(make_email(attachments=[att]), [],
                                                       load_context()).lookups)  # fmt: skip


def test_authenticated_brand_domains_are_allowlisted() -> None:
    email = make_email(
        from_addr="service@paypal.com",
        auth=auth(dmarc="pass", dmarc_domain="paypal.com"),
        urls=[url("https://www.paypal.com/myaccount"), url("https://paypal-x.example.net/")],
    )
    selection = select_iocs(email, [], load_context())
    assert {i.value for i in selection.allowlisted} == {
        "https://www.paypal.com/myaccount",
        "paypal.com",
    }
    assert [i.value for i in selection.lookups] == ["https://paypal-x.example.net/"]


def test_unauthenticated_brand_is_not_allowlisted() -> None:
    email = make_email(from_addr="service@paypal.com", auth=auth(dmarc="fail"))
    assert [i.value for i in select_iocs(email, [], load_context()).lookups] == ["paypal.com"]


def test_ip_hosts_and_documentation_ranges() -> None:
    email = make_email(
        urls=[url("http://203.0.113.50/collect.php"), url("http://45.33.32.156/x")],
        received=[ReceivedHop(1, "a", "b", "198.51.100.23", T, None)],
    )
    values = [i.value for i in select_iocs(email, [], load_context()).lookups]
    assert values == ["http://45.33.32.156/x", "example.com"]  # doc-range IPs are not global


def test_form_action_from_html_attachment_only_when_absolute() -> None:
    att = attachment("a.html", ["html_credential_form"], {"form_action": "/relative/post"})
    assert all(i.origin != "form_action" for i in select_iocs(make_email(attachments=[att]), [],
                                                              load_context()).lookups)  # fmt: skip


def test_normalize_url() -> None:
    assert normalize_url("HTTPS://Login.EXAMPLE.net/Path?Q=1#frag") == (
        "https://login.example.net/Path?Q=1"
    )
    assert normalize_url("http://User:Pw@HOST.example/x") == "http://User:Pw@host.example/x"


def test_is_global_ip_and_defang_ioc() -> None:
    assert is_global_ip("8.8.8.8") and not is_global_ip("10.0.0.1")
    assert not is_global_ip("198.51.100.1") and not is_global_ip("not-an-ip")
    assert defang_ioc(IOC("url", "https://a.example/x", "o", 0)) == "hxxps://a[.]example/x"
    assert defang_ioc(IOC("domain", "a.example", "o", 0)) == "a[.]example"
    assert defang_ioc(IOC("ip", "8.8.8.8", "o", 0)) == "8.8.8[.]8"
    assert defang_ioc(IOC("sha256", "ab" * 32, "o", 0)) == "ab" * 32
