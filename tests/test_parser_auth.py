from __future__ import annotations

from phishlens.parser.auth import (
    parse_auth_results,
    parse_authentication_results_header,
    parse_received_spf,
)


def test_auth_pass(parsed) -> None:
    a = parsed("auth_pass.eml").auth
    assert (a.spf, a.dkim, a.dmarc) == ("pass", "pass", "pass")
    assert a.spf_domain == "example.com"
    assert a.dkim_domain == "example.com"
    assert a.dmarc_domain == "example.com"
    assert a.source == "authentication-results"
    assert len(a.raw) == 1


def test_auth_fail_prefers_topmost_header(parsed) -> None:
    # The second (lower, forged) header claims pass for everything; it must be ignored.
    a = parsed("auth_fail.eml").auth
    assert (a.spf, a.dkim, a.dmarc) == ("fail", "fail", "fail")
    assert a.spf_domain == "mailer.paypa1-billing.com"
    assert a.dkim_domain == "paypa1-billing.com"
    assert a.dmarc_domain == "paypal.com"
    assert len(a.raw) == 2


def test_no_auth(parsed) -> None:
    a = parsed("no_auth.eml").auth
    assert (a.spf, a.dkim, a.dmarc) == (None, None, None)
    assert a.source == "none"
    assert a.raw == []


def test_received_spf_fallback(parsed) -> None:
    a = parsed("received_chain.eml").auth
    assert a.spf == "softfail"
    assert a.spf_domain == "relay.example.org"
    assert a.dkim is None
    assert a.source == "received-spf"


def test_missing_method_falls_back_to_lower_header_then_arc() -> None:
    headers = {
        "authentication-results": ["mx.example.net; spf=pass smtp.mailfrom=a.example"],
        "arc-authentication-results": [
            "i=1; relay.example; dkim=pass header.d=a.example; dmarc=pass header.from=a.example"
        ],
    }
    a = parse_auth_results(headers)
    assert a.spf == "pass"
    assert a.dkim == "pass" and a.dkim_domain == "a.example"
    assert a.dmarc == "pass"
    assert a.source == "authentication-results"


def test_arc_only() -> None:
    a = parse_auth_results(
        {"arc-authentication-results": ["i=1; mx.example; spf=softfail smtp.helo=h.example"]}
    )
    assert a.spf == "softfail"
    assert a.spf_domain == "h.example"
    assert a.source == "arc-authentication-results"


def test_dkim_pass_wins_among_multiple_signatures() -> None:
    results = parse_authentication_results_header(
        "mx; dkim=fail header.d=bad.example; dkim=pass header.i=@good.example"
    )
    assert [r.result for r in results] == ["fail", "pass"]
    a = parse_auth_results(
        {
            "authentication-results": [
                "mx; dkim=fail header.d=bad.example; dkim=pass header.i=@good.example"
            ]
        }
    )
    assert a.dkim == "pass"
    assert a.dkim_domain == "good.example"


def test_nested_comments_and_unknown_methods_ignored() -> None:
    results = parse_authentication_results_header(
        "mx (a (nested; comment) here); spf=neutral (x;y) smtp.mailfrom=n.example; "
        "iprev=pass policy.iprev=1.2.3.4; foo=bar; x-custom=pass"
    )
    assert [(r.method, r.result) for r in results] == [("spf", "neutral"), ("iprev", "pass")]
    assert results[0].props["smtp.mailfrom"] == "n.example"


def test_received_spf_parsing() -> None:
    assert parse_received_spf("pass (mx: ok) envelope-from=x@a.example; helo=h.example") == (
        "pass",
        "a.example",
    )
    assert parse_received_spf("fail helo=h.example") == ("fail", "h.example")
    assert parse_received_spf("   ") == (None, None)
