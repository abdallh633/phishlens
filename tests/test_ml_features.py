"""Lexical URL features: hand-checked values and a stable, versioned order (no sklearn needed)."""

from __future__ import annotations

import pytest

from phishlens.ml.features import (
    DOMAIN_FEATURES,
    FEATURE_NAMES,
    FEATURE_SETS,
    FEATURE_VERSION,
    PATH_LENGTH_FEATURES,
    entropy,
    extract_features,
    feature_vector,
    normalize,
)


def test_feature_order_is_stable() -> None:
    assert FEATURE_VERSION == 1
    assert len(FEATURE_NAMES) == 57 == len(set(FEATURE_NAMES))
    assert FEATURE_NAMES[:4] == ("host_len", "longest_label_len", "host_dots", "host_hyphens")
    assert FEATURE_NAMES[-3:] == ("query_params", "path_depth", "path_entropy")
    assert list(extract_features("https://a.example.com/")) == list(FEATURE_NAMES)
    assert set(FEATURE_SETS["host_tokens"]) == set(FEATURE_NAMES) - set(PATH_LENGTH_FEATURES)


def test_entropy() -> None:
    assert entropy("") == 0.0
    assert entropy("aaaa") == 0.0
    assert entropy("aabb") == pytest.approx(1.0)
    assert entropy("abcd") == pytest.approx(2.0)


def test_normalize() -> None:
    assert normalize("  Bit.LY/3xYz ") == "http://bit.ly/3xYz"
    assert (
        normalize("HTTPS://User@WWW.Example.COM/Path?Q=1")
        == "https://User@www.example.com/Path?Q=1"
    )


def test_ip_host_port_and_double_slash() -> None:
    f = extract_features("http://203.0.113.5:8080/a//b")
    assert f["is_ip"] == 1.0 and f["nonstandard_port"] == 1.0
    assert f["double_slash_path"] == 1.0 and f["path_depth"] == 2.0
    assert f["host_len"] == 11.0 and f["host_digits"] == 8.0
    assert f["tld_other"] == 1.0 and f["subdomains"] == 0.0


def test_shortener() -> None:
    f = extract_features("bit.ly/3xYz")
    assert f["is_shortener"] == 1.0 and f["is_https"] == 0.0
    assert f["host_vowel_ratio"] == pytest.approx(1 / 5)  # b,i,t,l,y → one vowel


def test_punycode_and_tokens() -> None:
    f = extract_features("https://xn--pypal-4ve.com/login")
    assert f["is_idn"] == 1.0 and f["is_https"] == 1.0
    assert f["susp_tokens_path"] == 1.0 and f["tld_com"] == 1.0
    unicode_host = extract_features("https://раураl.com/")
    assert unicode_host["is_idn"] == 1.0


def test_brand_token_in_non_brand_domain() -> None:
    lure = extract_features("https://paypal-support.example.xyz/")
    assert lure["brand_token_nonbrand"] == 1.0
    assert lure["suspicious_tld"] == 1.0 and lure["tld_xyz"] == 1.0
    own = extract_features("https://www.paypal.com/signin")
    assert own["brand_token_nonbrand"] == 0.0
    assert extract_features("https://apple-pie.example.org/")["brand_token_nonbrand"] == 0.0


def test_lure_url_counts() -> None:
    f = extract_features("https://secure-login.paypa1-account.com/verify?id=8842&s=1")
    assert f["susp_tokens_host"] == 3.0  # secure, login, account
    assert f["susp_tokens_path"] == 1.0  # verify
    assert (f["query_params"], f["n_equals"], f["n_amp"], f["has_query"]) == (2.0, 2.0, 1.0, 1.0)
    assert f["subdomains"] == 1.0 and f["longest_label_len"] == 14.0


def test_malformed_urls_do_not_crash() -> None:
    for url in ("http://[::1", "http://a.example:99999/", "", "javascript:alert(1)", "::::"):
        values = extract_features(url)
        assert len(values) == len(FEATURE_NAMES)
    assert extract_features("http://a.example:99999/")["nonstandard_port"] == 1.0


def test_feature_vector_subset_order() -> None:
    names = ("is_https", "host_len")
    assert feature_vector("https://ab.example.com/", names) == [1.0, 14.0]


def test_registered_domain_features() -> None:
    f = extract_features("https://secure-login.paypa1-account.com/verify")
    assert (f["reg_len"], f["reg_hyphens"], f["reg_digits"]) == (14.0, 1.0, 1.0)
    assert f["reg_susp_tokens"] == 1.0  # "account"
    brand = extract_features("https://login.paypal-help.example.com/")  # reg label "example"
    assert brand["reg_brand_token"] == 0.0 and brand["brand_token_nonbrand"] == 1.0
    assert extract_features("https://paypal-help.com/")["reg_brand_token"] == 1.0


def test_www_is_ignored_and_domain_set_has_no_shortcuts() -> None:
    host_names = FEATURE_SETS["host"]
    with_www = feature_vector("https://www.example.com/", host_names)
    assert with_www == feature_vector("https://example.com/", host_names)
    domain = set(FEATURE_SETS["domain"])
    assert set(DOMAIN_FEATURES) <= domain
    assert not domain & {"is_https", "subdomains", "path_len", "has_query", "url_len"}
    assert "is_https" not in FEATURE_SETS["host"]
