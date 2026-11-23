from __future__ import annotations

from datetime import UTC, datetime

from phishlens.parser.received import (
    find_ips,
    is_public_ip,
    parse_received_chain,
    parse_received_header,
)


def test_chain_order_hosts_ips_and_delays(parsed) -> None:
    hops = parsed("received_chain.eml").received
    assert [h.index for h in hops] == [1, 2, 3, 4]

    origin, laptop, relay, edge = hops
    assert origin.from_host is None and origin.by_host == "10.0.0.5" and origin.ip is None
    assert laptop.from_host == "laptop.corp.local"
    assert laptop.ip is None  # 192.168.1.20 is private → skipped ...
    assert "192.168.1.20" in laptop.raw  # ... but kept in raw
    assert relay.ip == "198.51.100.23"
    assert relay.by_host == "mx-out.relay.example.org"
    assert edge.ip == "2001:db8::25"
    assert edge.by_host == "mx.example.net"

    assert origin.timestamp == datetime(2024, 11, 5, 8, 59, 58, tzinfo=UTC)
    assert [h.delay_seconds for h in hops] == [None, 2.0, 30.0, 10.0]


def test_single_hop(parsed) -> None:
    hops = parsed("auth_pass.eml").received
    assert len(hops) == 1
    assert hops[0].ip == "203.0.113.10"
    assert hops[0].delay_seconds is None


def test_backwards_time_gives_negative_delay() -> None:
    hops = parse_received_chain(
        [
            "from b.example ([198.51.100.2]) by c.example; Mon, 04 Nov 2024 09:00:00 +0000",
            "from a.example ([198.51.100.1]) by b.example; Mon, 04 Nov 2024 10:00:00 +0000",
        ]
    )
    assert hops[1].delay_seconds == -3600.0


def test_missing_timestamp_is_tolerated() -> None:
    hops = parse_received_chain(
        [
            "from c.example by d.example; Mon, 04 Nov 2024 10:00:10 +0000",
            "from b.example by c.example with SMTP",
            "from a.example by b.example; Mon, 04 Nov 2024 10:00:00 +0000",
        ]
    )
    assert hops[1].timestamp is None and hops[1].delay_seconds is None
    assert hops[2].delay_seconds == 10.0  # relative to the last hop that had a timestamp


def test_ip_only_taken_from_from_clause() -> None:
    hop = parse_received_header(
        "from host.example (unknown [10.1.1.1]) by mx.example (198.51.100.9) with SMTP; "
        "Mon, 04 Nov 2024 10:00:00 +0000"
    )
    assert hop.ip is None


def test_garbage_header() -> None:
    hop = parse_received_header("complete nonsense", 3)
    assert hop.index == 3
    assert (hop.from_host, hop.by_host, hop.ip, hop.timestamp) == (None, None, None, None)


def test_ip_helpers() -> None:
    assert find_ips("a 999.1.1.1 b 1.2.3.4 [IPv6:2001:db8::1] [not:ip]") == [
        "1.2.3.4",
        "2001:db8::1",
    ]
    assert is_public_ip("8.8.8.8")
    assert is_public_ip("203.0.113.5")  # documentation range kept for sanitized samples
    assert not is_public_ip("10.0.0.1")
    assert not is_public_ip("127.0.0.1")
    assert not is_public_ip("::ffff:192.168.0.1")
    assert not is_public_ip("fe80::1")
    assert not is_public_ip("nonsense")
