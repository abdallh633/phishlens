"""Received-header hop chain: hosts, sending IP, timestamps and inter-hop delays."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime

from phishlens.models import ReceivedHop
from phishlens.parser.headers import parse_date

_FROM_RE = re.compile(r"(?:^|\s)from\s+([^\s;()]+)", re.IGNORECASE)
_BY_RE = re.compile(r"(?:^|\s)by\s+([^\s;()]+)", re.IGNORECASE)
_BY_SPLIT_RE = re.compile(r"\sby\s", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:]*:[0-9a-fA-F:.]+)\]")
_COMMENT_RE = re.compile(r"\([^()]*\)")

# "Private" here = never routable on the internet. Documentation ranges (TEST-NET) are
# intentionally *not* listed so sanitised samples using 203.0.113.x still show an IP.
_NON_PUBLIC_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
]


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not any(ip in net for net in _NON_PUBLIC_NETS if net.version == ip.version)


def find_ips(text: str) -> list[str]:
    """All syntactically valid IPv4/IPv6 addresses in ``text``, in order of appearance."""
    found: list[tuple[int, str]] = []
    for m in _IPV4_RE.finditer(text):
        try:
            ipaddress.IPv4Address(m.group(0))
        except ValueError:
            continue
        found.append((m.start(), m.group(0)))
    for m in _IPV6_RE.finditer(text):
        try:
            found.append((m.start(), str(ipaddress.IPv6Address(m.group(1)))))
        except ValueError:
            continue
    return [ip for _, ip in sorted(found)]


def parse_received_header(value: str, index: int = 0) -> ReceivedHop:
    """Parse one Received header. Missing pieces become None; never raises."""
    body, _, date_part = value.rpartition(";")
    if not body:  # no ';' at all → no timestamp
        body, date_part = value, ""

    timestamp: datetime | None = parse_date(_COMMENT_RE.sub(" ", date_part).strip())

    from_m = _FROM_RE.search(body)
    by_m = _BY_RE.search(body)
    from_host = from_m.group(1).strip("[]").lower() if from_m else None
    by_host = by_m.group(1).strip("[]").lower() if by_m else None

    # The sending IP lives in the "from" clause; the "by" clause is the receiver.
    ip: str | None = None
    if from_m:
        from_clause = _BY_SPLIT_RE.split(body[from_m.start() :], maxsplit=1)[0]
        ip = next((a for a in find_ips(from_clause) if is_public_ip(a)), None)

    return ReceivedHop(
        index=index,
        from_host=from_host,
        by_host=by_host,
        ip=ip,
        timestamp=timestamp,
        delay_seconds=None,
        raw=value,
    )


def parse_received_chain(values: list[str]) -> list[ReceivedHop]:
    """Hops ordered origin → destination (reverse of header order) with delays filled in.

    ``delay_seconds`` is relative to the previous hop that had a timestamp; it may be
    negative when clocks / forged headers go backwards (flagged by Phase 2 detectors).
    """
    hops = [parse_received_header(v, i) for i, v in enumerate(reversed(values), start=1)]
    prev: datetime | None = None
    for hop in hops:
        if hop.timestamp is not None:
            if prev is not None:
                hop.delay_seconds = (hop.timestamp - prev).total_seconds()
            prev = hop.timestamp
    return hops
