"""Received-chain timing checks (RCV_*)."""

from __future__ import annotations

from phishlens.detectors.base import DetectorContext
from phishlens.detectors.findings import make_finding
from phishlens.models import Finding, ParsedEmail
from phishlens.utils.defang import defang_host

CLOCK_SKEW_SECONDS = 300  # backwards jumps smaller than this are ignored
MAX_DELAY_SECONDS = 24 * 3600


def _duration(seconds: float) -> str:
    seconds = abs(int(seconds))
    hours, rest = divmod(seconds, 3600)
    return f"{hours}h {rest // 60}m" if hours else f"{rest // 60}m {rest % 60}s"


class ReceivedChecks:
    id_prefix = "RCV"

    def run(self, email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
        out: list[Finding] = []
        for hop in email.received:
            delay = hop.delay_seconds
            if delay is None:
                continue
            where = f"hop {hop.index}"
            if hop.by_host:
                where += f" ({defang_host(hop.by_host)})"
            if delay < -CLOCK_SKEW_SECONDS:
                evidence = f"{where} is {_duration(delay)} earlier than the previous hop"
            elif delay > MAX_DELAY_SECONDS:
                evidence = f"{where} arrived {_duration(delay)} after the previous hop"
            else:
                continue
            out.append(make_finding("RCV_TIME_ANOMALY", evidence))
        return out
