"""Phishing-language checks on subject + body text (CNT_*)."""

from __future__ import annotations

import re

from phishlens.detectors.base import DetectorContext
from phishlens.detectors.findings import make_finding
from phishlens.models import Finding, ParsedEmail

MAX_PHRASES = 3

_GROUPS = (
    ("urgency", "CNT_URGENCY"),
    ("credential", "CNT_CREDENTIAL_REQUEST"),
    ("payment", "CNT_PAYMENT_REQUEST"),
)


def matched_phrases(text: str, phrases: tuple[str, ...]) -> list[str]:
    """Phrases found as whole words/phrases in ``text`` (already lower-cased), in list order."""
    found = []
    for phrase in phrases:
        if re.search(rf"(?<!\w){re.escape(phrase)}(?!\w)", text):
            found.append(phrase)
    return found


class ContentChecks:
    id_prefix = "CNT"

    def run(self, email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
        text = " ".join(f"{email.subject}\n{email.body_text}".lower().split())
        out: list[Finding] = []
        for group, finding_id in _GROUPS:
            hits = matched_phrases(text, ctx.keywords.get(group, ()))
            if hits:
                shown = ", ".join(f'"{h}"' for h in hits[:MAX_PHRASES])
                more = f" (+{len(hits) - MAX_PHRASES} more)" if len(hits) > MAX_PHRASES else ""
                out.append(make_finding(finding_id, f"{group} phrases: {shown}{more}"))
        return out
