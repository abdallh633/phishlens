"""Sender-identity checks on From / Reply-To / Return-Path (HDR_*)."""

from __future__ import annotations

import re

from phishlens.detectors._domains import (
    brand_for_domain,
    brands_claimed_by,
    org_of,
    owns_domain,
    same_org,
)
from phishlens.detectors.base import DetectorContext
from phishlens.detectors.findings import make_finding
from phishlens.models import Finding, ParsedEmail
from phishlens.parser.headers import domain_of
from phishlens.utils.defang import defang_domain, defang_email, defang_text, looks_like_domain

# Addresses or domains written inside a display name ("support@paypal.com", "PayPal.com").
_DISPLAY_IOC_RE = re.compile(r"[\w.+-]+@(?:[\w-]+\.)+[\w-]{2,}|(?:[\w-]+\.)+[\w-]{2,}", re.UNICODE)


def _display_iocs(display: str) -> list[str]:
    out = []
    for m in _DISPLAY_IOC_RE.finditer(display):
        token = m.group(0).strip(".").lower()
        domain = domain_of(token)
        if domain and looks_like_domain(domain):
            out.append(token)
    return out


class HeaderChecks:
    id_prefix = "HDR"

    def run(self, email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
        from_addr = email.from_addr
        from_org = org_of(from_addr)
        out: list[Finding] = []
        if not from_addr or not from_org:
            return out
        shown_from = defang_domain(from_org)

        if email.reply_to and org_of(email.reply_to) and not same_org(email.reply_to, from_addr):
            out.append(
                make_finding(
                    "HDR_REPLYTO_MISMATCH",
                    f"Reply-To {defang_email(email.reply_to)} vs From {shown_from}",
                )
            )
        if (
            email.return_path
            and org_of(email.return_path)
            and not same_org(email.return_path, from_addr)
        ):
            out.append(
                make_finding(
                    "HDR_RETURNPATH_MISMATCH",
                    f"Return-Path {defang_email(email.return_path)} vs From {shown_from}",
                )
            )
        recipients = {o for o in (org_of(r) for r in email.to) if o}
        out.extend(self._display_name(email.from_display, from_org, ctx, recipients))
        return out

    def _display_name(
        self,
        display: str | None,
        from_org: str,
        ctx: DetectorContext,
        recipients: set[str] | None = None,
    ) -> list[Finding]:
        if not display:
            return []
        out: list[Finding] = []
        shown_name = defang_text(display)
        shown_from = defang_domain(from_org)

        # (a) an address / domain of another organisation inside the display name
        # An e-mail address of another org always counts. A bare domain counts when it is a
        # known brand ("PayPal.com Support") or the recipient's own domain ("example.com IT
        # Helpdesk" sent to you@example.com: internal impersonation), not product names
        # such as "CNET News.com" (Phase 5 evaluation, docs/evaluation.md).
        recipients = recipients or set()
        foreign = [
            ioc
            for ioc in _display_iocs(display)
            if not same_org(ioc, from_org)
            and ("@" in ioc or brand_for_domain(ioc, ctx) or org_of(ioc) in recipients)
        ]
        if foreign:
            out.append(
                make_finding(
                    "HDR_DISPLAYNAME_SPOOF",
                    f'display name "{shown_name}" shows {defang_email(foreign[0])} '
                    f"but From domain is {shown_from}",
                )
            )

        named = brands_claimed_by(display, ctx)  # ambiguous brand words need "Apple Support"
        # (b) a brand name whose legitimate domains do not include the From domain
        spoofed = [b for b in named if not owns_domain(b, from_org)]
        if spoofed and not foreign:
            out.append(
                make_finding(
                    "HDR_DISPLAYNAME_SPOOF",
                    f'display name "{shown_name}" but From domain is {shown_from} '
                    f"(not a {spoofed[0].key} domain)",
                )
            )
        if named and from_org in ctx.freemail:
            out.append(
                make_finding(
                    "HDR_FREEMAIL_BRAND",
                    f'display name "{shown_name}" ({named[0].key}) sent from {shown_from}',
                )
            )
        return out
