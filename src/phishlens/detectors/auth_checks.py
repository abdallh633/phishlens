"""SPF / DKIM / DMARC verdict checks (AUTH_*)."""

from __future__ import annotations

from phishlens.detectors._domains import org_of, same_org
from phishlens.detectors.base import DetectorContext
from phishlens.detectors.findings import make_finding
from phishlens.models import Finding, ParsedEmail
from phishlens.parser.headers import domain_of
from phishlens.utils.defang import defang_domain


def _for(label: str, domain: str | None) -> str:
    return f" for {label} {defang_domain(domain)}" if domain else ""


class AuthChecks:
    id_prefix = "AUTH"

    def run(self, email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
        a = email.auth
        out: list[Finding] = []
        if a.spf == "fail":
            out.append(
                make_finding("AUTH_SPF_FAIL", "spf=fail" + _for("smtp.mailfrom", a.spf_domain))
            )
        elif a.spf == "softfail":
            out.append(
                make_finding(
                    "AUTH_SPF_SOFTFAIL", "spf=softfail" + _for("smtp.mailfrom", a.spf_domain)
                )
            )
        if a.dkim == "fail":
            out.append(
                make_finding("AUTH_DKIM_FAIL", "dkim=fail" + _for("header.d", a.dkim_domain))
            )
        if a.dmarc == "fail":
            out.append(
                make_finding("AUTH_DMARC_FAIL", "dmarc=fail" + _for("header.from", a.dmarc_domain))
            )
        if all(r in (None, "none") for r in (a.spf, a.dkim, a.dmarc)):
            out.append(make_finding("AUTH_MISSING", "no SPF, DKIM or DMARC result in the headers"))

        from_domain = domain_of(email.from_addr)
        if (
            a.dkim == "pass"
            and a.dkim_domain
            and from_domain
            and not same_org(a.dkim_domain, from_domain)
        ):
            out.append(
                make_finding(
                    "AUTH_DKIM_DOMAIN_MISALIGNED",
                    f"DKIM d={defang_domain(a.dkim_domain)} passed, "
                    f"From domain is {defang_domain(org_of(from_domain) or from_domain)}",
                )
            )
        return out
