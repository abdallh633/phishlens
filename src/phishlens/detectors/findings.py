"""Single table of Finding definitions (PLAN §6): metadata only, no points.

Points live in ``scoring/weights.yaml`` (the only source); ``make_finding`` fills
``Finding.score`` from the bundled weights, and the CLI re-weighs findings when a custom
``--weights`` file is used. ``docs/detections.md`` is generated from this table plus the
weights by ``scripts/gen_detection_docs.py``.
"""

from __future__ import annotations

from dataclasses import dataclass

from phishlens.models import Finding, Severity

SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class FindingDef:
    id: str
    title: str
    severity: Severity
    category: str
    attack_id: str | None
    logic: str
    fp_note: str
    example: str


_DEFS: tuple[FindingDef, ...] = (
    # ------------------------------------------------------------------ auth
    FindingDef(
        "AUTH_SPF_FAIL", "SPF failed", "high", "auth", "T1566",
        "Authentication-Results (or Received-SPF) reports `spf=fail`.",
        "Forwarded mail and misconfigured SPF records fail without being malicious.",
        "spf=fail for smtp.mailfrom paypa1-account[.]com",
    ),
    FindingDef(
        "AUTH_SPF_SOFTFAIL", "SPF soft-failed", "medium", "auth", "T1566",
        "SPF result is `softfail` (`~all`).",
        "Many domains publish `~all` and soft-fail on forwarding.",
        "spf=softfail for smtp.mailfrom paypa1-account[.]com",
    ),
    FindingDef(
        "AUTH_DKIM_FAIL", "DKIM signature failed", "high", "auth", "T1566",
        "DKIM result is `fail` (no passing signature).",
        "Mailing lists that rewrite the body or subject break DKIM signatures.",
        "dkim=fail for header.d bad[.]example",
    ),
    FindingDef(
        "AUTH_DMARC_FAIL", "DMARC failed", "high", "auth", "T1566",
        "DMARC result is `fail`: neither SPF nor DKIM aligned with the From domain.",
        "Rare for legitimate bulk senders; usually a forwarding or third-party sender setup.",
        "dmarc=fail for header.from paypa1-account[.]com",
    ),
    FindingDef(
        "AUTH_MISSING", "No authentication results", "medium", "auth", None,
        "SPF, DKIM and DMARC are all missing or `none`.",
        "Internal mail and exported test messages often carry no Authentication-Results.",
        "no SPF, DKIM or DMARC result in the headers",
    ),
    FindingDef(
        "AUTH_DKIM_DOMAIN_MISALIGNED", "DKIM domain not aligned with From", "low", "auth",
        None,
        "DKIM passed, but the signing domain `d=` is a different organisation than From.",
        "Common for ESPs (SendGrid, Mailchimp) signing with their own domain.",
        "DKIM d=sendgrid[.]net passed, From domain is example[.]com",
    ),
    # ------------------------------------------------------------------ headers
    FindingDef(
        "HDR_REPLYTO_MISMATCH", "Reply-To differs from From", "medium", "header",
        "T1566",
        "Reply-To is present and belongs to a different organisation than From.",
        "Ticketing systems and newsletters sometimes reply to a separate support domain.",
        "Reply-To help@paypal-resolution-center[.]com vs From paypa1-account[.]com",
    ),
    FindingDef(
        "HDR_RETURNPATH_MISMATCH", "Return-Path differs from From", "low", "header", None,
        "Return-Path (envelope sender) belongs to a different organisation than From.",
        "Very common for legitimate ESPs that handle bounces (e.g. sendgrid.net) — hence `low`.",
        "Return-Path bounces@sendgrid[.]net vs From example[.]com",
    ),
    FindingDef(
        "HDR_DISPLAYNAME_SPOOF", "Display name impersonates another sender", "high",
        "header", "T1566",
        "(a) the display name contains an e-mail address of another organisation, or a bare "
        "domain that is a known brand's or the recipient's own (internal impersonation: "
        "\"example.com IT Helpdesk\" to you@example.com), or "
        "(b) it names a brand (brands.yaml) but From is not one of that brand's domains. "
        "For `ambiguous` brands (common words: Apple, Chase, Visa, …) case (b) needs the "
        "display name to be the brand alone or brand + service word (support, id, account, "
        "security, billing, team, service): \"Apple Support\" fires, \"Big Apple Bakery\" "
        "does not.",
        "Senders whose display name mentions a brand they resell or partner with.",
        'display name "PayPal" but From domain is paypa1-account[.]com (not a paypal domain)',
    ),
    FindingDef(
        "HDR_FREEMAIL_BRAND", "Brand name sent from free webmail", "medium", "header",
        "T1566",
        "The display name claims a brand (same ambiguous-brand rule as HDR_DISPLAYNAME_SPOOF) "
        "and the From domain is a freemail provider.",
        "Small businesses sometimes use Gmail with their brand name in the display name.",
        'display name "Netflix Billing" sent from gmail[.]com',
    ),
    FindingDef(
        "RCV_TIME_ANOMALY", "Received timestamps are inconsistent", "low", "header", None,
        "A hop is more than 300 s earlier than the previous hop, or a hop delay exceeds 24 h.",
        "Clock skew on internal relays and delayed queues on greylisting servers.",
        "hop 3 (relay[.]example[.]net) is 2h 0m earlier than the previous hop",
    ),
    # ------------------------------------------------------------------ urls
    FindingDef(
        "URL_TEXT_MISMATCH", "Link text shows a different domain than its target", "high",
        "url", "T1566.002",
        "Anchor text looks like a URL/domain (valid public suffix) and its organisation "
        "differs from the real (unwrapped) link target. Downgraded to `info`/0 when DMARC "
        "passed, the text shows the From organisation, and the target is an ESP click "
        "tracker (esp_trackers.txt).",
        "Click trackers not in esp_trackers.txt, or in mail that fails DMARC.",
        'link text "hxxps://paypal[.]com" → actually goes to secure-login[.]paypa1-account[.]com',
    ),
    FindingDef(
        "URL_IP_HOST", "URL uses a raw IP address", "medium", "url", "T1566.002",
        "The URL host is an IPv4/IPv6 literal.",
        "Internal tools and IoT/admin links legitimately use IPs.",
        "hxxp://203[.]0[.]113[.]50/collect.php",
    ),
    FindingDef(
        "URL_SHORTENER", "URL shortener", "low", "url", "T1566.002",
        "The URL's registered domain is in shorteners.txt.",
        "Social media and marketing mail use shorteners routinely.",
        "hxxps://bit[.]ly/3xYz",
    ),
    FindingDef(
        "URL_PUNYCODE", "Internationalised (punycode) domain", "high", "url",
        "T1566.002",
        "A host label starts with `xn--` or the host contains non-ASCII characters.",
        "Legitimate IDNs in non-Latin scripts (e.g. Arabic or Cyrillic country domains).",
        "hxxps://xn--pypal-4ve[.]com/login",
    ),
    FindingDef(
        "URL_LOOKALIKE", "Domain imitates a known brand", "high", "url", "T1566.002",
        "For URL, From and Reply-To domains that are not a brand's own: after homoglyph "
        "normalisation a label is within Damerau-Levenshtein distance 1–2 of a brand label "
        "(labels ≥ 5 chars; distance 2 only for labels ≥ 8), or a brand name appears as a "
        "`-`/`.`-separated token of the host (a brand token only in a subdomain of an "
        "unrelated org also needs a phishing token). `ambiguous` brands (common words) match "
        "by token or distance only when the host also has a phishing token (login, signin, secure, "
        "verify, account, support, update, billing, id, auth, wallet, recovery); homoglyph "
        "matches always fire. A brand-token match on a URL in mail DMARC-authenticated as "
        "that same brand is downgraded to `info`/0 (likely the brand's marketing domain); "
        "homoglyph / edit-distance matches are never downgraded.",
        "Partner domains containing a brand token; ordinary words close to a brand name.",
        "paypa1-account[.]com resembles paypal[.]com (identical after homoglyph "
        "normalization; raw edit distance 1)",
    ),
    FindingDef(
        "URL_SUSPICIOUS_TLD", "Suspicious top-level domain", "low", "url", None,
        "The host's TLD is in suspicious_tlds.txt (heuristic, tunable).",
        "Many legitimate sites use .xyz, .top, .link and similar.",
        "hxxps://login-verify[.]xyz/ (TLD .xyz)",
    ),
    FindingDef(
        "URL_FORM_ACTION", "HTML form posts to an external domain", "high", "url",
        "T1566.002",
        "An HTML `<form action>` in the body is absolute, points to a different organisation "
        "than From, and the form can carry credentials: `method=post`, or a password / "
        "login-like input. GET search boxes (common in newsletters) are not reported.",
        "Surveys and unsubscribe forms hosted by a third-party provider.",
        "form posts to hxxp://203[.]0[.]113[.]50/collect.php (From docs-portal[.]example[.]net)",
    ),
    FindingDef(
        "URL_QR_CODE", "URL hidden in a QR code", "medium", "url", "T1566.002",
        "A URL was decoded from an image QR code. `info`/0 pts when it points to the From "
        "organisation.",
        "Event tickets, invoices and MFA enrolment mail legitimately contain QR codes.",
        "QR code → hxxps://mfa-reset[.]example[.]net/k (From example[.]com)",
    ),
    FindingDef(
        "URL_DATA_URI_HTML", "Clickable data:text/html link", "medium", "url",
        "T1027.006",
        "An `<a href>` holds a `data:text/html` URI (a phishing page embedded in the link).",
        "Very rare in legitimate mail.",
        "link to data:text/html;base64,<5120 chars omitted>",
    ),
    FindingDef(
        "URL_ABUSED_HOSTING", "Link to a commonly abused hosting service", "low", "url",
        "T1566.002",
        "A body URL or form action points to a free hosting / form / storage service often "
        "abused for phishing (intel_never_allowlist.txt: Google Forms/Sites/Drive, Firebase, "
        "MS Forms, Azure Blob, SharePoint, Cloudflare Pages/Workers/R2, Netlify, Vercel, "
        "GitHub Pages, IPFS, …), unless the sender is that platform's own DMARC-authenticated "
        "domain (or, for SharePoint, its own tenant). These URLs are always sent to intel, "
        "even when the platform's domain is allowlisted.",
        "Companies that really share documents or surveys through these services.",
        "hxxps://docs[.]google[.]com/forms/d/e/x/viewform is hosted on Google Forms",
    ),
    FindingDef(
        "ML_URL_PHISHY", "ML model: URL looks like phishing", "high", "url", "T1566.002",
        "The lexical URL model (docs/ml-model.md) gives a phishing probability >= the "
        "`high` threshold (validation FPR <= 1%), or `medium` between the two thresholds "
        "(validation FPR <= 5%). Scored: body URLs, form actions and QR-code URLs, except "
        "allowlisted orgs and the authenticated sender brand's own domains. It shares the "
        "`url` category on purpose (correlated with the URL heuristics).",
        "Long, token-heavy legitimate links (tracking, SSO, document portals); the model is "
        "lexical only and never sees the page.",
        "ML model: 0.93 phishing probability for "
        "hxxps://secure-login[.]paypa1-account[.]com/verify (threshold 0.87)",
    ),
    # ------------------------------------------------------------------ attachments
    FindingDef(
        "ATT_DOUBLE_EXT", "Executable hidden behind a double extension", "critical",
        "attachment", "T1566.001",
        "File name ends in a decoy extension followed by an executable one "
        "(`invoice.pdf.exe`). Supersedes ATT_EXECUTABLE for the same file.",
        "Practically none.",
        "invoice.pdf.exe (decoy .pdf, real .exe)",
    ),
    FindingDef(
        "ATT_EXECUTABLE", "Executable or script attachment", "high", "attachment",
        "T1566.001",
        "The attachment (or a member of a ZIP attachment) has an executable/script/container "
        "extension (exe, scr, js, vbs, hta, lnk, iso, img, one, …).",
        "IT departments sending installers or scripts; disk images from vendors.",
        "statement.zip contains invoice.exe (inside archive)",
    ),
    FindingDef(
        "ATT_TYPE_MISMATCH", "Attachment type does not match its declared type", "medium",
        "attachment", "T1566.001",
        "Declared MIME type and magic-byte type belong to different families.",
        "Mail clients that label everything with a guessed type.",
        "invoice.pdf declared application/pdf, detected application/x-dosexec",
    ),
    FindingDef(
        "ATT_MACRO", "Office document with VBA macros", "high", "attachment",
        "T1566.001",
        "oletools finds VBA macros. Without oletools: an OOXML file contains `vbaProject.bin`, "
        "or (heuristic `ole_string_scan`) an OLE2 file contains the `_VBA_PROJECT` stream "
        "name or `Attribute VB_Name`. Escalated to `critical` when oletools reports "
        "auto-exec keywords (AutoOpen, Document_Open, Workbook_Open, …).",
        "Finance spreadsheets with legitimate internal macros.",
        "report.docm contains VBA macros (vbaProject.bin member)",
    ),
    FindingDef(
        "ATT_HTML_SMUGGLING", "HTML attachment with smuggling techniques", "high",
        "attachment", "T1027.006",
        "An HTML attachment matches ≥ 2 indicators: atob(, new Blob(, createObjectURL, "
        "msSaveOrOpenBlob, a download attribute, click() on a created element, location set "
        "to a blob, a base64 run > 2000 chars.",
        "Web apps exported to HTML that build downloads client-side.",
        "payment.html: atob(, new Blob(, createObjectURL",
    ),
    FindingDef(
        "ATT_HTML_CREDENTIAL_FORM", "HTML attachment with a login form", "high",
        "attachment", "T1566.001",
        "An HTML attachment contains a `<form>` with a password input (local phishing page).",
        "Very rare in legitimate mail.",
        "secure-message.html has a password form posting to hxxps://collect[.]example[.]net/p",
    ),
    FindingDef(
        "ATT_ENCRYPTED_ARCHIVE", "Password-protected archive", "medium", "attachment",
        "T1566.001",
        "A ZIP entry has the encryption flag set (content cannot be scanned). The evidence "
        "notes when the body mentions a password.",
        "Organisations that encrypt sensitive documents by policy.",
        "statement.zip is encrypted; the body mentions a password",
    ),
    # ------------------------------------------------------------------ content
    FindingDef(
        "CNT_URGENCY", "Urgent or threatening language", "low", "content", None,
        "Subject + body contain urgency phrases from keywords.yaml (English and Arabic).",
        "Genuine security notices and payment reminders.",
        'urgency phrases: "action required", "unusual activity"',
    ),
    FindingDef(
        "CNT_CREDENTIAL_REQUEST", "Asks for credentials or account verification", "medium",
        "content", None,
        "Subject + body contain credential-request phrases from keywords.yaml.",
        "Real password-reset mail requested by the user.",
        'credential phrases: "verify your account", "confirm your identity"',
    ),
    FindingDef(
        "CNT_PAYMENT_REQUEST", "Asks for gift cards, a payment or new bank details", "medium",
        "content", "T1656",
        "Subject + body contain business-email-compromise payment phrases from keywords.yaml "
        "(gift cards, changed bank details, an urgent wire transfer).",
        "Genuine supplier notices about changed bank details; gift-card marketing.",
        'payment phrases: "gift cards", "send me the codes"',
    ),
    # ------------------------------------------------------------------ intel
    FindingDef(
        "INTEL_VT_MALICIOUS", "VirusTotal: flagged malicious", "critical", "intel", None,
        "≥ 3 VirusTotal engines flag the URL / domain / IP / file hash (lookup only; nothing "
        "is ever submitted).",
        "Shared hosting or parked domains with a bad neighbour; stale verdicts.",
        "VirusTotal: 7/94 engines flag hxxps://secure-login[.]paypa1-account[.]com/verify "
        "(origin: html_href)",
    ),
    FindingDef(
        "INTEL_VT_SUSPICIOUS", "VirusTotal: flagged suspicious", "medium", "intel", None,
        "1–2 VirusTotal engines flag the IOC as malicious, or ≥ 1 as suspicious.",
        "A single over-eager engine; newly registered but benign domains.",
        "VirusTotal: 1/93 engines flag new-shop[.]example (origin: html_href)",
    ),
    FindingDef(
        "INTEL_URLHAUS_HIT", "Listed in URLhaus", "critical", "intel", None,
        "abuse.ch URLhaus has the URL, host or payload hash on record (`query_status: ok`).",
        "Compromised legitimate sites stay listed after clean-up (check url_status).",
        "URLhaus: listed hxxp://203[.]0[.]113[.]9/bins/a.exe (online, malware_download, "
        "tags: emotet) (origin: html_href)",
    ),
    FindingDef(
        "INTEL_MALWAREBAZAAR_HIT", "Attachment hash known to MalwareBazaar", "critical",
        "intel", None,
        "abuse.ch MalwareBazaar knows the attachment's SHA-256 (`query_status: ok`).",
        "Practically none: MalwareBazaar only holds malware samples.",
        "MalwareBazaar: 275a021b… is AgentTesla (exe) (origin: attachment invoice.exe)",
    ),
    # ------------------------------------------------------------------ meta
    FindingDef(
        "DETECTOR_ERROR", "A detector crashed", "info", "meta", None,
        "A detector raised an exception; the run continued without it.",
        "Not a phishing signal — report it as a bug.",
        "UrlChecks failed: ValueError",
    ),
)  # fmt: skip

FINDING_DEFS: dict[str, FindingDef] = {d.id: d for d in _DEFS}


def make_finding(
    finding_id: str,
    evidence: str,
    *,
    severity: Severity | None = None,
    score: int | None = None,
) -> Finding:
    """Build a Finding from the table (severity/score overridable, e.g. QR info, macro crit).

    The score comes from the bundled weights for the effective severity (``info`` → 0).
    """
    from phishlens.scoring.weights import default_weights  # lazy: weights validates IDs here

    d = FINDING_DEFS[finding_id]
    effective: Severity = severity or d.severity
    if score is None:
        score = default_weights().points_for(d.id, effective)
    return Finding(
        id=d.id,
        title=d.title,
        severity=effective,
        score=score,
        evidence=evidence,
        category=d.category,
        attack_id=d.attack_id,
    )


class FindingCollector:
    """Collects findings, keeping one per (finding ID, offending IOC)."""

    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self._seen: set[tuple[str, str]] = set()

    def add(
        self,
        finding_id: str,
        key: str,
        evidence: str,
        *,
        severity: Severity | None = None,
        score: int | None = None,
    ) -> None:
        if (finding_id, key) in self._seen:
            return
        self._seen.add((finding_id, key))
        self.findings.append(make_finding(finding_id, evidence, severity=severity, score=score))


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Most severe first, then by ID (stable for equal keys)."""
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.id))
