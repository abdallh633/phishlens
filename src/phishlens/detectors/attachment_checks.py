"""Attachment findings (ATT_*), mapped from the flags/details the parser computed."""

from __future__ import annotations

import re

from phishlens.detectors.base import DetectorContext
from phishlens.detectors.findings import make_finding
from phishlens.models import Attachment, Finding, ParsedEmail
from phishlens.parser.attachments import extensions
from phishlens.utils.defang import defang_url

_PASSWORD_RE = re.compile(r"(?<!\w)(?:password|passcode|pwd|كلمة المرور|كلمة السر)(?!\w)", re.I)


def _names(value: object, limit: int = 3) -> str:
    """File names / keywords, joined. File names are not network IOCs, so they are shown
    as-is (``statement.zip`` would otherwise become ``statement[.]zip``)."""
    items = [str(v) for v in value] if isinstance(value, list) else []
    shown = ", ".join(items[:limit])
    return shown + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


def mentions_password(email: ParsedEmail) -> bool:
    return bool(_PASSWORD_RE.search(f"{email.subject}\n{email.body_text}"))


def check_attachment(att: Attachment, email: ParsedEmail) -> list[Finding]:
    out: list[Finding] = []
    name = att.filename
    flags = set(att.flags)
    exts = extensions(att.filename)

    if "double_extension" in flags:
        out.append(make_finding("ATT_DOUBLE_EXT", f"{name} (decoy .{exts[-2]}, real .{exts[-1]})"))
    elif "executable_ext" in flags:
        out.append(make_finding("ATT_EXECUTABLE", f"{name} (.{exts[-1]})"))
    if "archive_executable" in flags:
        members = _names(att.details.get("archive_executables"))
        out.append(make_finding("ATT_EXECUTABLE", f"{name} contains {members} (inside archive)"))
    if "type_mismatch" in flags:
        out.append(
            make_finding(
                "ATT_TYPE_MISMATCH",
                f"{name} declared {att.content_type_declared}, "
                f"detected {att.content_type_detected}",
            )
        )
    if "encrypted_archive" in flags:
        note = "; the body mentions a password" if mentions_password(email) else ""
        out.append(make_finding("ATT_ENCRYPTED_ARCHIVE", f"{name} is encrypted{note}"))
    if "macro" in flags:
        out.append(_macro_finding(att, name))
    if "html_smuggling" in flags:
        indicators = _names(att.details.get("smuggling_indicators"), limit=8)
        out.append(make_finding("ATT_HTML_SMUGGLING", f"{name}: {indicators}"))
    if "html_credential_form" in flags:
        action = att.details.get("form_action")
        target = f" posting to {defang_url(str(action))}" if action else ""
        out.append(make_finding("ATT_HTML_CREDENTIAL_FORM", f"{name} has a password form{target}"))
    return out


def _macro_finding(att: Attachment, name: str) -> Finding:
    d = att.details
    autoexec = d.get("macro_autoexec")
    if d.get("macro_source") == "oletools":
        parts = [f"{d.get('macro_modules', 0)} VBA module(s)"]
        if autoexec:
            parts.append(f"auto-exec: {_names(autoexec, 5)}")
        if d.get("macro_suspicious"):
            parts.append(f"suspicious: {_names(d.get('macro_suspicious'), 5)}")
        evidence = f"{name} contains VBA macros ({'; '.join(parts)})"
    elif d.get("macro_source") == "ole_string_scan":
        evidence = f"{name} appears to contain VBA macros (OLE string scan, heuristic)"
    else:
        evidence = f"{name} contains VBA macros (vbaProject.bin member)"
    if autoexec:
        return make_finding("ATT_MACRO", evidence, severity="critical")
    return make_finding("ATT_MACRO", evidence)


class AttachmentChecks:
    id_prefix = "ATT"

    def run(self, email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
        out: list[Finding] = []
        for att in email.attachments:
            out.extend(check_attachment(att, email))
        return out
