"""Load ``.eml`` files and orchestrate the full parse into a :class:`ParsedEmail`."""

from __future__ import annotations

import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path

from phishlens.models import ParsedEmail
from phishlens.parser.attachments import extract_attachments
from phishlens.parser.auth import parse_auth_results
from phishlens.parser.body import extract_bodies
from phishlens.parser.headers import collect_headers, summarize_headers
from phishlens.parser.qr import extract_qr_urls
from phishlens.parser.received import parse_received_chain
from phishlens.parser.urls import dedupe, extract_urls

MAX_EML_BYTES = 50 * 1024 * 1024
_HEADER_LINE_RE = re.compile(rb"^[!-9;-~]+:[ \t]?", re.MULTILINE)  # RFC 5322 field-name


class PhishLensParseError(Exception):
    """Raised for input that cannot be parsed as an email (missing, empty, not RFC 5322...)."""


def _looks_like_email(data: bytes) -> bool:
    head = data[:4096].lstrip(b"\r\n\t \xef\xbb\xbf")
    if b"\x00" in head:
        return False
    return bool(_HEADER_LINE_RE.match(head))


def read_eml_bytes(path: str | Path) -> bytes:
    p = Path(path)
    if not p.exists():
        raise PhishLensParseError(f"File not found: {p}")
    if not p.is_file():
        raise PhishLensParseError(f"Not a file: {p}")
    size = p.stat().st_size
    if size == 0:
        raise PhishLensParseError(f"File is empty: {p}")
    if size > MAX_EML_BYTES:
        raise PhishLensParseError(f"File too large ({size} bytes > {MAX_EML_BYTES}): {p}")
    try:
        data = p.read_bytes()
    except OSError as exc:
        raise PhishLensParseError(f"Cannot read {p}: {exc}") from exc
    if not _looks_like_email(data):
        kind = "a .eml file" if p.suffix.lower() == ".eml" else f"an email ({p.suffix or 'no ext'})"
        raise PhishLensParseError(f"{p.name} does not look like {kind}: no RFC 5322 headers")
    return data


def load_eml_bytes(data: bytes) -> EmailMessage:
    try:
        msg = BytesParser(policy=policy.default).parsebytes(data)
    except Exception as exc:  # pragma: no cover - the stdlib parser is very tolerant
        raise PhishLensParseError(f"Unparseable email: {exc}") from exc
    if not isinstance(msg, EmailMessage):  # pragma: no cover - policy.default guarantees it
        raise PhishLensParseError("Parser did not return an EmailMessage")
    return msg


def load_eml(path: str | Path) -> EmailMessage:
    """Read and parse an ``.eml`` file with ``policy.default``.

    Files with another extension are accepted only if their content starts with
    RFC 5322 headers; otherwise :class:`PhishLensParseError` is raised.
    """
    return load_eml_bytes(read_eml_bytes(path))


def parse_message(msg: EmailMessage) -> ParsedEmail:
    """Run every parser stage on an already-loaded message."""
    headers = collect_headers(msg)
    summary = summarize_headers(msg, headers)
    bodies = extract_bodies(msg)
    urls = extract_urls(bodies.text if bodies.has_plain else None, bodies.html)
    urls = dedupe(urls + extract_qr_urls(msg))
    return ParsedEmail(
        subject=summary.subject,
        from_addr=summary.from_addr,
        from_display=summary.from_display,
        reply_to=summary.reply_to,
        return_path=summary.return_path,
        to=summary.to,
        date=summary.date,
        message_id=summary.message_id,
        headers=headers,
        auth=parse_auth_results(headers),
        received=parse_received_chain(headers.get("received", [])),
        body_text=bodies.text,
        body_html=bodies.html,
        urls=urls,
        attachments=extract_attachments(msg),
    )


def parse_email(path: str | Path) -> ParsedEmail:
    """Parse an ``.eml`` file into a :class:`ParsedEmail`.

    Raises :class:`PhishLensParseError` for unusable input; any unexpected internal error
    is also wrapped so callers (CLI, batch mode) only ever see one exception type.
    """
    msg = load_eml(path)
    try:
        return parse_message(msg)
    except PhishLensParseError:  # pragma: no cover
        raise
    except Exception as exc:  # pragma: no cover - defensive: never crash on bad input
        raise PhishLensParseError(f"Failed to parse {path}: {exc!r}") from exc
