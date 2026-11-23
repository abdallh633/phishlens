"""Header extraction: multi-dict of all headers plus the key sender/recipient fields.

We deliberately work from ``Message.raw_items()`` (the raw source strings) instead of
``msg[name]``: with ``policy.default`` the structured header classes can raise on
malformed input, and phishing mail is frequently malformed on purpose.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.header import decode_header
from email.message import Message
from email.utils import getaddresses, parseaddr, parsedate_to_datetime

_FOLD_RE = re.compile(r"\r?\n[ \t]*")
_WS_RE = re.compile(r"[ \t]+")


def _fix_surrogates(value: str) -> str:
    """Undo surrogateescape from 8-bit header bytes: try UTF-8, fall back to latin-1."""
    try:
        value.encode("utf-8")
        return value
    except UnicodeEncodeError:
        raw = value.encode("utf-8", "surrogateescape")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("latin-1")


def _decode_bytes(chunk: bytes, charset: str | None) -> str:
    codec = charset or "ascii"
    try:
        return chunk.decode(codec)
    except LookupError:  # unknown charset label
        try:
            return chunk.decode("utf-8")
        except UnicodeDecodeError:
            return chunk.decode("latin-1")
    except UnicodeDecodeError:
        return chunk.decode(codec, errors="replace")


def decode_rfc2047(value: str) -> str:
    """Decode RFC 2047 encoded-words (``=?utf-8?b?...?=``). Never raises."""
    if "=?" not in value:
        return value
    try:
        parts = decode_header(value)
    except Exception:  # malformed encoded-word: keep the literal text
        return value
    out: list[str] = []
    for chunk, charset in parts:
        out.append(_decode_bytes(chunk, charset) if isinstance(chunk, bytes) else chunk)
    return "".join(out)


def clean_header_value(value: str) -> str:
    """Unfold, fix 8-bit bytes, decode encoded-words, and collapse whitespace."""
    value = _fix_surrogates(str(value))
    value = _FOLD_RE.sub(" ", value)
    value = decode_rfc2047(value)
    return _WS_RE.sub(" ", value).strip()


def collect_headers(msg: Message) -> dict[str, list[str]]:
    """All top-level headers as ``{lower-cased name: [values in order]}`` (headers repeat)."""
    headers: dict[str, list[str]] = {}
    for name, value in msg.raw_items():
        headers.setdefault(name.strip().lower(), []).append(clean_header_value(value))
    return headers


def _first(headers: dict[str, list[str]], name: str) -> str | None:
    values = headers.get(name)
    return values[0] if values else None


def _raw_first(msg: Message, name: str) -> str | None:
    """First raw (not RFC2047-decoded) value; address parsing must happen before decoding."""
    for key, value in msg.raw_items():
        if key.strip().lower() == name:
            return _FOLD_RE.sub(" ", _fix_surrogates(str(value))).strip()
    return None


def parse_address(raw_value: str | None) -> tuple[str | None, str | None]:
    """Split a raw address header into (display name, lower-cased address)."""
    if not raw_value:
        return None, None
    if "@" not in raw_value:
        # e.g. "From: Totally Legit Bank" — no address at all. (parseaddr would
        # otherwise return the first word as a bogus local-part address.)
        return (clean_header_value(raw_value) or None), None
    display, addr = parseaddr(raw_value)
    display = clean_header_value(display) if display else ""
    addr = addr.strip().lower()
    return (display or None), (addr or None)


def parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:  # pragma: no cover - older Pythons returned None
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


@dataclass
class HeaderSummary:
    subject: str = ""
    from_addr: str | None = None
    from_display: str | None = None
    reply_to: str | None = None
    return_path: str | None = None
    to: list[str] = field(default_factory=list)
    date: datetime | None = None
    message_id: str | None = None


def summarize_headers(msg: Message, headers: dict[str, list[str]]) -> HeaderSummary:
    from_display, from_addr = parse_address(_raw_first(msg, "from"))
    _, reply_to = parse_address(_raw_first(msg, "reply-to"))
    _, return_path = parse_address(_raw_first(msg, "return-path"))

    to: list[str] = []
    raw_to = [v for k, v in msg.raw_items() if k.strip().lower() == "to"]
    try:
        pairs = getaddresses([_fix_surrogates(str(v)) for v in raw_to])
    except Exception:  # pragma: no cover - getaddresses is very tolerant
        pairs = []
    for _name, addr in pairs:
        addr = addr.strip().lower()
        if addr and addr not in to:
            to.append(addr)

    message_id = _first(headers, "message-id")
    return HeaderSummary(
        subject=_first(headers, "subject") or "",
        from_addr=from_addr,
        from_display=from_display,
        reply_to=reply_to,
        return_path=return_path,
        to=to,
        date=parse_date(_first(headers, "date")),
        message_id=message_id.strip() if message_id else None,
    )


def domain_of(address: str | None) -> str | None:
    """Lower-cased domain of an address or bare domain.

    ``'Bob <bob@Example.com>'`` / ``'bob@example.com'`` / ``'example.com'`` → ``'example.com'``.
    """
    if not address:
        return None
    address = address.strip().strip("<>").strip()
    if "@" in address:
        address = address.rsplit("@", 1)[1]
    address = address.strip().strip(".").lower()
    return address or None
