"""Text / HTML body extraction with safe transfer-encoding and charset decoding."""

from __future__ import annotations

from dataclasses import dataclass
from email.message import Message

from bs4 import BeautifulSoup


@dataclass
class BodyParts:
    text: str
    html: str | None
    has_plain: bool  # False when ``text`` was derived from the HTML part


def decode_bytes(payload: bytes, charset: str | None) -> str:
    """Decode with the declared charset; unknown label → utf-8 → latin-1; bad bytes replaced."""
    codec = (charset or "utf-8").strip().strip('"').lower() or "utf-8"
    try:
        return payload.decode(codec)
    except LookupError:
        try:
            return payload.decode("utf-8")
        except UnicodeDecodeError:
            return payload.decode("latin-1")
    except UnicodeDecodeError:
        return payload.decode(codec, errors="replace")


def decode_part(part: Message) -> str:
    """Decode a leaf part's payload (base64 / quoted-printable handled by ``decode=True``)."""
    try:
        payload = part.get_payload(decode=True)
    except Exception:  # pragma: no cover - stdlib is tolerant, but be safe
        payload = None
    if not isinstance(payload, bytes):
        raw = part.get_payload()
        return raw if isinstance(raw, str) else ""
    try:
        charset = part.get_content_charset()
    except Exception:  # pragma: no cover
        charset = None
    return decode_bytes(payload, charset)


def is_attachment(part: Message) -> bool:
    try:
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
    except Exception:  # malformed parameters
        return False
    return disposition == "attachment" or bool(filename)


def html_to_text(html: str) -> str:
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "head"]):
        tag.decompose()
    return soup.get_text("\n", strip=True)


def extract_bodies(msg: Message) -> BodyParts:
    """Collect every inline ``text/plain`` and ``text/html`` leaf (multiple parts are joined)."""
    texts: list[str] = []
    htmls: list[str] = []
    for part in msg.walk():
        if part.is_multipart() or is_attachment(part):
            continue
        ctype = part.get_content_type()
        if ctype == "text/plain":
            texts.append(decode_part(part))
        elif ctype == "text/html":
            htmls.append(decode_part(part))

    html = "\n".join(htmls) if htmls else None
    if texts:
        return BodyParts(text="\n".join(texts), html=html, has_plain=True)
    return BodyParts(text=html_to_text(html) if html else "", html=html, has_plain=False)
