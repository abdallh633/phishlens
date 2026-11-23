"""Optional QR-code ("quishing") URL extraction from image parts.

Requires the ``full`` extra (pyzbar + Pillow, and the native zbar library). When any of
these are missing the module degrades to returning ``[]`` and logs at debug level.
Images are decoded in memory only.
"""

from __future__ import annotations

import io
import logging
from collections.abc import Callable
from email.message import Message
from typing import Any

from phishlens.models import ExtractedURL
from phishlens.parser.urls import make_extracted_url

log = logging.getLogger(__name__)

# (image bytes) -> list of decoded QR payload strings
QRDecoder = Callable[[bytes], list[str]]

_MAX_IMAGE_BYTES = 10 * 1024 * 1024


def _load_backend() -> QRDecoder | None:  # pragma: no cover - needs native zbar
    try:
        from PIL import Image
        from pyzbar import pyzbar
    except Exception:  # ImportError, or OSError when libzbar is absent
        log.debug("pyzbar/Pillow not available: QR extraction disabled")
        return None

    def decode(data: bytes) -> list[str]:
        with Image.open(io.BytesIO(data)) as img:
            symbols: list[Any] = pyzbar.decode(img)
        return [
            s.data.decode("utf-8", errors="replace")
            for s in symbols
            if getattr(s, "type", "QRCODE") == "QRCODE"
        ]

    return decode


def qr_available() -> bool:
    return _load_backend() is not None


def _image_parts(msg: Message) -> list[bytes]:
    images: list[bytes] = []
    for part in msg.walk():
        if part.get_content_maintype() != "image":
            continue
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes) and 0 < len(payload) <= _MAX_IMAGE_BYTES:
            images.append(payload)
    return images


def extract_qr_urls(msg: Message, decoder: QRDecoder | None = None) -> list[ExtractedURL]:
    """Decode QR codes in image attachments / inline images into ``source="qr_code"`` URLs."""
    decoder = decoder or _load_backend()
    if decoder is None:
        return []
    out: list[ExtractedURL] = []
    for data in _image_parts(msg):
        try:
            payloads = decoder(data)
        except Exception as exc:  # corrupt image, decoder error: never crash the parse
            log.debug("QR decode failed: %s", exc)
            continue
        for payload in payloads:
            url = make_extracted_url(payload.strip(), "qr_code")
            if url:
                out.append(url)
    return out
