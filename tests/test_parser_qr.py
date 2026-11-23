from __future__ import annotations

import pytest

from phishlens.parser import qr
from phishlens.parser.loader import parse_message
from tests.conftest import msg_from_bytes

IMAGE_EMAIL = (
    b"From: a@example.com\nMIME-Version: 1.0\n"
    b'Content-Type: multipart/related; boundary="R"\n\n'
    b"--R\nContent-Type: text/html\n\n<p>Scan the code to keep your MFA active</p>\n"
    b"--R\nContent-Type: image/png\nContent-ID: <qr1>\nContent-Transfer-Encoding: base64\n\n"
    b"iVBORw0KGgoAAAANSUhEUg==\n"
    b"--R\nContent-Type: image/gif\nContent-Transfer-Encoding: base64\n\nR0lGODlh\n"
    b"--R--\n"
)


def test_no_backend_returns_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(qr, "_load_backend", lambda: None)
    assert qr.extract_qr_urls(msg_from_bytes(IMAGE_EMAIL)) == []
    assert qr.qr_available() is False


def test_decoder_urls_become_qr_code_source() -> None:
    calls: list[bytes] = []

    def fake_decoder(data: bytes) -> list[str]:
        calls.append(data)
        if data.startswith(b"GIF"):
            raise ValueError("corrupt image")
        return ["https://mfa-reset.example.net/k?id=1", "not a url"]

    urls = qr.extract_qr_urls(msg_from_bytes(IMAGE_EMAIL), decoder=fake_decoder)
    assert len(calls) == 2
    assert [(u.raw, u.source) for u in urls] == [
        ("https://mfa-reset.example.net/k?id=1", "qr_code")
    ]


def test_parse_message_includes_qr_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(qr, "_load_backend", lambda: lambda data: ["https://q.example.org/x"])
    email = parse_message(msg_from_bytes(IMAGE_EMAIL))
    assert [u.source for u in email.urls] == ["qr_code"]  # deduped across both images
