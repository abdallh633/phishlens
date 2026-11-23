from __future__ import annotations

from pathlib import Path

import pytest

from phishlens.models import ParsedEmail
from phishlens.parser import PhishLensParseError, load_eml, parse_email
from phishlens.parser import loader


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(PhishLensParseError, match="not found"):
        parse_email(tmp_path / "nope.eml")


def test_directory_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(PhishLensParseError, match="Not a file"):
        load_eml(tmp_path)


def test_empty_file(tmp_path: Path) -> None:
    p = tmp_path / "empty.eml"
    p.write_bytes(b"")
    with pytest.raises(PhishLensParseError, match="empty"):
        parse_email(p)


def test_binary_non_eml_is_rejected(tmp_path: Path) -> None:
    p = tmp_path / "photo.png"
    p.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    with pytest.raises(PhishLensParseError, match="does not look like"):
        parse_email(p)


def test_text_without_headers_is_rejected(tmp_path: Path) -> None:
    p = tmp_path / "notes.eml"
    p.write_text("just some notes\nwithout any headers\n")
    with pytest.raises(PhishLensParseError, match=r"\.eml file"):
        parse_email(p)


def test_other_extension_with_headers_is_accepted(tmp_path: Path) -> None:
    p = tmp_path / "message.txt"
    p.write_bytes(b"From: a@example.com\nSubject: ok\n\nbody\n")
    email = parse_email(p)
    assert email.subject == "ok"


def test_too_large(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    p = tmp_path / "big.eml"
    p.write_bytes(b"From: a@example.com\n\n" + b"x" * 100)
    monkeypatch.setattr(loader, "MAX_EML_BYTES", 10)
    with pytest.raises(PhishLensParseError, match="too large"):
        parse_email(p)


def test_unreadable_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    p = tmp_path / "locked.eml"
    p.write_bytes(b"From: a@example.com\n\nbody\n")

    def boom(self: Path) -> bytes:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "read_bytes", boom)
    with pytest.raises(PhishLensParseError, match="Cannot read"):
        parse_email(p)


def test_malformed_never_crashes(parsed) -> None:
    email: ParsedEmail = parsed("malformed.eml")
    assert isinstance(email, ParsedEmail)
    assert email.date is None
    assert email.auth.spf is None
    assert email.received[0].from_host is None
    assert "garbled" in email.subject


@pytest.mark.parametrize(
    "name",
    [
        "auth_pass.eml",
        "auth_fail.eml",
        "no_auth.eml",
        "received_chain.eml",
        "html_mismatch.eml",
        "html_extras.eml",
        "multipart_alt.eml",
        "encoded_subject.eml",
        "bad_charset.eml",
        "attachment_double_ext.eml",
        "attachment_zip_encrypted.eml",
        "safelinks.eml",
        "malformed.eml",
    ],
)
def test_every_fixture_parses(parsed, name: str) -> None:
    email = parsed(name)
    assert isinstance(email, ParsedEmail)
    assert isinstance(email.headers, dict)
