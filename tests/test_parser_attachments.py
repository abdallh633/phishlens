from __future__ import annotations

import hashlib
import io
import zipfile

import pytest

from phishlens.parser.attachments import (
    build_attachment,
    compute_flags,
    detect_type_magic_bytes,
    extensions,
    extract_attachments,
    is_encrypted_zip,
    types_mismatch,
)
from tests.conftest import msg_from_bytes


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_double_extension_fixture(parsed) -> None:
    atts = parsed("attachment_double_ext.eml").attachments
    assert len(atts) == 1
    a = atts[0]
    assert a.filename == "invoice.pdf.exe"
    assert a.content_type_declared == "application/pdf"
    assert a.content_type_detected == "application/x-dosexec"
    assert set(a.flags) >= {"double_extension", "executable_ext", "type_mismatch"}
    assert a.size > 2
    assert len(a.sha256) == 64 and len(a.sha1) == 40 and len(a.md5) == 32


def test_encrypted_zip_fixture(parsed) -> None:
    a = parsed("attachment_zip_encrypted.eml").attachments[0]
    assert a.filename == "statement.zip"
    assert a.content_type_detected == "application/zip"
    assert "encrypted_archive" in a.flags
    assert "type_mismatch" not in a.flags


def test_hashes_are_correct() -> None:
    data = b"hello"
    a = build_attachment("x.txt", "text/plain", data)
    assert a.md5 == hashlib.md5(data).hexdigest()
    assert a.sha256 == hashlib.sha256(data).hexdigest()
    assert a.flags == []


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"%PDF-1.7 ...", "application/pdf"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 8, "application/x-ole-storage"),
        (b"MZ\x90\x00", "application/x-dosexec"),
        (b"\x7fELF\x02", "application/x-executable"),
        (b"\x89PNG\r\n\x1a\n....", "image/png"),
        (b"\xff\xd8\xff\xe0", "image/jpeg"),
        (b"GIF89a....", "image/gif"),
        (b"Rar!\x1a\x07\x00", "application/x-rar"),
        (b"7z\xbc\xaf\x27\x1c\x00", "application/x-7z-compressed"),
        (b"\x00" * 32769 + b"CD001", "application/x-iso9660-image"),
        (b"\xef\xbb\xbf  <!DOCTYPE html><html>", "text/html"),
        (b"<div>x</div><html>", "text/html"),
        (b"just text", "text/plain"),
        (b"\x00\x01\x02\x03", "application/octet-stream"),
        (b"\xff\xfe\xfd", "application/octet-stream"),
        (b"PK\x03\x04broken", "application/zip"),
    ],
)
def test_magic_bytes(data: bytes, expected: str) -> None:
    assert detect_type_magic_bytes(data) == expected


def test_ooxml_detection_and_flags() -> None:
    docx = _zip({"[Content_Types].xml": b"<x/>", "word/document.xml": b"<w/>"})
    mime = detect_type_magic_bytes(docx)
    assert mime.endswith("wordprocessingml.document")
    xlsx = _zip({"[Content_Types].xml": b"<x/>", "xl/workbook.xml": b"<w/>"})
    assert detect_type_magic_bytes(xlsx).endswith("spreadsheetml.sheet")
    other = _zip({"[Content_Types].xml": b"<x/>", "other/a.xml": b"<w/>"})
    assert detect_type_magic_bytes(other) == "application/zip"

    flags = compute_flags("report.docx", "application/msword", mime, docx)
    assert "office_ooxml" in flags
    assert "type_mismatch" in flags  # declared OLE family, detected OOXML
    assert not is_encrypted_zip(docx)


def test_ole_and_html_flags() -> None:
    ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 8
    assert "office_ole" in compute_flags(
        "a.doc", "application/msword", "application/x-ole-storage", ole
    )
    html_flags = compute_flags("payment.htm", "text/html", "text/html", b"<html>")
    assert "html_file" in html_flags and "type_mismatch" not in html_flags


def test_extensions_and_double_ext_padding() -> None:
    assert extensions("Invoice.PDF   .exe") == ["pdf", "exe"]
    assert extensions("noext") == []
    flags = compute_flags("photo.jpg.scr", "image/jpeg", "application/x-dosexec", b"MZ")
    assert flags[:3] == ["double_extension", "executable_ext", "type_mismatch"]
    # one extension only: executable but not double
    assert compute_flags("setup.exe", "application/octet-stream", "x", b"")[0] == "executable_ext"
    # two extensions but the first is not a decoy
    assert "double_extension" not in compute_flags("archive.tar.exe", "", "", b"")


def test_types_mismatch_rules() -> None:
    assert not types_mismatch("application/octet-stream", "application/x-dosexec")
    assert not types_mismatch("application/pdf", "text/plain")
    assert not types_mismatch("application/x-zip-compressed", "application/zip")
    assert not types_mismatch("image/jpg", "image/jpeg")
    assert types_mismatch("image/png", "application/x-dosexec")


def test_inline_filename_and_unnamed_and_rfc822() -> None:
    raw = (
        b"From: a@example.com\nMIME-Version: 1.0\n"
        b'Content-Type: multipart/mixed; boundary="X"\n\n'
        b"--X\nContent-Type: text/plain\n\nbody\n"
        b'--X\nContent-Type: image/png; name="logo.png"\n'
        b'Content-Disposition: inline; filename="logo.png"\n'
        b"Content-Transfer-Encoding: base64\n\niVBORw0KGgo=\n"
        b"--X\nContent-Type: application/octet-stream\nContent-Disposition: attachment\n\nraw\n"
        b"--X\nContent-Type: message/rfc822\nContent-Disposition: attachment\n\n"
        b"From: inner@example.com\nSubject: inner\n\ninner body\n"
        b"--X--\n"
    )
    atts = extract_attachments(msg_from_bytes(raw))
    names = [a.filename for a in atts]
    assert names == ["logo.png", "(unnamed)", "(unnamed)"]
    assert atts[0].content_type_detected == "image/png"
    assert atts[2].content_type_declared == "message/rfc822"
    assert atts[2].size > 0


def test_single_part_attachment_message() -> None:
    raw = (
        b"From: a@example.com\nContent-Type: application/pdf\n"
        b'Content-Disposition: attachment; filename="doc.pdf"\n'
        b"Content-Transfer-Encoding: base64\n\nJVBERi0xLjQ=\n"
    )
    atts = extract_attachments(msg_from_bytes(raw))
    assert [a.content_type_detected for a in atts] == ["application/pdf"]


def test_no_attachments(parsed) -> None:
    assert parsed("auth_pass.eml").attachments == []
