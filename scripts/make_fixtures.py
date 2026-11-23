"""Regenerate the binary test fixtures in tests/fixtures/.

Everything here is harmless crafted bytes: the "executable" is just the two-byte ``MZ``
signature followed by padding and a text marker (it cannot run), and the "encrypted"
ZIP only has the encryption flag bit set on a plain-text entry.

    python scripts/make_fixtures.py
"""

from __future__ import annotations

import base64
import io
import textwrap
import zipfile
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "fixtures"


def b64(data: bytes) -> str:
    return "\n".join(textwrap.wrap(base64.b64encode(data).decode("ascii"), 76))


def fake_pe() -> bytes:
    return b"MZ" + b"\x00" * 62 + b"PhishLens harmless test bytes - not an executable.\n"


def flagged_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("statement.txt", "harmless placeholder text\n")
    data = bytearray(buf.getvalue())
    # Set general-purpose bit 0 ("encrypted") in the local and central headers.
    local = data.find(b"PK\x03\x04")
    central = data.find(b"PK\x01\x02")
    data[local + 6] |= 0x01
    data[central + 8] |= 0x01
    return bytes(data)


def attachment_email(subject: str, body: str, filename: str, ctype: str, data: bytes) -> bytes:
    return f"""From: Accounts <accounts@billing.example.net>
To: victim@example.com
Subject: {subject}
Date: Wed, 13 Nov 2024 09:30:00 +0000
Message-ID: <{filename.replace(" ", "")}@billing.example.net>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="MIX"

--MIX
Content-Type: text/plain; charset=utf-8

{body}

--MIX
Content-Type: {ctype}; name="{filename}"
Content-Disposition: attachment; filename="{filename}"
Content-Transfer-Encoding: base64

{b64(data)}
--MIX--
""".encode()


BAD_CHARSET = (
    b"From: Billing <billing@example.com>\n"
    b"To: victim@example.com\n"
    b"Subject: Caf\xe9 invoice\n"
    b"Date: Thu, 14 Nov 2024 10:00:00 +0000\n"
    b"Message-ID: <badcs@example.com>\n"
    b"MIME-Version: 1.0\n"
    b'Content-Type: multipart/mixed; boundary="B1"\n'
    b"\n"
    b"--B1\n"
    b'Content-Type: text/plain; charset="x-bogus-charset"\n'
    b"Content-Transfer-Encoding: 8bit\n"
    b"\n"
    b"Unknown charset: caf\xe9 menu at http://www.example.com/menu\n"
    b"--B1\n"
    b'Content-Type: text/plain; charset="utf-8"\n'
    b"Content-Transfer-Encoding: 8bit\n"
    b"\n"
    b"Invalid utf-8: \xff\xfe ok\n"
    b"--B1--\n"
)


def main() -> None:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    (FIXTURES / "attachment_double_ext.eml").write_bytes(
        attachment_email(
            "Invoice #4471 overdue",
            "Please review the attached invoice today.",
            "invoice.pdf.exe",
            "application/pdf",
            fake_pe(),
        )
    )
    (FIXTURES / "attachment_zip_encrypted.eml").write_bytes(
        attachment_email(
            "Secure statement",
            "Your statement is attached. Archive password: 4471",
            "statement.zip",
            "application/zip",
            flagged_zip(),
        )
    )
    (FIXTURES / "bad_charset.eml").write_bytes(BAD_CHARSET)
    print(f"wrote fixtures to {FIXTURES}")


if __name__ == "__main__":
    main()
