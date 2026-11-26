"""Regenerate the binary test fixtures in tests/fixtures/.

Everything here is harmless crafted bytes: the "executable" is just the two-byte ``MZ``
signature followed by padding and a text marker (it cannot run), the "encrypted" ZIP only
has the encryption flag bit set on a plain-text entry, the "macro" document carries a dummy
``vbaProject.bin`` with no VBA in it, and the "smuggling" page only *mimics* the JavaScript
patterns (it decodes a harmless sentence and never triggers a download).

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


FIXED_TIME = (2024, 11, 1, 0, 0, 0)  # deterministic ZIP timestamps → byte-stable fixtures


def plain_zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, data in members.items():
            zf.writestr(zipfile.ZipInfo(name, date_time=FIXED_TIME), data)
    return buf.getvalue()


def docm_with_dummy_macro() -> bytes:
    return plain_zip(
        {
            "[Content_Types].xml": b'<?xml version="1.0"?><Types/>',
            "word/document.xml": b'<?xml version="1.0"?><document>Quarterly report</document>',
            "word/vbaProject.bin": b"PhishLens dummy vbaProject.bin - contains no VBA code.\n",
        }
    )


INERT_SMUGGLING_HTML = b"""<!DOCTYPE html>
<html><head><title>Remittance advice</title></head><body>
<p>Loading your remittance document...</p>
<script>
// PhishLens test fixture: mimics HTML-smuggling patterns but carries no payload.
// The "payload" is the plain sentence "PhishLens inert test fixture" and nothing is clicked.
var data = atob("UGhpc2hMZW5zIGluZXJ0IHRlc3QgZml4dHVyZQ==");
var blob = new Blob([data], {type: "text/plain"});
var link = document.createElement("a");
link.href = URL.createObjectURL(blob);
link.download = "readme.txt";
</script>
</body></html>
"""

LOGIN_PAGE_HTML = b"""<!DOCTYPE html>
<html><head><title>Secure message</title></head><body>
<h2>Sign in to view your secure message</h2>
<form action="https://collect.example.net/p" method="post">
  <input type="email" name="u" placeholder="Email">
  <input type="password" name="p" placeholder="Password">
  <button type="submit">View document</button>
</form>
</body></html>
"""

# 1x1 transparent PNG (stands in for a QR image; tests inject a fake decoder).
TINY_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
)


def qr_email() -> bytes:
    return f"""From: IT Helpdesk <helpdesk@it-support.example.org>
To: victim@example.com
Subject: MFA re-enrolment required
Date: Sat, 16 Nov 2024 08:15:00 +0000
Message-ID: <mfa-4471@it-support.example.org>
MIME-Version: 1.0
Content-Type: multipart/related; boundary="REL"

--REL
Content-Type: text/html; charset=utf-8

<html><body><p>Scan the code below with your phone to keep MFA active.</p>
<img src="cid:qr4471"></body></html>

--REL
Content-Type: image/png
Content-ID: <qr4471>
Content-Disposition: inline
Content-Transfer-Encoding: base64

{b64(TINY_PNG)}
--REL--
""".encode()


def eicar() -> bytes:
    """The 68-byte EICAR anti-virus *test* string (harmless by design, every AV flags it).

    Built from pieces so this script itself is not mistaken for the test file.
    SHA-256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f.
    """
    parts = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*"]
    return "".join(parts).encode("ascii")


XSS = "<script>alert(1)</script>"
XSS_IMG = '"><img src=x onerror=alert(1)>'
TEMPLATE_INJECTION = "{{7*7}}"


def xss_email() -> bytes:
    """Attacker-controlled fields full of XSS / template-injection payloads (all inert text)."""
    from email.headerregistry import Address
    from email.message import EmailMessage
    from email.policy import SMTP

    msg = EmailMessage()
    msg["From"] = Address(display_name=f"{XSS_IMG} Support {TEMPLATE_INJECTION}",
                          addr_spec="support@xss-test.example.net")  # fmt: skip
    msg["To"] = "victim@example.com"
    msg["Subject"] = f"{XSS} Invoice {TEMPLATE_INJECTION} | {XSS_IMG}"
    msg["Date"] = "Mon, 18 Nov 2024 10:00:00 +0000"
    msg["Message-ID"] = "<xss-1@xss-test.example.net>"
    msg.set_content(f"Plain text with {XSS} and {TEMPLATE_INJECTION}.\n")
    msg.add_alternative(
        "<html><body>"
        '<a href="https://evil.xss-test.example.net/x">&lt;script&gt;alert(1)&lt;/script&gt; '
        f"{TEMPLATE_INJECTION}</a> "
        '<a href="https://evil.xss-test.example.net/y">'
        "&quot;&gt;&lt;img src=x onerror=alert(1)&gt;</a>"
        "</body></html>",
        subtype="html",
    )
    msg.add_attachment(
        b"harmless placeholder text\n",
        maintype="text",
        subtype="plain",
        filename=f"{XSS_IMG}{TEMPLATE_INJECTION}.txt",
    )
    return msg.as_bytes(policy=SMTP.clone(linesep="\n"))


def flagged_zip() -> bytes:
    data = bytearray(plain_zip({"statement.txt": b"harmless placeholder text\n"}))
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
    (FIXTURES / "qr_only.eml").write_bytes(qr_email())
    (FIXTURES / "html_smuggling.eml").write_bytes(
        attachment_email(
            "Remittance advice",
            "Please open the attached remittance advice.",
            "remittance.html",
            "text/html",
            INERT_SMUGGLING_HTML,
        )
    )
    (FIXTURES / "html_login_attachment.eml").write_bytes(
        attachment_email(
            "You have a secure message",
            "A secure message is waiting for you. Open the attachment to read it.",
            "secure-message.html",
            "text/html",
            LOGIN_PAGE_HTML,
        )
    )
    (FIXTURES / "docm_macro.eml").write_bytes(
        attachment_email(
            "Q3 report",
            "Attached is the Q3 report. Enable editing to see the figures.",
            "report.docm",
            "application/vnd.ms-word.document.macroEnabled.12",
            docm_with_dummy_macro(),
        )
    )
    (FIXTURES / "zip_with_exe.eml").write_bytes(
        attachment_email(
            "Shipment documents",
            "Your shipment documents are attached.",
            "shipment_docs.zip",
            "application/zip",
            plain_zip(
                {
                    "shipment_label.pdf.txt": b"harmless placeholder text\n",
                    "docs/invoice.exe": fake_pe(),
                }
            ),
        )
    )
    (FIXTURES / "encrypted_zip_password_in_body.eml").write_bytes(
        attachment_email(
            "Protected documents",
            "The attached archive is protected. Password: 7781",
            "secure_docs.zip",
            "application/zip",
            flagged_zip(),
        )
    )
    (FIXTURES / "eicar_attachment.eml").write_bytes(
        attachment_email(
            "Test file",
            "Attached is the standard EICAR anti-virus test file (harmless).",
            "eicar.com.txt",
            "text/plain",
            eicar(),
        )
    )
    (FIXTURES / "xss_payload.eml").write_bytes(xss_email())
    print(f"wrote fixtures to {FIXTURES}")


if __name__ == "__main__":
    main()
