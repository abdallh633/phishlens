"""Re-create ``samples/real/nazario-2024-057.eml`` from the Nazario phishing-2024 corpus.

    python scripts/sanitize_real_sample.py data/eval/nazario/phishing-2024.mbox [--check]

Source: José Nazario's phishing corpus, ``phishing-2024.mbox``, message index 57 (0-based,
X-UID 57). License CC BY 4.0 (https://monkey.org/~jose/phishing/). Sanitization:
- the corpus owner's mailbox and domain (recipient, Delivered-To, Reply-To, the URL fragment,
  the body text) become ``victim@example.org`` / ``example.org`` / ``victim``;
- the owner's receiving infrastructure (``imf22.b.hostedemail.com``) becomes
  ``mx.example.org``, and its private headers (X-HE-*, X-Rspamd-*, X-FDA, X-Stat-Signature,
  X-Spam-Status, Status, X-UID, ...) and its ARC signatures are removed;
- the attacker's infrastructure (sending domain, sending IP, the phishing-page URL) is kept
  **as found**, so the analysis and the threat-intel lookups can be reproduced. It is written
  defanged in every human-readable document. The file is a text file and is never rendered.
The DKIM signature no longer verifies after these edits (the signed To/body changed); the
receiving server's original Authentication-Results are kept, as an analyst would read them.
"""

from __future__ import annotations

import argparse
import mailbox
import re
import sys
from pathlib import Path

INDEX = 57
OUT = Path(__file__).resolve().parents[1] / "samples/real/nazario-2024-057.eml"
EXPECTED_SUBJECT = b"Subject: ACTION NEEDED ? Password Expiration Notification"
DROP = re.compile(
    rb"^(X-HE-[\w-]+|X-Rspamd-[\w-]+|X-Rspam-User|X-FDA|X-Stat-Signature|X-Spam-Status|"
    rb"Status|X-Status|X-Keywords|X-UID|ARC-Seal|ARC-Message-Signature):",
    re.IGNORECASE,
)
REPLACE = [
    (b"imf22.b.hostedemail.com", b"mx.example.org"),
    (b"jose@monkey.org", b"victim@example.org"),
    (b"monkey.org", b"example.org"),
    (b"jose", b"victim"),
]


def drop_headers(raw: bytes) -> bytes:
    head, sep, body = raw.partition(b"\n\n")
    out: list[bytes] = []
    skipping = False
    for line in head.split(b"\n"):
        if line[:1] in (b" ", b"\t"):
            if not skipping:
                out.append(line)
            continue
        skipping = bool(DROP.match(line))
        if not skipping:
            out.append(line)
    return b"\n".join(out) + sep + body


def sanitize(raw: bytes) -> bytes:
    raw = raw.replace(b"\r\n", b"\n")
    raw = drop_headers(raw)
    # quoted-printable soft line breaks can split the owner's domain: join them back first
    raw = raw.replace(b"monkey.or=\ng", b"monkey.org")
    for old, new in REPLACE:
        raw = raw.replace(old, new)
    leftovers = [w for w in (b"monkey", b"jose", b"hostedemail") if w in raw.lower()]
    if leftovers:
        raise SystemExit(f"sanitization incomplete, still contains: {leftovers}")
    return raw


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("mbox", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    box = mailbox.mbox(str(args.mbox), create=False)
    raw = box.get_bytes(list(box.iterkeys())[INDEX])
    if EXPECTED_SUBJECT not in raw:
        raise SystemExit("unexpected message at index 57: is this phishing-2024.mbox?")
    clean = sanitize(raw)
    if args.check:
        ok = OUT.is_file() and OUT.read_bytes() == clean
        print("up to date" if ok else "out of date")
        return 0 if ok else 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(clean)
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
