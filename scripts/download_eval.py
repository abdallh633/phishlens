"""Download the email evaluation corpora into data/eval/ (gitignored, UNTRUSTED).

    python scripts/download_eval.py

- SpamAssassin public corpus (benign): 20030228_easy_ham, 20030228_hard_ham.
  https://spamassassin.apache.org/old/publiccorpus/ — copyright stays with the senders.
- Jose Nazario phishing corpus (phishing): phishing-2024 (mbox), CC BY 4.0.
  https://monkey.org/~jose/phishing/

These are real emails: the phishing corpus contains live malicious links. PhishLens only ever
parses them in memory — it never visits a link or opens an attachment. Nothing here is
extracted to disk as individual files; evaluate.py reads the archives / mbox directly.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _download import download  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
EVAL = ROOT / "data" / "eval"
SPAMASSASSIN = "https://spamassassin.apache.org/old/publiccorpus/"
NAZARIO = "https://monkey.org/~jose/phishing/"

FILES = {
    "spamassassin/20030228_easy_ham.tar.bz2": SPAMASSASSIN + "20030228_easy_ham.tar.bz2",
    "spamassassin/20030228_hard_ham.tar.bz2": SPAMASSASSIN + "20030228_hard_ham.tar.bz2",
    "nazario/phishing-2024.mbox": NAZARIO + "phishing-2024",
}


def main() -> int:
    for rel, url in FILES.items():
        download(url, EVAL / rel)
    return 0


if __name__ == "__main__":
    sys.exit(main())
