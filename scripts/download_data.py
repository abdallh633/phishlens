"""Download the PhiUSIIL Phishing URL Dataset into data/raw/ (gitignored; never committed).

    python scripts/download_data.py

Source: UCI Machine Learning Repository, dataset 967 — PhiUSIIL Phishing URL Dataset
(Prasad & Chandra, 2024), CC BY 4.0. The archive's SHA-256 is printed and stored in
``data/raw/phiusiil.zip.sha256``; training records it in the model manifest.
"""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _download import download  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
URL = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"


def main() -> int:
    archive = RAW / "phiusiil.zip"
    download(URL, archive)
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            name = Path(info.filename).name
            if name.lower().endswith(".csv") and not info.is_dir():
                target = RAW / name
                if not target.exists():
                    target.write_bytes(zf.read(info))  # CSV only; nothing executable
                print(f"extracted {target.relative_to(ROOT)} ({target.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
