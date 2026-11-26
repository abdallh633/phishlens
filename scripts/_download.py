"""Resumable HTTP download helper shared by download_data.py / download_eval.py.

Downloads only what the caller names (dataset archives from their official hosts); never a
URL found inside a dataset. Resumes with HTTP Range after a dropped connection and records the
file's SHA-256 next to it (``<file>.sha256``).
"""

from __future__ import annotations

import hashlib
import time
from pathlib import Path

import requests

CHUNK = 1 << 16
USER_AGENT = "phishlens-dataset-download/1.0"


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def download(url: str, dest: Path, *, attempts: int = 200, timeout: float = 60.0) -> str:
    """Download ``url`` to ``dest`` (resuming partial files); return the SHA-256."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    done_marker = dest.with_name(dest.name + ".sha256")
    if dest.exists() and done_marker.exists():
        digest = done_marker.read_text(encoding="utf-8").split()[0]
        if sha256_of(dest) == digest:
            print(f"already downloaded: {dest.name} (sha256 {digest})")
            return digest
    partial = dest.with_name(dest.name + ".part")
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    for attempt in range(1, attempts + 1):
        have = partial.stat().st_size if partial.exists() else 0
        headers = {"Range": f"bytes={have}-"} if have else {}
        try:
            with session.get(url, headers=headers, stream=True, timeout=timeout) as resp:
                if resp.status_code == 416:  # already complete
                    break
                if resp.status_code not in (200, 206):
                    raise RuntimeError(f"HTTP {resp.status_code} for {url}")
                mode = "ab" if resp.status_code == 206 else "wb"
                with partial.open(mode) as fh:
                    for block in resp.iter_content(CHUNK):
                        fh.write(block)
            break
        except (requests.RequestException, OSError) as exc:
            size = partial.stat().st_size if partial.exists() else 0
            print(f"  attempt {attempt}: {type(exc).__name__} at {size:,} bytes, retrying")
            time.sleep(min(30, 2 * attempt))
    else:
        raise RuntimeError(f"giving up on {url}")
    partial.replace(dest)
    digest = sha256_of(dest)
    done_marker.write_text(f"{digest}  {dest.name}\n", encoding="utf-8")
    print(f"downloaded {dest.name}: {dest.stat().st_size:,} bytes, sha256 {digest}")
    return digest
