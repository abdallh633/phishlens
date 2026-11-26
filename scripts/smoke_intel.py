"""One-off real-API smoke test for the threat-intel layer (needs keys in .env).

    python scripts/smoke_intel.py

Lookups only, nothing is visited or submitted:
1. EICAR test-file attachment hash (VirusTotal, URLhaus, MalwareBazaar).
2. example.com (domain + one URL) — should come back clean or unknown.
3. One URL from URLhaus's recent public list (the list comes from the abuse.ch API; the URL
   itself is never opened — it is only looked up by value).

Output is defanged; API keys are never printed. Uses --intel-wait 120 so the VirusTotal
4/min limit is respected rather than skipped.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

import requests

from phishlens.config import get_settings

ROOT = Path(__file__).resolve().parents[1]
RECENT = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1/"


def analyze(path: Path) -> None:
    print(f"\n$ phishlens analyze {path.name} --intel-wait 120 --max-lookups 4", flush=True)
    subprocess.run(
        [sys.executable, "-m", "phishlens.cli", "analyze", str(path), "--intel-wait", "120",
         "--max-lookups", "4"],
        check=False,
    )  # fmt: skip


PUBLIC_FEED = "https://urlhaus.abuse.ch/downloads/text_recent/"


def recent_urlhaus_url(key: str | None) -> str | None:
    """Newest URL on URLhaus: via the API with a key, else the public text feed.

    Either way the request goes to abuse.ch only; the listed URL itself is never opened.
    """
    if key:
        response = requests.get(RECENT, headers={"Auth-Key": key}, timeout=15)
        if response.status_code == 200:
            urls = response.json().get("urls") or []
            return str(urls[0]["url"]) if urls else None
        print(f"URLhaus recent list: HTTP {response.status_code}")
    response = requests.get(PUBLIC_FEED, timeout=30)
    if response.status_code != 200:
        print(f"URLhaus public feed: HTTP {response.status_code}")
        return None
    lines = [ln.strip() for ln in response.text.splitlines()]
    return next((ln for ln in lines if ln.startswith("http")), None)


def main() -> int:
    settings = get_settings()
    if settings.vt_api_key is None and settings.urlhaus_auth_key is None:
        print("Put VT_API_KEY and/or URLHAUS_AUTH_KEY in .env first (see .env.example).")
        return 1
    for name, key in (("VirusTotal", settings.vt_api_key), ("abuse.ch", settings.urlhaus_auth_key)):
        print(f"{name}: {'key configured' if key else 'no key - skipped'}")
    analyze(ROOT / "tests" / "fixtures" / "eicar_attachment.eml")
    analyze(ROOT / "tests" / "fixtures" / "auth_pass.eml")  # example.com
    abuse_key = settings.urlhaus_auth_key
    live = recent_urlhaus_url(abuse_key.get_secret_value() if abuse_key else None)
    if live:
        with tempfile.TemporaryDirectory() as tmp:
            eml = Path(tmp) / "urlhaus_recent.eml"
            eml.write_text(
                "From: smoke@example.com\nTo: victim@example.com\nSubject: smoke test\n"
                f"Content-Type: text/plain\n\nLookup only: {live}\n",
                encoding="utf-8",
            )
            analyze(eml)
    return 0


if __name__ == "__main__":
    sys.exit(main())
