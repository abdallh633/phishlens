"""Generate docs/examples/: offline, fixed-time JSON + Markdown + HTML reports.

    python scripts/gen_examples.py          # (re)write the examples
    python scripts/gen_examples.py --check  # exit 1 if any example is stale (CI)

Offline (no API keys, no network), with the bundled ML model, and with a fixed analysis
time, so the output is fully reproducible and only changes when the code, the model or the
fixtures change.
"""

from __future__ import annotations

import difflib
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs" / "examples"
FIXTURES = ROOT / "tests" / "fixtures"
SAMPLES = ROOT / "samples"
# report name -> source .eml (test fixtures + the Phase 6 showcase samples)
EXAMPLES = {
    "html_mismatch": FIXTURES / "html_mismatch.eml",
    "benign_newsletter": FIXTURES / "benign_newsletter.eml",
    "html_login_attachment": FIXTURES / "html_login_attachment.eml",
    "01_m365_credential_harvest": SAMPLES / "01_m365_credential_harvest.eml",
    "03_quishing_mfa": SAMPLES / "03_quishing_mfa.eml",  # QR decoding needs pyzbar + libzbar
    "06_legit_newsletter": SAMPLES / "06_legit_newsletter.eml",
}
FIXED_TIME = "2026-01-01T00:00:00+00:00"


def render_all() -> dict[str, str]:
    """``{file name: content}`` for every example report."""
    os.environ["PHISHLENS_FIXED_TIME"] = FIXED_TIME
    from phishlens.analysis import analyze_email
    from phishlens.ml.predict import try_load_model
    from phishlens.parser import parse_email
    from phishlens.report import EXTENSIONS, RENDERERS

    model, note = try_load_model()  # the bundled, hash-verified URL model (needs the ml extra)

    out: dict[str, str] = {}
    for name, path in EXAMPLES.items():
        result = analyze_email(  # no intel session: offline
            parse_email(path), source=path.name, ml=model, ml_note=note
        )
        for fmt, render in RENDERERS.items():
            out[f"{name}.{EXTENSIONS[fmt]}"] = render(result)
    return out


def main(argv: list[str]) -> int:
    files = render_all()
    if "--check" in argv:
        stale = [
            name
            for name, content in files.items()
            if not (OUTPUT / name).exists()
            or (OUTPUT / name).read_text(encoding="utf-8") != content
        ]
        if stale:
            print(f"stale examples: {', '.join(stale)} — run python scripts/gen_examples.py")
            for name in stale:  # show what changed, so a CI-only difference can be diagnosed
                target = OUTPUT / name
                old = target.read_text(encoding="utf-8") if target.exists() else ""
                diff = difflib.unified_diff(
                    old.splitlines(), files[name].splitlines(), name, f"{name} (now)", lineterm=""
                )
                print("\n".join(list(diff)[:60]))
            return 1
        print(f"{OUTPUT} is up to date ({len(files)} files)")
        return 0
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (OUTPUT / name).write_text(content, encoding="utf-8", newline="\n")
    print(f"wrote {len(files)} files to {OUTPUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
