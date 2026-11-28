"""Render docs/images/social-preview.png (1280x640, GitHub repo social preview). Not run in CI.

    python scripts/gen_social_preview.py

Uses Pillow and a monospace / sans system font when available (Windows: Consolas + Segoe UI;
Linux: DejaVu), and falls back to Pillow's default font.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parents[1] / "docs/images/social-preview.png"
W, H = 1280, 640
BG, PANEL, FG, MUTED = "#0d1117", "#161b22", "#e6edf3", "#8b949e"
RED, GREEN, AMBER, BLUE = "#f85149", "#3fb950", "#d29922", "#58a6ff"

MONO = ["consola.ttf", "DejaVuSansMono.ttf", "Menlo.ttc"]
SANS_BOLD = ["segoeuib.ttf", "DejaVuSans-Bold.ttf", "Arial Bold.ttf"]
SANS = ["segoeui.ttf", "DejaVuSans.ttf", "Arial.ttf"]


def font(names: list[str], size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for name in names:
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default()


def main() -> None:
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.text((72, 64), "PhishLens", font=font(SANS_BOLD, 76), fill=FG)
    d.text(
        (76, 160),
        "Explainable phishing email triage for SOC analysts",
        font=font(SANS, 34),
        fill=MUTED,
    )
    tags = "headers · URLs · attachments · QR · threat intel · ML · ATT&CK"
    d.text((76, 212), tags, font=font(SANS, 26), fill=BLUE)

    x0, y0, x1, y1 = 72, 288, W - 72, H - 64
    d.rounded_rectangle((x0, y0, x1, y1), radius=14, fill=PANEL, outline="#30363d", width=2)
    for i, color in enumerate((RED, AMBER, GREEN)):
        d.ellipse((x0 + 22 + i * 26, y0 + 18, x0 + 38 + i * 26, y0 + 34), fill=color)
    mono = font(MONO, 25)
    lines = [
        ("$ phishlens analyze samples/01_m365_credential_harvest.eml --offline", FG),
        ("  MALICIOUS  100/100   Score computed without threat intel.", RED),
        ("  1. DMARC failed: dmarc=fail for header.from micr0soft-365[.]com", FG),
        ('  2. Display name "Microsoft 365" but From domain is micr0soft-365[.]com', FG),
        ("  3. Domain imitates a known brand: resembles microsoft[.]com", FG),
        ("  URLs never visited · attachments never executed · IOCs defanged", MUTED),
    ]
    y = y0 + 56
    for text, color in lines:
        d.text((x0 + 26, y), text, font=mono, fill=color)
        y += 40
    OUT.parent.mkdir(parents=True, exist_ok=True)
    img.save(OUT, format="PNG", optimize=True)
    print(f"wrote {OUT} ({OUT.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
