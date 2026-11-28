"""Phase 6 showcase samples (samples/*.eml): calibration, offline, with and without ML."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from phishlens.analysis import analyze_email
from phishlens.ml.predict import try_load_model
from phishlens.models import AnalysisResult
from phishlens.parser.loader import load_eml, parse_message

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"

EXPECTED = {
    "01_m365_credential_harvest.eml": {"malicious"},
    "02_invoice_html_smuggling.eml": {"malicious"},
    "03_quishing_mfa.eml": {"malicious"},
    "04_internal_it_impersonation.eml": {"suspicious", "malicious"},
    "05_ceo_gift_card_bec.eml": {"suspicious"},  # headers + content only: the honest limit
    "06_legit_newsletter.eml": {"clean"},
    "07_legit_password_reset.eml": {"clean"},
}


def _analyze(name: str, with_ml: bool) -> AnalysisResult:
    model, _ = try_load_model() if with_ml else (None, None)
    return analyze_email(parse_message(load_eml(SAMPLES / name)), ml=model)


@pytest.mark.parametrize("with_ml", [True, False], ids=["ml", "no-ml"])
@pytest.mark.parametrize(("name", "allowed"), sorted(EXPECTED.items()))
def test_sample_calibration(name: str, allowed: set[str], with_ml: bool) -> None:
    if with_ml:
        pytest.importorskip("sklearn")
    result = _analyze(name, with_ml)
    assert result.verdict in allowed, (result.score, [f.id for f in result.findings])
    assert result.breakdown.intel_coverage == "none"  # offline: no session given


def test_quishing_sample_has_no_clickable_link() -> None:
    email = parse_message(load_eml(SAMPLES / "03_quishing_mfa.eml"))
    sources = {u.source for u in email.urls}
    if "qr_code" not in sources:
        pytest.skip("QR decoding unavailable (install phishlens[full])")
    assert "html_href" not in sources and "text_body" not in sources


def test_newsletter_ml_skips_tracker_and_stays_clean() -> None:
    pytest.importorskip("sklearn")
    result = _analyze("06_legit_newsletter.eml", with_ml=True)
    assert result.ml is not None
    assert result.ml["skipped_domains"] == {"sender_org": 0, "esp_tracker": 1}  # tracker only
    assert result.score == 0


def test_samples_are_up_to_date() -> None:
    pytest.importorskip("qrcode")
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts/make_samples.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_samples_use_only_reserved_or_invented_parties() -> None:
    for path in SAMPLES.glob("*.eml"):
        text = path.read_text("utf-8")
        assert "victim@example.com" in text, path.name
        for private in ("10.", "192.168.", "172.16."):
            assert f"[{private}" not in text, path.name
