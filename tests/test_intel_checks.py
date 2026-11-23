"""INTEL_* findings from intel results: one positive and one negative per ID."""

from __future__ import annotations

import pytest

from phishlens.detectors.intel_checks import intel_findings
from phishlens.models import IOC, IntelResult

LURE = IOC("url", "https://secure-login.paypa1-account.com/verify", "html_href", 3)
HASH = IOC("sha256", "ab" * 32, "attachment", 0)


def _r(provider: str, status: str, ioc: IOC = LURE, **kw: object) -> IntelResult:
    return IntelResult(provider, ioc, status, **kw)  # type: ignore[arg-type]


CASES = {
    "INTEL_VT_MALICIOUS": (
        _r("virustotal", "malicious", malicious=7, total=94),
        _r("virustotal", "clean", total=94),
    ),
    "INTEL_VT_SUSPICIOUS": (
        _r("virustotal", "suspicious", malicious=1, total=93),
        _r("virustotal", "unknown"),
    ),
    "INTEL_URLHAUS_HIT": (
        _r("urlhaus", "malicious", detail="online, malware_download"),
        _r("urlhaus", "unknown", detail="not in URLhaus"),
    ),
    "INTEL_MALWAREBAZAAR_HIT": (
        _r("malwarebazaar", "malicious", HASH, detail="AgentTesla (exe)"),
        _r("malwarebazaar", "skipped", HASH, detail="rate limited"),
    ),
}


@pytest.mark.parametrize("finding_id", sorted(CASES))
def test_positive_and_negative(finding_id: str) -> None:
    positive, negative = CASES[finding_id]
    assert [f.id for f in intel_findings([positive])] == [finding_id]
    assert intel_findings([negative]) == []


def test_evidence_wording_is_defanged() -> None:
    (vt,) = intel_findings([CASES["INTEL_VT_MALICIOUS"][0]])
    assert vt.evidence == (
        "VirusTotal: 7/94 engines flag hxxps://secure-login[.]paypa1-account[.]com/verify "
        "(origin: html_href)"
    )
    assert vt.severity == "critical" and vt.score == 40 and vt.category == "intel"
    (uh,) = intel_findings([CASES["INTEL_URLHAUS_HIT"][0]])
    assert uh.evidence == (
        "URLhaus: listed hxxps://secure-login[.]paypa1-account[.]com/verify "
        "(online, malware_download) (origin: html_href)"
    )
    (mb,) = intel_findings([CASES["INTEL_MALWAREBAZAAR_HIT"][0]])
    assert mb.evidence == f"MalwareBazaar: {'ab' * 32} is AgentTesla (exe) (origin: attachment)"


def test_suspicious_wording() -> None:
    only_suspicious = _r("virustotal", "suspicious", suspicious=2, total=90)
    (f,) = intel_findings([only_suspicious])
    assert f.evidence.startswith("VirusTotal: 2/90 engines mark as suspicious hxxps://")


def test_one_finding_per_ioc_and_errors_ignored() -> None:
    dup = CASES["INTEL_VT_MALICIOUS"][0]
    results = [dup, dup, _r("virustotal", "error", detail="HTTP 500")]
    assert len(intel_findings(results)) == 1
