"""Intel results → findings (INTEL_*). Pure: reads results, never makes HTTP calls.

Permalinks stay in the JSON intel results; evidence only carries defanged IOCs, and an
attachment hash is shown as ``invoice.pdf.exe (sha256 275a021b…fd0f)``.
"""

from __future__ import annotations

from phishlens.detectors.findings import FindingCollector
from phishlens.intel.iocs import defang_ioc, origin_label
from phishlens.models import Finding, IntelResult


def intel_findings(results: list[IntelResult]) -> list[Finding]:
    c = FindingCollector()
    for r in results:
        shown = defang_ioc(r.ioc)
        origin = f"(origin: {origin_label(r.ioc)})"
        key = f"{r.ioc.type}:{r.ioc.value}"
        engines = r.malicious + r.suspicious
        if r.provider == "virustotal" and r.status == "malicious":
            c.add(
                "INTEL_VT_MALICIOUS",
                key,
                f"VirusTotal: {r.malicious}/{r.total} engines flag {shown} {origin}",
            )
        elif r.provider == "virustotal" and r.status == "suspicious":
            what = (
                f"{r.malicious}/{r.total} engines flag"
                if r.malicious
                else f"{r.suspicious}/{r.total} engines mark as suspicious"
            )
            c.add("INTEL_VT_SUSPICIOUS", key, f"VirusTotal: {what} {shown} {origin}")
        elif r.provider == "virustotal" and r.status == "clean" and engines >= 1:
            # Below the per-type threshold (weights.yaml intel_thresholds): visible, 0 points.
            c.add(
                "INTEL_VT_SUSPICIOUS",
                key,
                f"VirusTotal: {engines}/{r.total} engines flag {shown} (below threshold for "
                f"{r.ioc.type}; likely noise) {origin}",
                severity="info",
                score=0,
            )
        elif r.provider == "urlhaus" and r.status == "malicious":
            c.add("INTEL_URLHAUS_HIT", key, f"URLhaus: listed {shown} ({r.detail}) {origin}")
        elif r.provider == "malwarebazaar" and r.status == "malicious":
            c.add("INTEL_MALWAREBAZAAR_HIT", key, f"MalwareBazaar: {shown} is {r.detail} {origin}")
    return c.findings
