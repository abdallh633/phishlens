"""Intel results → findings (INTEL_*). Pure: reads results, never makes HTTP calls.

Permalinks stay in the JSON intel results; evidence only carries defanged IOCs.
"""

from __future__ import annotations

from phishlens.detectors.findings import FindingCollector
from phishlens.intel.iocs import defang_ioc
from phishlens.models import Finding, IntelResult


def intel_findings(results: list[IntelResult]) -> list[Finding]:
    c = FindingCollector()
    for r in results:
        shown = defang_ioc(r.ioc)
        origin = f"(origin: {r.ioc.origin})"
        key = f"{r.ioc.type}:{r.ioc.value}"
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
        elif r.provider == "urlhaus" and r.status == "malicious":
            c.add("INTEL_URLHAUS_HIT", key, f"URLhaus: listed {shown} ({r.detail}) {origin}")
        elif r.provider == "malwarebazaar" and r.status == "malicious":
            c.add("INTEL_MALWAREBAZAAR_HIT", key, f"MalwareBazaar: {shown} is {r.detail} {origin}")
    return c.findings
