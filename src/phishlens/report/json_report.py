"""JSON report (schema ``docs/report.schema.json``, version :data:`SCHEMA_VERSION`).

Values are raw (machine-readable); defanged companion fields exist only where the data model
already has them (``urls[].defanged``, ``iocs[].defanged``, finding evidence).
"""

from __future__ import annotations

import json
from typing import Any

from phishlens.models import AnalysisResult, to_jsonable
from phishlens.report.view import SCHEMA_VERSION, SECTION_KEYS


def build_report(result: AnalysisResult) -> dict[str, Any]:
    e = result.email
    b = result.breakdown
    sections: dict[str, Any] = {
        "verdict": {
            "verdict": b.verdict,
            "score": b.score,
            "intel_coverage": b.intel_coverage,
            "raw_total": b.raw_total,
            "overrides": b.overrides,
            "contributions": to_jsonable(b.contributions),
        },
        "reasons": b.top_reasons,
        "summary": {
            "subject": e.subject,
            "from_addr": e.from_addr,
            "from_display": e.from_display,
            "reply_to": e.reply_to,
            "return_path": e.return_path,
            "to": e.to,
            "date": e.date.isoformat() if e.date else None,
            "message_id": e.message_id,
        },
        "authentication": to_jsonable(e.auth),
        "findings": to_jsonable(result.findings),
        "intel": to_jsonable(result.intel),
        "ml": to_jsonable(result.ml),
        "urls": to_jsonable(e.urls),
        "attachments": to_jsonable(e.attachments),
        "received": to_jsonable(e.received),
        "iocs": to_jsonable(result.iocs),
        "actions": result.actions,
        "metadata": {
            "analyzed_at": result.analyzed_at.isoformat(),
            "source": result.source,
            "tool_version": result.tool_version,
            "notes": result.notes,
        },
    }
    report: dict[str, Any] = {"schema_version": SCHEMA_VERSION, "tool_version": result.tool_version}
    for key in SECTION_KEYS:  # the shared section order
        report[key] = sections[key]
    return report


def render_json(result: AnalysisResult, *, indent: int = 2) -> str:
    return json.dumps(build_report(result), indent=indent, ensure_ascii=False) + "\n"
