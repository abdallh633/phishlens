"""Core data model shared by every PhishLens stage (see docs/dev-log/PLAN.md §4)."""

from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

Severity = Literal["info", "low", "medium", "high", "critical"]
Verdict = Literal["clean", "suspicious", "malicious"]


@dataclass
class Finding:
    id: str  # e.g. "AUTH_SPF_FAIL", "URL_TEXT_MISMATCH"
    title: str
    severity: Severity
    score: int  # points contributed
    evidence: str  # human-readable proof
    category: str  # "auth" | "header" | "url" | "attachment" | "intel" | "ml" | "content"
    attack_id: str | None = None  # e.g. "T1566.002"


@dataclass
class ExtractedURL:
    raw: str  # the effective URL (unwrapped from SafeLinks/urldefense when applicable)
    defanged: str
    domain: str  # full host, lower-cased, no port / userinfo
    registered_domain: str  # e.g. "example.co.uk"
    display_text: str | None  # anchor text if from <a>
    # "html_href" | "html_img" | "html_form" | "html_iframe" | "html_meta_refresh"
    # | "text_body" | "data_uri" | "data_uri_href" | "qr_code" | "attachment"
    source: str
    wrapped_url: str | None = None  # original SafeLinks / urldefense wrapper, if unwrapped


@dataclass
class Attachment:
    filename: str
    content_type_declared: str
    content_type_detected: str
    size: int
    md5: str
    sha1: str
    sha256: str
    # "double_extension", "executable_ext", "type_mismatch", "encrypted_archive",
    # "html_file", "office_ooxml", "office_ole", "archive_executable", "macro",
    # "html_smuggling", "html_credential_form"
    flags: list[str] = field(default_factory=list)
    # Short evidence for detectors (never payload bytes): "archive_members",
    # "archive_executables", "macro_source", "macro_modules", "macro_autoexec",
    # "macro_suspicious", "smuggling_indicators", "form_action".
    details: dict[str, str | int | list[str]] = field(default_factory=dict)


@dataclass
class ReceivedHop:
    index: int  # 1 = origin (bottom-most Received header)
    from_host: str | None
    by_host: str | None
    ip: str | None  # first public IP from the "from" clause
    timestamp: datetime | None
    delay_seconds: float | None  # vs. the previous hop; None for the first hop
    raw: str = ""  # the unfolded header (keeps private IPs that were skipped)


@dataclass
class AuthResults:
    spf: str | None  # pass/fail/softfail/neutral/none/temperror/permerror
    dkim: str | None
    dmarc: str | None
    spf_domain: str | None
    dkim_domain: str | None
    raw: list[str] = field(default_factory=list)
    dmarc_domain: str | None = None  # header.from of the dmarc result
    # "authentication-results" | "arc-authentication-results" | "received-spf" | "none"
    source: str = "none"


@dataclass
class ParsedEmail:
    subject: str
    from_addr: str | None
    from_display: str | None
    reply_to: str | None
    return_path: str | None
    to: list[str]
    date: datetime | None
    message_id: str | None
    headers: dict[str, list[str]]  # lower-cased header name -> decoded values, in order
    auth: AuthResults
    received: list[ReceivedHop]
    body_text: str
    body_html: str | None
    urls: list[ExtractedURL]
    attachments: list[Attachment]


IOCType = Literal["url", "domain", "ip", "sha256"]
IntelStatus = Literal["malicious", "suspicious", "clean", "unknown", "skipped", "error"]


@dataclass(frozen=True)
class IOC:
    type: IOCType
    value: str  # normalized (URL: lower-case scheme/host, no fragment)
    # "attachment" | "form_action" | "qr_code" | "html_href" | "text_body" | "from" |
    # "reply_to" | "return_path" | "sender_ip" | ...
    origin: str
    priority: int  # lower = looked up first


@dataclass
class IntelResult:
    provider: str  # "virustotal" | "urlhaus" | "malwarebazaar" | "phishlens" (pipeline skips)
    ioc: IOC
    status: IntelStatus
    malicious: int = 0
    suspicious: int = 0
    total: int = 0
    detail: str = ""  # e.g. "7/94 engines", "online, malware_download, tags: emotet"
    permalink: str | None = None
    cached: bool = False
    raw: dict[str, Any] = field(default_factory=dict)  # trimmed provider response


IntelCoverage = Literal["full", "partial", "none"]


@dataclass
class Contribution:
    finding_id: str
    category: str
    base_points: int  # points of the highest-scoring instance
    multiplier: float  # category diminishing-returns factor
    applied_points: int  # round_half_up(base_points * multiplier)
    instances: int  # how many (non-info) findings had this ID


@dataclass
class ScoreBreakdown:
    contributions: list[Contribution]
    raw_total: int  # sum of applied points, before the cap
    score: int  # after cap (100) and force_malicious floor
    verdict: Verdict
    overrides: list[str]  # e.g. ["force_malicious: INTEL_VT_MALICIOUS"]
    intel_coverage: IntelCoverage  # none = offline / no keys
    top_reasons: list[str]  # up to 3 short, defanged sentences


@dataclass
class IOCRecord:
    type: IOCType
    value: str  # raw (block lists need raw values)
    defanged: str
    origin: str
    filename: str | None  # attachment hashes only
    related_findings: list[str]
    intel_status: str  # worst provider status, "allowlisted", or "not_checked"


@dataclass
class AnalysisResult:
    email: ParsedEmail
    findings: list[Finding]
    intel: list[IntelResult]  # per-IOC lookup results
    breakdown: ScoreBreakdown
    iocs: list[IOCRecord]
    actions: list[str]
    score: int  # 0–100, from breakdown
    verdict: Verdict  # from breakdown
    analyzed_at: datetime
    tool_version: str
    source: str = ""  # input file name
    notes: list[str] = field(default_factory=list)  # intel / pipeline notes for humans
    ml: dict[str, Any] | None = None


# ----------------------------------------------------------------- serialization


def to_jsonable(obj: Any) -> Any:
    """Convert dataclasses / datetimes into JSON-serialisable primitives."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: to_jsonable(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list | tuple):
        return [to_jsonable(v) for v in obj]
    return obj


def to_json(obj: Any, *, indent: int | None = 2) -> str:
    return json.dumps(to_jsonable(obj), indent=indent, ensure_ascii=False)
