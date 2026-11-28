"""Attachment metadata: hashes, magic-byte type detection and raw risk flags.

SAFETY: attachments are handled **in memory only**. Nothing is written to disk and
nothing is executed. ZIP inspection reads the central directory only (no extraction).
"""

from __future__ import annotations

import hashlib
import io
import logging
import re
import zipfile
from collections.abc import Callable
from email.message import Message
from typing import Any

from bs4 import BeautifulSoup, Tag

from phishlens.models import Attachment

Details = dict[str, str | int | list[str]]

log = logging.getLogger(__name__)

EXECUTABLE_EXTS = frozenset(
    {
        "exe", "scr", "com", "pif", "bat", "cmd", "msi", "msp", "dll", "cpl", "jar",
        "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "ps1", "psm1", "lnk", "reg",
        "iso", "img", "vhd", "vhdx", "chm", "application", "appx", "msix", "scf", "url",
        "one",
    }
)  # fmt: skip
DECOY_EXTS = frozenset(
    {
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "csv", "jpg",
        "jpeg", "png", "gif", "bmp", "zip", "rar", "7z", "mp3", "mp4", "wav", "odt",
        "htm", "html",
    }
)  # fmt: skip
HTML_EXTS = frozenset({"html", "htm", "shtml", "xhtml", "mht", "mhtml", "svg"})

# Content types that tell us nothing — never treated as a "mismatch".
_GENERIC_TYPES = frozenset({"application/octet-stream", "text/plain", "", "unknown"})

_OOXML_TYPES = {
    "word/": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xl/": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "ppt/": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

# Groups of MIME types that are equivalent for mismatch purposes.
_TYPE_FAMILIES: list[frozenset[str]] = [
    frozenset(
        {
            "application/zip",
            "application/x-zip-compressed",
            "application/x-zip",
            "application/vnd.ms-word.document.macroenabled.12",
            "application/vnd.ms-excel.sheet.macroenabled.12",
            *_OOXML_TYPES.values(),
        }
    ),
    frozenset(
        {
            "application/x-ole-storage",
            "application/cdfv2",
            "application/msword",
            "application/vnd.ms-excel",
            "application/vnd.ms-powerpoint",
            "application/vnd.ms-office",
            "application/vnd.ms-outlook",
        }
    ),
    frozenset(
        {
            "application/x-dosexec",
            "application/x-msdownload",
            "application/x-msdos-program",
            "application/vnd.microsoft.portable-executable",
            "application/x-executable",
        }
    ),
    frozenset({"text/html", "application/xhtml+xml"}),
    frozenset({"image/jpeg", "image/jpg", "image/pjpeg"}),
    frozenset({"application/x-rar", "application/x-rar-compressed", "application/vnd.rar"}),
    frozenset({"application/x-iso9660-image", "application/x-cd-image"}),
]


# ------------------------------------------------------------------ type detection


def _load_libmagic() -> Callable[[bytes], str] | None:
    try:
        import magic  # python-magic (needs native libmagic; optional "full" extra)

        def _detect(data: bytes) -> str:
            return str(magic.from_buffer(data, mime=True))

        _detect(b"probe")  # fails here if the native library is missing
        return _detect
    except Exception:  # ImportError, or OSError / magic errors when libmagic is absent
        log.debug("python-magic unavailable; using built-in magic-bytes table")
        return None


_LIBMAGIC = _load_libmagic()


def _zip_infos(data: bytes) -> list[zipfile.ZipInfo] | None:
    """Central-directory entries of an in-memory ZIP (no extraction), or None."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return zf.infolist()
    except (zipfile.BadZipFile, ValueError, OSError, EOFError, NotImplementedError):
        return None


def detect_type_magic_bytes(data: bytes) -> str:
    """Small built-in magic table (used when python-magic is not installed)."""
    if data.startswith(b"%PDF"):
        return "application/pdf"
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        names = [i.filename for i in (_zip_infos(data) or [])]
        if "[Content_Types].xml" in names:
            for prefix, mime in _OOXML_TYPES.items():
                if any(n.startswith(prefix) for n in names):
                    return mime
        return "application/zip"
    if data.startswith(_OLE_MAGIC):
        return "application/x-ole-storage"
    if data.startswith(b"MZ"):
        return "application/x-dosexec"
    if data.startswith(b"\x7fELF"):
        return "application/x-executable"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if data.startswith(b"Rar!\x1a\x07"):
        return "application/x-rar"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "application/x-7z-compressed"
    if data[32769:32774] == b"CD001":
        return "application/x-iso9660-image"
    head = data[:1024].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if b"\x00" not in head and (
        head.startswith((b"<!doctype html", b"<html", b"<head", b"<script", b"<body"))
        or b"<html" in head
    ):
        return "text/html"
    if data and b"\x00" not in data[:1024]:
        try:
            data[:1024].decode("utf-8")
            return "text/plain"
        except UnicodeDecodeError:
            pass
    return "application/octet-stream"


def detect_type(data: bytes) -> str:
    if _LIBMAGIC is not None:  # pragma: no cover - depends on optional native lib
        try:
            return _LIBMAGIC(data)
        except Exception:
            pass
    return detect_type_magic_bytes(data)


# ------------------------------------------------------------------ flags


def extensions(filename: str) -> list[str]:
    """``'Invoice.PDF .exe'`` → ``['pdf', 'exe']`` (whitespace padding stripped)."""
    parts = filename.lower().strip().rstrip(".").split(".")
    return [p.strip() for p in parts[1:]] if len(parts) > 1 else []


def _family(mime: str) -> frozenset[str]:
    for fam in _TYPE_FAMILIES:
        if mime in fam:
            return fam
    return frozenset({mime})


def types_mismatch(declared: str, detected: str) -> bool:
    """Declared MIME disagrees with detected magic (generic/unknown types never mismatch)."""
    declared, detected = declared.lower().strip(), detected.lower().strip()
    if declared in _GENERIC_TYPES or detected in _GENERIC_TYPES:
        return False
    return detected not in _family(declared)


def is_encrypted_zip(data: bytes) -> bool:
    """True when any ZIP entry has general-purpose flag bit 0 (encrypted) set."""
    infos = _zip_infos(data) or []
    return any(i.flag_bits & 0x1 for i in infos)


def compute_flags(filename: str, declared: str, detected: str, data: bytes) -> list[str]:
    exts = extensions(filename)
    flags: list[str] = []
    if len(exts) >= 2 and exts[-1] in EXECUTABLE_EXTS and exts[-2] in DECOY_EXTS:
        flags.append("double_extension")
    if exts and exts[-1] in EXECUTABLE_EXTS:
        flags.append("executable_ext")
    if types_mismatch(declared, detected):
        flags.append("type_mismatch")
    if data[:2] == b"PK" and is_encrypted_zip(data):
        flags.append("encrypted_archive")
    if (exts and exts[-1] in HTML_EXTS) or detected == "text/html":
        flags.append("html_file")
    if detected in _OOXML_TYPES.values():
        flags.append("office_ooxml")
    if data.startswith(_OLE_MAGIC):
        flags.append("office_ole")
    return flags


# ------------------------------------------------------------------ content analysis
# Everything below inspects the in-memory bytes and keeps only short evidence strings.

_MAX_MEMBERS = 50
_MAX_NAME = 120
_MAX_KEYWORDS = 10
_MAX_HTML_BYTES = 5 * 1024 * 1024

# Cheap OLE2 macro fallback (no oletools): the VBA project stream name, stored in the OLE
# directory as UTF-16LE (and sometimes ASCII), or the module header of VBA source.
_OLE_VBA_MARKERS = (
    "_VBA_PROJECT".encode("utf-16-le"),
    b"_VBA_PROJECT",
    b"Attribute VB_Name",
)

# HTML smuggling indicators (PLAN §6 ATT_HTML_SMUGGLING; ≥2 must match).
_SMUGGLING_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("atob(", re.compile(r"\batob\s*\(")),
    ("new Blob(", re.compile(r"\bnew\s+Blob\s*\(")),
    ("createObjectURL", re.compile(r"\bcreateObjectURL\b")),
    ("msSaveOrOpenBlob", re.compile(r"\bmsSaveOrOpenBlob\b")),
    ("a download", re.compile(r"<a\b[^>]*\bdownload\b|\.download\s*=", re.IGNORECASE)),
    (
        "click() on created element",
        re.compile(r"createElement\s*\(\s*['\"]a['\"]\s*\)[\s\S]{0,4000}?\.click\s*\(\s*\)"),
    ),
    (
        "location set to blob",
        re.compile(r"location(?:\.href)?\s*=\s*[^;\n]{0,200}?(?:blob|createObjectURL)"),
    ),
    ("base64 run > 2000 chars", re.compile(r"[A-Za-z0-9+/]{2000,}")),
]


def _short(name: str) -> str:
    return name if len(name) <= _MAX_NAME else name[: _MAX_NAME - 1] + "…"


def _unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def archive_details(data: bytes) -> Details:
    """Member names of a (non-Office) ZIP, read from the central directory only."""
    infos = _zip_infos(data)
    if not infos:
        return {}
    names = [i.filename for i in infos if not i.is_dir()]
    if "[Content_Types].xml" in names:  # OOXML document, not an archive the user opens
        return {}
    executables = [
        n for n in names if (ext := extensions(n.rsplit("/", 1)[-1])) and ext[-1] in EXECUTABLE_EXTS
    ]
    details: Details = {"archive_members": [_short(n) for n in names[:_MAX_MEMBERS]]}
    if executables:
        details["archive_executables"] = [_short(n) for n in executables[:_MAX_MEMBERS]]
    return details


def _load_vba_parser() -> Any | None:
    """oletools' VBA_Parser class, or None when the optional extra is not installed."""
    try:
        from oletools.olevba import VBA_Parser
    except Exception:  # ImportError, or a broken optional install
        return None
    return VBA_Parser


def _macros_oletools(filename: str, data: bytes) -> Details | None:
    """Macro evidence via oletools. ``None`` = unavailable/failed, ``{}`` = no macros."""
    parser_cls = _load_vba_parser()
    if parser_cls is None:
        return None
    try:
        vp = parser_cls(filename, data=data)
        try:
            if not vp.detect_vba_macros():
                return {}
            modules = sum(1 for _ in vp.extract_macros())
            autoexec: list[str] = []
            suspicious: list[str] = []
            for kw_type, keyword, _description in vp.analyze_macros():
                if kw_type == "AutoExec":
                    autoexec.append(str(keyword))
                elif kw_type == "Suspicious":
                    suspicious.append(str(keyword))
        finally:
            vp.close()
    except Exception:
        log.debug("oletools failed on %s; using fallback", filename, exc_info=True)
        return None
    return {
        "macro_source": "oletools",
        "macro_modules": modules,
        "macro_autoexec": _unique(autoexec)[:_MAX_KEYWORDS],
        "macro_suspicious": _unique(suspicious)[:_MAX_KEYWORDS],
    }


def macro_details(filename: str, data: bytes) -> Details:
    """Macro evidence for an Office file (oletools if installed, else OOXML member check)."""
    found = _macros_oletools(filename, data)
    if found is not None:
        return found
    names = [i.filename.lower() for i in (_zip_infos(data) or [])]
    if any(n.endswith("vbaproject.bin") for n in names):
        return {"macro_source": "ooxml_member"}
    if data.startswith(_OLE_MAGIC) and any(marker in data for marker in _OLE_VBA_MARKERS):
        return {"macro_source": "ole_string_scan"}  # heuristic: VBA storage names present
    return {}


def html_details(data: bytes) -> tuple[list[str], Details]:
    """Smuggling indicators and credential forms in an HTML attachment."""
    text = data[:_MAX_HTML_BYTES].decode("utf-8", "replace")
    flags: list[str] = []
    details: Details = {}
    matched = [name for name, pattern in _SMUGGLING_PATTERNS if pattern.search(text)]
    if matched:
        details["smuggling_indicators"] = matched
    if len(matched) >= 2:
        flags.append("html_smuggling")
    soup = BeautifulSoup(text, "html.parser")
    for form in soup.find_all("form"):
        if not isinstance(form, Tag):  # pragma: no cover - find_all yields Tags
            continue
        password = form.find("input", attrs={"type": re.compile(r"^\s*password\s*$", re.I)})
        if password is not None:
            flags.append("html_credential_form")
            action = form.get("action")
            if isinstance(action, str) and action.strip():
                details["form_action"] = _short(action.strip())
            break
    return flags, details


def analyze_content(filename: str, flags: list[str], data: bytes) -> tuple[list[str], Details]:
    """Extra flags + details derived from the attachment bytes (no disk, no execution)."""
    extra: list[str] = []
    details: Details = {}
    if data[:2] == b"PK":
        details.update(archive_details(data))
        if "archive_executables" in details:
            extra.append("archive_executable")
    if "office_ooxml" in flags or "office_ole" in flags:
        macro = macro_details(filename, data)
        if macro:
            details.update(macro)
            extra.append("macro")
    if "html_file" in flags:
        html_flags, html_info = html_details(data)
        extra.extend(html_flags)
        details.update(html_info)
    return extra, details


# ------------------------------------------------------------------ extraction


def _part_bytes(part: Message) -> bytes:
    try:
        payload = part.get_payload(decode=True)
    except Exception:  # pragma: no cover
        payload = None
    if isinstance(payload, bytes):
        return payload
    # message/rfc822 and friends: hash the serialized inner message.
    inner = part.get_payload()
    if isinstance(inner, list) and inner and isinstance(inner[0], Message):
        try:
            return bytes(inner[0].as_bytes())
        except Exception:  # pragma: no cover
            return b""
    if isinstance(inner, str):  # pragma: no cover
        return inner.encode("utf-8", "surrogateescape")
    return b""  # pragma: no cover


def _filename(part: Message) -> str | None:
    try:
        name = part.get_filename()
    except Exception:  # pragma: no cover - malformed RFC 2231 params
        return None
    return name.strip() if name else None


def _is_attachment_part(part: Message) -> bool:
    if part.is_multipart() and part.get_content_type() != "message/rfc822":
        return False
    try:
        disposition = (part.get_content_disposition() or "").lower()
    except Exception:  # pragma: no cover
        disposition = ""
    return disposition == "attachment" or _filename(part) is not None


def build_attachment(filename: str, declared: str, data: bytes) -> Attachment:
    detected = detect_type(data)
    flags = compute_flags(filename, declared, detected, data)
    extra, details = analyze_content(filename, flags, data)
    return Attachment(
        filename=filename,
        content_type_declared=declared,
        content_type_detected=detected,
        size=len(data),
        # MD5 / SHA-1 are IOC identifiers for block lists and intel, not a security control
        md5=hashlib.md5(data, usedforsecurity=False).hexdigest(),
        sha1=hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        flags=flags + extra,
        details=details,
    )


def iter_attachment_parts(msg: Message) -> list[tuple[str, str, bytes]]:
    """``(filename, declared content-type, bytes)`` for every attachment-like part."""
    out: list[tuple[str, str, bytes]] = []
    parts = list(msg.walk())[1:] if msg.is_multipart() else [msg]
    for part in parts:
        if _is_attachment_part(part):
            name = _filename(part) or "(unnamed)"
            out.append((name, part.get_content_type(), _part_bytes(part)))
    return out


def extract_attachments(msg: Message) -> list[Attachment]:
    return [build_attachment(n, ct, data) for n, ct, data in iter_attachment_parts(msg)]
