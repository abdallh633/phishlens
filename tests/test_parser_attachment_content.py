"""Content analysis computed in the parser (archives, macros, HTML) — bytes never kept."""

from __future__ import annotations

import io
import zipfile
from typing import Any

import pytest

from phishlens.parser import attachments as att_mod
from phishlens.parser.attachments import (
    analyze_content,
    archive_details,
    build_attachment,
    html_details,
    macro_details,
)


def _zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_archive_members_and_executables() -> None:
    data = _zip({"readme.txt": b"hi", "bin/setup.EXE": b"x", "note.one": b"x", "dir/": b""})
    details = archive_details(data)
    assert details["archive_members"] == ["readme.txt", "bin/setup.EXE", "note.one"]
    assert details["archive_executables"] == ["bin/setup.EXE", "note.one"]
    att = build_attachment("files.zip", "application/zip", data)
    assert "archive_executable" in att.flags


def test_archive_details_ignores_ooxml_and_garbage() -> None:
    assert archive_details(_zip({"[Content_Types].xml": b"<x/>", "word/a.xml": b""})) == {}
    assert archive_details(b"PK not really a zip") == {}


def test_archive_member_names_are_capped() -> None:
    data = _zip({f"{'n' * 200}{i}.txt": b"" for i in range(60)})
    members = archive_details(data)["archive_members"]
    assert isinstance(members, list) and len(members) == 50
    assert all(len(m) <= 120 for m in members)


def test_macro_fallback_finds_vba_project(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(att_mod, "_load_vba_parser", lambda: None)
    docm = _zip({"[Content_Types].xml": b"<x/>", "word/vbaProject.bin": b"dummy"})
    assert macro_details("r.docm", docm) == {"macro_source": "ooxml_member"}
    docx = _zip({"[Content_Types].xml": b"<x/>", "word/document.xml": b"<x/>"})
    assert macro_details("r.docx", docx) == {}
    att = build_attachment("r.docm", "application/vnd.ms-word.document.macroEnabled.12", docm)
    assert "macro" in att.flags and att.details["macro_source"] == "ooxml_member"


class _FakeVBA:
    """Stand-in for oletools.olevba.VBA_Parser (oletools is an optional extra)."""

    has_macros = True
    fail = False

    def __init__(self, filename: str, data: bytes) -> None:
        if self.fail:
            raise RuntimeError("corrupt")
        self.closed = False

    def detect_vba_macros(self) -> bool:
        return self.has_macros

    def extract_macros(self) -> Any:
        yield ("r.doc", "VBA/ThisDocument", "ThisDocument.cls", "Sub AutoOpen()")
        yield ("r.doc", "VBA/Module1", "Module1.bas", "Sub Run()")

    def analyze_macros(self) -> list[tuple[str, str, str]]:
        return [
            ("AutoExec", "AutoOpen", "Runs when the document opens"),
            ("Suspicious", "Shell", "May run a command"),
            ("Suspicious", "Shell", "duplicate"),
            ("IOC", "http://x.example", "URL"),
        ]

    def close(self) -> None:
        pass


def test_macro_via_oletools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(att_mod, "_load_vba_parser", lambda: _FakeVBA)
    assert macro_details("r.doc", b"\xd0\xcf\x11\xe0") == {
        "macro_source": "oletools",
        "macro_modules": 2,
        "macro_autoexec": ["AutoOpen"],
        "macro_suspicious": ["Shell"],
    }


def test_macro_oletools_no_macros_and_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    class NoMacros(_FakeVBA):
        has_macros = False

    class Broken(_FakeVBA):
        fail = True

    monkeypatch.setattr(att_mod, "_load_vba_parser", lambda: NoMacros)
    assert macro_details("r.doc", b"x") == {}
    monkeypatch.setattr(att_mod, "_load_vba_parser", lambda: Broken)
    # oletools failure falls back to the OOXML member check
    assert macro_details("r.docm", _zip({"word/vbaProject.bin": b"x"})) == {
        "macro_source": "ooxml_member"
    }


def test_load_vba_parser_without_oletools() -> None:
    try:
        import oletools  # noqa: F401
    except ImportError:
        assert att_mod._load_vba_parser() is None
    else:  # pragma: no cover - only when the optional extra is installed
        assert att_mod._load_vba_parser() is not None


SMUGGLING = b"""<html><script>
var d = atob("aGk="); var b = new Blob([d]);
var a = document.createElement('a'); a.href = URL.createObjectURL(b);
a.download = "x.txt"; a.click();
window.location.href = URL.createObjectURL(b);
navigator.msSaveOrOpenBlob(b, "x.txt");
</script></html>"""


def test_html_smuggling_indicators() -> None:
    flags, details = html_details(SMUGGLING)
    assert flags == ["html_smuggling"]
    assert details["smuggling_indicators"] == [
        "atob(",
        "new Blob(",
        "createObjectURL",
        "msSaveOrOpenBlob",
        "a download",
        "click() on created element",
        "location set to blob",
    ]


def test_html_single_indicator_is_not_smuggling() -> None:
    flags, details = html_details(b"<html><script>var x = atob('aGk=');</script></html>")
    assert flags == [] and details["smuggling_indicators"] == ["atob("]


def test_long_base64_run_counts() -> None:
    page = b"<a download href='x'>x</a><img src='data:image/png;base64," + b"A" * 2100 + b"'>"
    flags, details = html_details(page)
    assert "html_smuggling" in flags
    assert "base64 run > 2000 chars" in details["smuggling_indicators"]  # type: ignore[operator]


def test_html_credential_form() -> None:
    page = b"<form action='https://c.example.net/p'><input type='PASSWORD' name='p'></form>"
    flags, details = html_details(page)
    assert flags == ["html_credential_form"]
    assert details["form_action"] == "https://c.example.net/p"
    flags, details = html_details(b"<form><input type='text'></form><input type='password'>")
    assert flags == [] and "form_action" not in details


def test_analyze_content_only_runs_relevant_checks() -> None:
    assert analyze_content("a.txt", [], b"plain text") == ([], {})
    flags, _ = analyze_content("a.html", ["html_file"], b"<form><input type=password></form>")
    assert flags == ["html_credential_form"]


def test_attachment_never_keeps_bytes() -> None:
    att = build_attachment("page.html", "text/html", SMUGGLING)
    for value in att.details.values():
        assert isinstance(value, str | int | list)
        assert 'atob("aGk=")' not in str(value)
