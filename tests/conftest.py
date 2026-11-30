from __future__ import annotations

import os

# Typer forces "terminal" rendering when GITHUB_ACTIONS is set, which pads and truncates
# `--help` output in CliRunner. Disable it before typer.rich_utils is imported, so the
# help-text assertions behave the same locally and in CI.
os.environ["_TYPER_FORCE_DISABLE_TERMINAL"] = "1"
os.environ.setdefault("TERMINAL_WIDTH", "120")

import socket  # noqa: E402
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path
from typing import Any

import pytest

from phishlens.models import Attachment, AuthResults, ExtractedURL, ParsedEmail, ReceivedHop
from phishlens.parser import parse_email
from phishlens.parser.urls import make_extracted_url

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Every test: no real API keys (even if a developer .env has them), a throw-away cache
    dir, and *no real network* — any socket connection raises."""
    for var in ("VT_API_KEY", "URLHAUS_AUTH_KEY", "ABUSECH_AUTH_KEY"):
        monkeypatch.setenv(var, "")
    monkeypatch.setenv("PHISHLENS_CACHE_DIR", str(tmp_path / "phishlens-cache"))
    monkeypatch.setenv("PHISHLENS_OFFLINE", "false")

    def _no_network(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("real network access is disabled in tests (mock it with responses)")

    monkeypatch.setattr(socket.socket, "connect", _no_network)
    monkeypatch.setattr(socket.socket, "connect_ex", _no_network)
    monkeypatch.setattr(socket, "create_connection", _no_network)


class FakeClock:
    """Controllable time: ``clock()`` returns now, ``clock.sleep(s)`` advances it."""

    def __init__(self, start: float = 1_731_000_000.0) -> None:  # 2024-11-07 UTC
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def fixture_path() -> Callable[[str], Path]:
    def _path(name: str) -> Path:
        path = FIXTURES / name
        assert path.exists(), f"missing fixture {name}"
        return path

    return _path


@pytest.fixture
def parsed(fixture_path: Callable[[str], Path]) -> Callable[[str], ParsedEmail]:
    def _parse(name: str) -> ParsedEmail:
        return parse_email(fixture_path(name))

    return _parse


def msg_from_bytes(data: bytes) -> EmailMessage:
    msg = BytesParser(policy=policy.default).parsebytes(data)
    assert isinstance(msg, EmailMessage)
    return msg


# ------------------------------------------------------------------ in-code builders


def auth(**kw: Any) -> AuthResults:
    base: dict[str, Any] = {
        "spf": "pass",
        "dkim": "pass",
        "dmarc": "pass",
        "spf_domain": "example.com",
        "dkim_domain": "example.com",
        "dmarc_domain": "example.com",
        "source": "authentication-results",
    }
    base.update(kw)
    return AuthResults(**base)


def make_email(**kw: Any) -> ParsedEmail:
    """A clean, fully-authenticated email from example.com; override any field."""
    base: dict[str, Any] = {
        "subject": "Hello",
        "from_addr": "news@example.com",
        "from_display": "Example News",
        "reply_to": None,
        "return_path": None,
        "to": ["victim@example.com"],
        "date": None,
        "message_id": None,
        "headers": {},
        "auth": auth(),
        "received": [],
        "body_text": "Hi there.",
        "body_html": None,
        "urls": [],
        "attachments": [],
    }
    base.update(kw)
    return ParsedEmail(**base)


def url(raw: str, source: str = "html_href", display: str | None = None) -> ExtractedURL:
    built = make_extracted_url(raw, source, display)
    assert built is not None, raw
    return built


def attachment(
    filename: str = "file.bin",
    flags: list[str] | None = None,
    details: dict[str, str | int | list[str]] | None = None,
    declared: str = "application/octet-stream",
    detected: str = "application/octet-stream",
) -> Attachment:
    return Attachment(
        filename=filename,
        content_type_declared=declared,
        content_type_detected=detected,
        size=1,
        md5="0" * 32,
        sha1="0" * 40,
        sha256="0" * 64,
        flags=flags or [],
        details=details or {},
    )


def hops(*delays: float | None) -> list[ReceivedHop]:
    """Hop chain whose consecutive delays are the given values (first hop has none)."""
    t = datetime(2024, 11, 1, 12, 0, tzinfo=UTC)
    out = [ReceivedHop(1, "a.example.net", "b.example.net", None, t, None)]
    for i, delay in enumerate(delays, start=2):
        t = t + timedelta(seconds=delay or 0)
        out.append(ReceivedHop(i, "x.example.net", f"relay{i}.example.net", None, t, delay))
    return out
