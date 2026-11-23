from __future__ import annotations

from collections.abc import Callable
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path

import pytest

from phishlens.models import ParsedEmail
from phishlens.parser import parse_email

FIXTURES = Path(__file__).parent / "fixtures"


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
