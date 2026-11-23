from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from phishlens.config import Settings
from phishlens.models import AuthResults, Finding, ReceivedHop, to_json, to_jsonable


def test_to_jsonable_handles_nested_types() -> None:
    hop = ReceivedHop(1, "a", "b", None, datetime(2024, 1, 1, tzinfo=UTC), None)
    data = to_jsonable({"hops": (hop,), "auth": AuthResults(None, None, None, None, None)})
    assert data["hops"][0]["timestamp"] == "2024-01-01T00:00:00+00:00"
    assert data["auth"]["raw"] == []
    assert json.loads(to_json(Finding("X", "t", "low", 5, "e", "url")))["attack_id"] is None


def test_settings_from_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)  # ignore any developer .env
    monkeypatch.setenv("VT_API_KEY", "abc")
    monkeypatch.setenv("PHISHLENS_OFFLINE", "true")
    monkeypatch.setenv("PHISHLENS_CACHE_DIR", str(tmp_path))
    s = Settings()
    assert s.vt_api_key is not None and s.vt_api_key.get_secret_value() == "abc"
    assert "abc" not in repr(s)  # secrets never leak into reprs/logs
    assert s.offline is True
    assert s.cache_dir == tmp_path
    assert s.urlhaus_auth_key is None


def test_blank_keys_count_as_missing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VT_API_KEY", "   ")
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "")
    s = Settings()
    assert s.vt_api_key is None and s.urlhaus_auth_key is None


def test_abusech_alias_and_home_expansion(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "k")
    monkeypatch.setenv("PHISHLENS_CACHE_DIR", "~/pl-cache")
    s = Settings()
    assert s.urlhaus_auth_key is not None and s.urlhaus_auth_key.get_secret_value() == "k"
    assert "~" not in str(s.cache_dir)


def test_settings_defaults(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    for var in (
        "VT_API_KEY",
        "URLHAUS_AUTH_KEY",
        "ABUSECH_AUTH_KEY",
        "PHISHLENS_OFFLINE",
        "PHISHLENS_CACHE_DIR",
    ):
        monkeypatch.delenv(var, raising=False)
    s = Settings()
    assert s.offline is False
    assert s.cache_dir.name == "phishlens"
