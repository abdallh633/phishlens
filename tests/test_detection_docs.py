from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

from phishlens.detectors import FINDING_DEFS

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "gen_detection_docs.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("gen_detection_docs", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_committed_docs_are_up_to_date() -> None:
    gen = _load()
    assert gen.OUTPUT.read_text(encoding="utf-8") == gen.render(), (
        "docs/detections.md is stale: run python scripts/gen_detection_docs.py"
    )


def test_every_id_documented() -> None:
    text = _load().render()
    for finding_id in FINDING_DEFS:
        assert f"### {finding_id}" in text
    assert "counts each ID **once at full points**" in text


def test_check_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gen = _load()
    target = tmp_path / "detections.md"
    monkeypatch.setattr(gen, "OUTPUT", target)
    assert gen.main(["--check"]) == 1  # missing file is stale
    assert gen.main([]) == 0
    assert gen.main(["--check"]) == 0
    target.write_text("edited by hand", encoding="utf-8")
    assert gen.main(["--check"]) == 1
