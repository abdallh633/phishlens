"""CLI: --format / -o routing, batch mode, summaries, --fail-on, --weights, exit codes."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from phishlens.cli import app

runner = CliRunner(env={"COLUMNS": "200", "PHISHLENS_FIXED_TIME": "2026-11-26T12:00:00+00:00"})
FIXTURES = Path(__file__).parent / "fixtures"


def _fx(name: str) -> str:
    return str(FIXTURES / name)


@pytest.fixture
def mailbox(tmp_path: Path) -> Path:
    box = tmp_path / "box"
    (box / "sub").mkdir(parents=True)
    for name in ("html_mismatch.eml", "auth_pass.eml", "freemail_brand.eml"):
        shutil.copy(FIXTURES / name, box / name)
    shutil.copy(FIXTURES / "auth_pass.eml", box / "sub" / "auth_pass.eml")  # same stem
    (box / "broken.eml").write_bytes(b"")  # empty file: parse error
    (box / "notes.txt").write_text("ignored", encoding="utf-8")
    return box


# ------------------------------------------------------------------ single file


def test_single_file_html_to_path(tmp_path: Path) -> None:
    out = tmp_path / "report.html"
    result = runner.invoke(app, ["analyze", _fx("html_mismatch.eml"), "--format", "html",
                                 "-o", str(out), "--offline"])  # fmt: skip
    assert result.exit_code == 0, result.output
    html = out.read_text(encoding="utf-8")
    assert html.startswith("<!DOCTYPE html>") and "MALICIOUS" in html


def test_single_file_several_formats_into_dir(tmp_path: Path) -> None:
    out = tmp_path / "reports"
    result = runner.invoke(app, ["analyze", _fx("html_mismatch.eml"), "-f", "md", "-f", "json",
                                 "-f", "terminal", "-o", str(out), "--offline"])  # fmt: skip
    assert result.exit_code == 0, result.output
    assert sorted(p.name for p in out.iterdir()) == ["html_mismatch.json", "html_mismatch.md"]
    assert "Verdict" in result.output  # terminal still printed


def test_single_format_to_stdout_and_fixed_time() -> None:
    result = runner.invoke(app, ["analyze", _fx("auth_pass.eml"), "-f", "json", "--offline"])
    data = json.loads(result.output)
    assert data["metadata"]["analyzed_at"] == "2026-11-26T12:00:00+00:00"
    assert data["verdict"]["verdict"] == "clean"
    md = runner.invoke(app, ["analyze", _fx("auth_pass.eml"), "-f", "md", "--offline"]).output
    assert md.startswith("# PhishLens report")


def test_several_formats_without_output_is_usage_error() -> None:
    result = runner.invoke(app, ["analyze", _fx("auth_pass.eml"), "-f", "md", "-f", "json"])
    assert result.exit_code == 2 and "need -o DIR" in result.output


@pytest.mark.parametrize(
    ("fail_on", "fixture", "code"),
    [
        ("malicious", "html_mismatch.eml", 1),
        ("suspicious", "html_mismatch.eml", 1),
        ("malicious", "freemail_brand.eml", 0),
        ("suspicious", "freemail_brand.eml", 1),
        ("suspicious", "auth_pass.eml", 0),
    ],
)
def test_fail_on(fail_on: str, fixture: str, code: int) -> None:
    result = runner.invoke(app, ["analyze", _fx(fixture), "--offline", "-f", "json",
                                 "--fail-on", fail_on])  # fmt: skip
    assert result.exit_code == code


def test_bad_weights_is_usage_error(tmp_path: Path) -> None:
    bad = tmp_path / "w.yaml"
    bad.write_text("points: {}\n", encoding="utf-8")
    result = runner.invoke(app, ["analyze", _fx("auth_pass.eml"), "--weights", str(bad)])
    assert result.exit_code == 2 and "invalid weights file" in result.output


def test_custom_weights_change_the_score(tmp_path: Path) -> None:
    from phishlens.scoring.weights import default_weights

    data = default_weights().model_dump(mode="json")
    data["points"]["HDR_RETURNPATH_MISMATCH"] = 40
    custom = tmp_path / "w.yaml"
    custom.write_text(json.dumps(data), encoding="utf-8")
    out = runner.invoke(app, ["analyze", _fx("benign_newsletter.eml"), "-f", "json",
                              "--offline", "--weights", str(custom)]).output  # fmt: skip
    report = json.loads(out)
    assert report["verdict"]["score"] == 40 and report["verdict"]["verdict"] == "suspicious"
    assert report["findings"][0]["score"] == 40  # findings re-weighed too


def test_export_iocs_single(tmp_path: Path) -> None:
    csv_path = tmp_path / "iocs.csv"
    result = runner.invoke(app, ["analyze", _fx("html_mismatch.eml"), "--offline",
                                 "--export-iocs", str(csv_path)])  # fmt: skip
    assert result.exit_code == 0
    assert csv_path.read_text(encoding="utf-8").startswith("# WARNING")


# ------------------------------------------------------------------ batch


def test_batch_writes_reports_and_summaries(mailbox: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    result = runner.invoke(app, ["analyze", str(mailbox), "-o", str(out), "-f", "md", "-f",
                                 "json", "--offline"])  # fmt: skip
    assert result.exit_code == 0, result.output
    names = sorted(p.name for p in out.iterdir())
    assert names == [
        "auth_pass.json", "auth_pass.md", "freemail_brand.json", "freemail_brand.md",
        "html_mismatch.json", "html_mismatch.md", "summary.json", "summary.md",
    ]  # fmt: skip
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert [(r["file"], r["verdict"]) for r in summary] == [
        ("html_mismatch.eml", "malicious"),
        ("freemail_brand.eml", "suspicious"),
        ("auth_pass.eml", "clean"),
        ("broken.eml", "error"),  # the batch carried on
    ]
    assert summary[0]["top_finding"] == "AUTH_DMARC_FAIL"
    assert summary[0]["intel_coverage"] == "none"
    assert "Batch summary (4 emails)" in result.output
    assert (out / "summary.md").read_text(encoding="utf-8").startswith("# PhishLens batch summary")


def test_batch_recursive_handles_duplicate_stems(mailbox: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    result = runner.invoke(app, ["analyze", str(mailbox), "-o", str(out), "-f", "json",
                                 "--offline", "--recursive"])  # fmt: skip
    assert result.exit_code == 0, result.output
    names = {p.name for p in out.iterdir()}
    assert {"auth_pass.json", "sub__auth_pass.json"} <= names


def test_batch_terminal_only_and_fail_on(mailbox: Path, tmp_path: Path) -> None:
    csv_path = tmp_path / "all.csv"
    result = runner.invoke(app, ["analyze", str(mailbox), "--offline", "--fail-on", "malicious",
                                 "--export-iocs", str(csv_path)])  # fmt: skip
    assert result.exit_code == 1
    assert "Batch summary" in result.output and "MALICIOUS" in result.output
    assert "html_mismatch.eml" in csv_path.read_text(encoding="utf-8")


def test_batch_usage_errors(mailbox: Path, tmp_path: Path) -> None:
    no_out = runner.invoke(app, ["analyze", str(mailbox), "-f", "json", "--offline"])
    assert no_out.exit_code == 2 and "needs -o DIR" in no_out.output
    a_file = tmp_path / "x.txt"
    a_file.write_text("x", encoding="utf-8")
    bad_out = runner.invoke(app, ["analyze", str(mailbox), "-f", "json", "-o", str(a_file)])
    assert bad_out.exit_code == 2 and "must be a folder" in bad_out.output


def test_help_documents_exit_codes() -> None:
    result = runner.invoke(app, ["analyze", "--help"])
    assert "Exit codes" in result.output and "--fail-on" in result.output
