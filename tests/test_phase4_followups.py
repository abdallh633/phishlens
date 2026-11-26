"""Phase 5 §0: breakdown-based points in reports, --fail-on-error, auth-failure-only guard."""

from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from typer.testing import CliRunner

from phishlens.analysis import analyze_email
from phishlens.cli import app
from phishlens.models import ParsedEmail
from phishlens.parser import parse_email
from phishlens.report import render_html, render_markdown
from phishlens.report.view import build_view, finding_rows

FIXTURES = sorted((Path(__file__).parent / "fixtures").glob("*.eml"))
Parse = Callable[[str], ParsedEmail]
runner = CliRunner(env={"COLUMNS": "220"})


@pytest.mark.parametrize("path", FIXTURES, ids=lambda p: p.name)
def test_shown_points_sum_to_raw_total(path: Path) -> None:
    result = analyze_email(parse_email(path))
    main, context = finding_rows(result)
    assert sum(r.points for r in main) == result.breakdown.raw_total
    assert all(r.points == 0 for r in context)
    counted = [r.id for r in main if r.counted]
    assert len(counted) == len(set(counted)) == len(result.breakdown.contributions)


def test_duplicate_instances_are_counted_once(parsed: Parse) -> None:
    view = build_view(analyze_email(parsed("html_mismatch.eml")))
    lookalikes = [r for r in view.findings if r.id == "URL_LOOKALIKE"]
    assert [(r.points, r.points_label, r.counted) for r in lookalikes] == [
        (25, "25", True),
        (0, "+0 · counted once", False),
    ]
    text = next(r for r in view.findings if r.id == "URL_TEXT_MISMATCH")
    assert text.points_label == "10 (20 × 0.5)"


def test_reports_show_breakdown_points(parsed: Parse) -> None:
    result = analyze_email(parsed("html_mismatch.eml"))
    markdown, html = render_markdown(result), render_html(result)
    assert "| \\+0 · counted once |" in markdown and "10 \\(20 × 0.5\\)" in markdown
    assert 'class="pts uncounted"' in html and "10 (20 × 0.5)" in html
    fixture = str(Path(__file__).parent / "fixtures" / "html_mismatch.eml")
    terminal = runner.invoke(app, ["analyze", fixture, "--offline"]).output
    assert "+0 · counted once" in terminal and "10 (20 × 0.5)" in terminal


def test_auth_failure_alone_is_only_suspicious(parsed: Parse) -> None:
    result = analyze_email(parsed("auth_fail_only.eml"))
    assert result.verdict == "suspicious"
    assert {c.category for c in result.breakdown.contributions} == {"auth"}


def test_auth_fail_is_malicious_because_of_its_lure(parsed: Parse) -> None:
    b = analyze_email(parsed("auth_fail.eml")).breakdown
    auth = sum(c.applied_points for c in b.contributions if c.category == "auth")
    assert b.verdict == "malicious"
    assert auth < 60 and b.raw_total - auth >= 30  # the auth part alone isn't malicious


@pytest.fixture
def box_with_broken_mail(tmp_path: Path) -> Path:
    box = tmp_path / "box"
    box.mkdir()
    shutil.copy(Path(__file__).parent / "fixtures" / "auth_pass.eml", box / "ok.eml")
    (box / "broken.eml").write_bytes(b"")
    return box


def test_fail_on_error(box_with_broken_mail: Path) -> None:
    args = ["analyze", str(box_with_broken_mail), "--offline"]
    assert runner.invoke(app, args).exit_code == 0  # not by default
    assert runner.invoke(app, [*args, "--fail-on-error"]).exit_code == 1
    help_text = runner.invoke(app, ["analyze", "--help"]).output
    assert "--fail-on-error" in help_text


def test_fail_on_error_without_errors(tmp_path: Path) -> None:
    box = tmp_path / "box"
    box.mkdir()
    shutil.copy(Path(__file__).parent / "fixtures" / "auth_pass.eml", box / "ok.eml")
    assert runner.invoke(app, ["analyze", str(box), "--offline", "--fail-on-error"]).exit_code == 0
