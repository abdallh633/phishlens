from __future__ import annotations

import json

from typer.testing import CliRunner

from phishlens import __version__
from phishlens.cli import app

# Wide terminal so Rich never folds the strings we assert on.
runner = CliRunner(env={"COLUMNS": "220"})


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "parse" in result.output


def test_parse_tables(fixture_path) -> None:
    result = runner.invoke(app, ["parse", str(fixture_path("html_mismatch.eml"))])
    assert result.exit_code == 0, result.output
    out = result.output
    assert "Email summary" in out
    assert "Authentication" in out
    assert "softfail" in out
    assert "paypa1-account[.]com" in out  # defanged
    assert "hxxps://paypal[.]com" in out  # display text defanged too
    assert "https://secure-login" not in out  # nothing live / clickable


def test_parse_attachments_and_hops(fixture_path) -> None:
    out = runner.invoke(app, ["parse", str(fixture_path("attachment_double_ext.eml"))]).output
    assert "invoice.pdf.exe" in out and "double_extension" in out
    out = runner.invoke(app, ["parse", str(fixture_path("received_chain.eml"))]).output
    assert "198.51.100[.]23" in out and "Received hops" in out
    assert "198.51.100.23" not in out  # IPs are defanged for humans
    out = runner.invoke(app, ["parse", str(fixture_path("safelinks.eml"))]).output
    assert "(unwrapped)" in out


def test_parse_empty_sections(fixture_path) -> None:
    out = runner.invoke(app, ["parse", str(fixture_path("no_auth.eml"))]).output
    assert "No Received headers." in out
    assert "No URLs found." in out
    assert "No attachments." in out
    assert "missing" in out


def test_markup_in_data_is_not_interpreted(tmp_path) -> None:
    p = tmp_path / "markup.eml"
    p.write_bytes(b"From: x@example.com\nSubject: [bold red]boom[/bold red]\n\nhi\n")
    out = runner.invoke(app, ["parse", str(p)]).output
    assert "[bold red]boom[/bold red]" in out


def test_parse_json(fixture_path) -> None:
    result = runner.invoke(app, ["parse", "--json", str(fixture_path("received_chain.eml"))])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["received"][0]["timestamp"] == "2024-11-05T08:59:58+00:00"
    assert data["auth"]["spf"] == "softfail"


def test_parse_json_keeps_raw_and_defanged(fixture_path) -> None:
    result = runner.invoke(app, ["parse", "--json", str(fixture_path("html_mismatch.eml"))])
    url = json.loads(result.output)["urls"][0]
    assert url["raw"].startswith("https://secure-login.")
    assert url["defanged"].startswith("hxxps://secure-login[.]")


def test_parse_error_exit_code(tmp_path) -> None:
    result = runner.invoke(app, ["parse", str(tmp_path / "missing.eml")])
    assert result.exit_code == 2
    assert "not found" in result.output


def test_parse_defangs_headers(fixture_path) -> None:
    out = runner.invoke(app, ["parse", str(fixture_path("html_mismatch.eml"))]).output
    assert "service@paypa1-account[.]com" in out
    assert "help@paypal-resolution-center[.]com" in out
    assert "smtp[.]paypa1-account[.]com" in out  # received host
    assert "service@paypa1-account.com" not in out


def test_analyze_table_sorted(fixture_path) -> None:
    result = runner.invoke(app, ["analyze", str(fixture_path("html_mismatch.eml"))])
    assert result.exit_code == 0, result.output
    out = result.output
    assert "Findings (" in out and "Verdict" in out and "Recommended actions" in out
    for finding_id in ("AUTH_DMARC_FAIL", "URL_TEXT_MISMATCH", "URL_LOOKALIKE", "CNT_URGENCY"):
        assert finding_id in out
    assert out.index("HIGH") < out.index("MEDIUM") < out.index("LOW")
    assert "paypa1-account.com" not in out


def test_analyze_clean(fixture_path) -> None:
    result = runner.invoke(app, ["analyze", str(fixture_path("auth_pass.eml"))])
    assert result.exit_code == 0
    assert "No findings." in result.output


def test_analyze_json(fixture_path) -> None:
    result = runner.invoke(
        app, ["analyze", "--format", "json", "--offline", str(fixture_path("html_mismatch.eml"))]
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    ids = {f["id"] for f in data["findings"]}
    assert {"AUTH_DMARC_FAIL", "URL_LOOKALIKE"} <= ids
    assert data["summary"]["from_addr"] == "service@paypa1-account.com"  # JSON keeps raw values


def test_analyze_error_exit_code(tmp_path) -> None:
    assert runner.invoke(app, ["analyze", str(tmp_path / "missing.eml")]).exit_code == 2
