"""Scoring engine: weights, algorithm steps, boundaries, monotonicity and fixture calibration."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path

import pytest
import responses
from pydantic import SecretStr

from phishlens.analysis import analyze_email
from phishlens.config import Settings
from phishlens.detectors.findings import FINDING_DEFS, make_finding
from phishlens.intel import IntelCache
from phishlens.intel.enrich import IntelSession
from phishlens.intel.http import HttpClient
from phishlens.intel.virustotal import VirusTotal
from phishlens.models import IOC, Finding, IntelResult, ParsedEmail
from phishlens.scoring.actions import recommend
from phishlens.scoring.engine import intel_coverage, reweigh, round_half_up, score_findings
from phishlens.scoring.weights import WeightsError, default_weights, load_weights, parse_weights
from tests.conftest import FakeClock

W = default_weights()
Parse = Callable[[str], ParsedEmail]


def f(finding_id: str, severity: str | None = None) -> Finding:
    return make_finding(finding_id, f"evidence for {finding_id}", severity=severity)  # type: ignore[arg-type]


def score(*findings: Finding) -> int:
    return score_findings(list(findings), W).score


# ------------------------------------------------------------------ weights file


def test_every_finding_has_a_weight_and_every_weight_an_id() -> None:
    assert set(W.points) == set(FINDING_DEFS)


def test_per_severity_override() -> None:
    assert W.points_for("ATT_MACRO", "high") == 25
    assert W.points_for("ATT_MACRO", "critical") == 35
    assert W.points_for("ATT_MACRO", "info") == 0  # info is always 0
    assert W.points_for("AUTH_SPF_FAIL", "low") == 20  # plain ints ignore severity
    assert f("ATT_MACRO", "critical").score == 35


def _yaml_with(**changes: object) -> str:
    data = json.loads(json.dumps(W.model_dump(mode="json")))
    data.update(changes)
    return json.dumps(data)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        (
            {"points": {**W.model_dump(mode="json")["points"], "NOT_A_FINDING": 5}},
            "unknown finding IDs",
        ),
        ({"points": {"AUTH_SPF_FAIL": 20}}, "no points for"),
        ({"category_multipliers": [0.5, 1.0]}, "must not increase"),
        ({"category_multipliers": [1.5]}, "between 0 and 1"),
        ({"verdict_thresholds": {"suspicious": 60, "malicious": 30}}, "must be > suspicious"),
        ({"force_malicious": ["NOPE"]}, "unknown finding IDs"),
        ({"surprise": 1}, "Extra inputs"),
    ],
)
def test_invalid_weights_fail_clearly(changes: dict[str, object], message: str) -> None:
    with pytest.raises(WeightsError, match=message):
        parse_weights(_yaml_with(**changes), "custom.yaml")


def test_negative_points_and_bad_yaml(tmp_path: Path) -> None:
    pts = {**W.model_dump(mode="json")["points"], "CNT_URGENCY": -5}
    with pytest.raises(WeightsError, match="points must be >= 0"):
        parse_weights(_yaml_with(points=pts))
    with pytest.raises(WeightsError, match="not valid YAML"):
        parse_weights("points: [unclosed")
    with pytest.raises(WeightsError, match="YAML mapping"):
        parse_weights("- a list")
    with pytest.raises(WeightsError, match="cannot read weights file"):
        load_weights(tmp_path / "missing.yaml")


def test_custom_weights_file(tmp_path: Path) -> None:
    pts = {**W.model_dump(mode="json")["points"], "CNT_URGENCY": 50}
    path = tmp_path / "w.yaml"
    path.write_text(_yaml_with(points=pts), encoding="utf-8")
    custom = load_weights(path)
    assert custom.points_for("CNT_URGENCY", "low") == 50
    assert load_weights(None) is W


# ------------------------------------------------------------------ algorithm steps


def test_round_half_up() -> None:
    assert [round_half_up(x) for x in (2.5, 3.5, 7.5, 1.25, 0.49)] == [3, 4, 8, 1, 0]


def test_info_findings_score_zero_and_are_ignored() -> None:
    b = score_findings([f("URL_QR_CODE", "info"), f("INTEL_VT_SUSPICIOUS", "info")], W)
    assert (b.score, b.contributions, b.verdict) == (0, [], "clean")


def test_each_id_counted_once_with_highest_points() -> None:
    b = score_findings([f("ATT_MACRO"), f("ATT_MACRO", "critical"), f("ATT_MACRO")], W)
    (c,) = b.contributions
    assert (c.base_points, c.applied_points, c.instances) == (35, 35, 3)


def test_category_multipliers_and_half_up_rounding() -> None:
    # url category: 25, 20, 15, 5 → 25 + 10 + round(3.75)=4 + round(1.25)=1
    b = score_findings(
        [f("URL_LOOKALIKE"), f("URL_TEXT_MISMATCH"), f("URL_IP_HOST"), f("URL_SHORTENER")], W
    )
    assert [(c.finding_id, c.multiplier, c.applied_points) for c in b.contributions] == [
        ("URL_LOOKALIKE", 1.0, 25),
        ("URL_TEXT_MISMATCH", 0.5, 10),
        ("URL_IP_HOST", 0.25, 4),
        ("URL_SHORTENER", 0.25, 1),
    ]
    assert b.raw_total == 40


def test_categories_are_independent() -> None:
    assert score(f("URL_LOOKALIKE"), f("AUTH_DMARC_FAIL")) == 50  # both at ×1.0


def test_cap_at_100() -> None:
    ids = ("AUTH_DMARC_FAIL", "URL_LOOKALIKE", "ATT_DOUBLE_EXT", "HDR_DISPLAYNAME_SPOOF",
           "CNT_CREDENTIAL_REQUEST")  # fmt: skip
    b = score_findings([f(i) for i in ids], W)
    assert b.raw_total > 100 and b.score == 100


def test_force_malicious_floor() -> None:
    b = score_findings([f("INTEL_URLHAUS_HIT")], W)
    assert (b.verdict, b.score, b.raw_total) == ("malicious", 80, 40)
    assert b.overrides == ["force_malicious: INTEL_URLHAUS_HIT", "score floor: 40 → 80"]
    high = score_findings([f("INTEL_VT_MALICIOUS"), f("AUTH_DMARC_FAIL"), f("URL_LOOKALIKE"),
                           f("ATT_DOUBLE_EXT")], W)  # fmt: skip
    assert high.score == 100 and high.overrides == ["force_malicious: INTEL_VT_MALICIOUS"]


def test_info_force_finding_does_not_force() -> None:
    assert score_findings([f("INTEL_VT_MALICIOUS", "info")], W).verdict == "clean"


@pytest.mark.parametrize(
    ("points", "verdict"),
    [(29, "clean"), (30, "suspicious"), (59, "suspicious"), (60, "malicious"), (0, "clean")],
)
def test_verdict_boundaries(points: int, verdict: str) -> None:
    pts = {k: 0 for k in W.points}
    pts["CNT_URGENCY"] = points
    custom = parse_weights(_yaml_with(points=pts))
    b = score_findings([f("CNT_URGENCY")], custom)
    assert (b.score, b.verdict) == (points, verdict)


def test_top_reasons() -> None:
    b = score_findings([f("CNT_URGENCY"), f("ATT_DOUBLE_EXT"), f("AUTH_DMARC_FAIL"),
                        f("URL_LOOKALIKE")], W)  # fmt: skip
    assert b.top_reasons == [
        "Executable hidden behind a double extension: evidence for ATT_DOUBLE_EXT",
        "DMARC failed: evidence for AUTH_DMARC_FAIL",
        "Domain imitates a known brand: evidence for URL_LOOKALIKE",
    ]
    long = make_finding("CNT_URGENCY", "x" * 300)
    assert len(score_findings([long], W).top_reasons[0]) == 160


def test_reweigh_uses_active_weights() -> None:
    pts = {**W.model_dump(mode="json")["points"], "CNT_URGENCY": 42}
    custom = parse_weights(_yaml_with(points=pts))
    assert [x.score for x in reweigh([f("CNT_URGENCY"), f("CNT_URGENCY", "info")], custom)] == [
        42,
        0,
    ]


def test_intel_coverage() -> None:
    ioc = IOC("url", "https://a.example.net/", "html_href", 4)
    ok = IntelResult("virustotal", ioc, "clean")
    allow = IntelResult("phishlens", ioc, "skipped", detail="allowlisted")
    skipped = IntelResult("virustotal", ioc, "skipped", detail="rate limit budget")
    error = IntelResult("virustotal", ioc, "error", detail="HTTP 500")
    assert intel_coverage([ok], intel_ran=False) == "none"
    assert intel_coverage([], intel_ran=True) == "full"
    assert intel_coverage([ok, allow], intel_ran=True) == "full"
    assert intel_coverage([ok, skipped], intel_ran=True) == "partial"
    assert intel_coverage([error], intel_ran=True) == "partial"


# ------------------------------------------------------------------ monotonicity


_SCORING_IDS = sorted(i for i in FINDING_DEFS if i != "DETECTOR_ERROR")
_BASES = [
    [],
    ["URL_LOOKALIKE"],
    ["URL_LOOKALIKE", "URL_TEXT_MISMATCH", "URL_IP_HOST"],
    ["AUTH_DMARC_FAIL", "HDR_DISPLAYNAME_SPOOF", "CNT_URGENCY", "ATT_EXECUTABLE"],
    ["INTEL_VT_SUSPICIOUS", "ATT_MACRO", "URL_SHORTENER", "HDR_RETURNPATH_MISMATCH"],
]


@pytest.mark.parametrize("finding_id", _SCORING_IDS)
@pytest.mark.parametrize("base", range(len(_BASES)))
def test_adding_a_finding_never_lowers_the_score(finding_id: str, base: int) -> None:
    before = [f(i) for i in _BASES[base]]
    for severity in (None, "critical"):
        after = [*before, f(finding_id, severity)]
        assert score_findings(after, W).score >= score_findings(before, W).score
        verdicts = ["clean", "suspicious", "malicious"]
        assert verdicts.index(score_findings(after, W).verdict) >= verdicts.index(
            score_findings(before, W).verdict
        )


# ------------------------------------------------------------------ calibration (offline)


@pytest.mark.parametrize(
    ("fixture", "allowed"),
    [
        ("benign_newsletter.eml", {"clean"}),
        ("auth_pass.eml", {"clean"}),
        ("html_mismatch.eml", {"malicious"}),
        ("html_login_attachment.eml", {"malicious"}),
        ("attachment_double_ext.eml", {"malicious"}),
        ("lookalike_from.eml", {"suspicious", "malicious"}),
        ("freemail_brand.eml", {"suspicious", "malicious"}),
        ("auth_fail_only.eml", {"suspicious"}),
    ],
)
def test_fixture_calibration(parsed: Parse, fixture: str, allowed: set[str]) -> None:
    result = analyze_email(parsed(fixture))
    assert result.verdict in allowed, (result.score, result.breakdown.contributions)
    assert result.breakdown.intel_coverage == "none"


@responses.activate
def test_eicar_with_mocked_vt_is_malicious_with_floor(
    parsed: Parse, tmp_path: Path, clock: FakeClock
) -> None:
    stats = {"malicious": 60, "suspicious": 0, "harmless": 0, "undetected": 14}
    body = {"data": {"id": "x", "attributes": {"last_analysis_stats": stats}}}
    responses.add(
        responses.GET, re.compile(r"https://www\.virustotal\.com/api/v3/files/.*"), json=body
    )
    responses.add(responses.GET, re.compile(r"https://www\.virustotal\.com/api/v3/.*"), status=404)
    vt = VirusTotal(SecretStr("k"), HttpClient("VT", auth_message="x",
                    allowed_methods=frozenset({"GET"}), sleep=clock.sleep))  # fmt: skip
    session = IntelSession([vt], IntelCache(tmp_path / "i.db", clock=clock), clock=clock,
                           sleep=clock.sleep)  # fmt: skip
    result = analyze_email(parsed("eicar_attachment.eml"), session=session)
    b = result.breakdown
    assert result.verdict == "malicious" and b.score == 80
    assert "force_malicious: INTEL_VT_MALICIOUS" in b.overrides
    assert any(o.startswith("score floor:") for o in b.overrides)
    assert b.intel_coverage == "full"
    assert Settings  # imported for type completeness


# ------------------------------------------------------------------ actions


def test_actions_for_malicious_phish(parsed: Parse) -> None:
    result = analyze_email(parsed("html_mismatch.eml"))
    assert result.actions[0].startswith("Quarantine the message tenant-wide")
    assert any(a.startswith("Block the listed URLs") for a in result.actions)
    assert any("reset their password" in a for a in result.actions)
    assert any("abuse contact" in a for a in result.actions)
    assert len(result.actions) <= 6 and len(set(result.actions)) == len(result.actions)


def test_actions_for_clean_without_intel(parsed: Parse) -> None:
    actions = analyze_email(parsed("auth_pass.eml")).actions
    assert actions == [
        "Re-run with threat intel enabled (API keys configured, without --offline) before "
        "closing: this verdict was computed without threat intel.",
        "No action needed; close the ticket if the user report has no other context.",
    ]


def test_actions_for_attachments_and_partial_intel() -> None:
    b = score_findings([f("ATT_EXECUTABLE"), f("AUTH_MISSING")], W, coverage="partial")
    actions = recommend(b, [f("ATT_EXECUTABLE"), f("AUTH_MISSING")])
    assert any(a.startswith("Block the attachment hashes") for a in actions)
    assert actions[-1].startswith("Some threat-intel lookups were skipped")
