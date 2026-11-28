"""ML: training smoke test, safe loading, scoring integration, predict-url (needs the ml extra)."""

from __future__ import annotations

import json
import shutil
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from typer.testing import CliRunner

pytest.importorskip("sklearn")

from phishlens.analysis import analyze_email  # noqa: E402
from phishlens.cli import app  # noqa: E402
from phishlens.detectors import load_context  # noqa: E402
from phishlens.detectors.findings import make_finding  # noqa: E402
from phishlens.ml import predict  # noqa: E402
from phishlens.ml import score as ml_score  # noqa: E402
from phishlens.ml.predict import (  # noqa: E402
    NOT_INSTALLED,
    ModelUnavailable,
    bundled_dir,
    load_model,
    try_load_model,
)
from phishlens.ml.score import MAX_ML_URLS, STRICT_MIN_DOMAINS, score_email  # noqa: E402
from phishlens.ml.train import (  # noqa: E402
    TrainConfig,
    _threshold_at_fpr,
    build_dataset,
    label_check,
    train,
)
from phishlens.models import ParsedEmail  # noqa: E402
from phishlens.scoring.engine import score_findings  # noqa: E402
from phishlens.scoring.weights import default_weights  # noqa: E402
from tests.conftest import auth, make_email, url  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "data" / "sample_urls.csv"
Parse = Callable[[str], ParsedEmail]
runner = CliRunner(env={"COLUMNS": "200"})


@pytest.fixture(scope="module")
def tiny_model(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A model trained on data/sample_urls.csv (fast: < 10 s)."""
    out = tmp_path_factory.mktemp("model")
    cfg = TrainConfig(max_iter=20, calibration_folds=2, plots_dir=out / "plots",
                      importance_samples=50)  # fmt: skip
    train(SAMPLE, out, cfg, url_col="url", label_col="label", phishing_value="1",
          dataset_name="sample", log=lambda m: None)  # fmt: skip
    return out


# ------------------------------------------------------------------ training


def test_training_smoke(tiny_model: Path) -> None:
    manifest = json.loads((tiny_model / "url_model.manifest.json").read_text("utf-8"))
    assert (tiny_model / "url_model.joblib").stat().st_size < 5 * 1024 * 1024
    assert manifest["feature_version"] == 1 and manifest["seed"] == 1337
    # (a 200-row sample can calibrate every benign probability to 0.0, hence >= 0)
    assert 0 <= manifest["thresholds"]["medium"] <= manifest["thresholds"]["high"] <= 1
    assert set(manifest["metrics"]) == {
        "logreg_full",
        "hgb_full",
        "hgb_host_tokens",
        "hgb_host",
        "hgb_domain",
    }
    assert manifest["dataset"]["split"]["grouped_by"] == "registered domain"
    for name in ("confusion_matrix", "roc_curve", "pr_curve", "feature_importance"):
        assert (tiny_model / "plots" / f"{name}.png").stat().st_size > 1000


def test_dataset_dedupe_conflicts_and_groups() -> None:
    rows = [
        ("HTTP://A.example.com/x", 1),
        ("http://a.example.com/x", 1),
        ("http://b.example.com/", 0),
        ("http://b.example.com/", 1),
        ("c.example.org", 0),
    ]
    ds = build_dataset(rows)
    assert ds.urls == ["http://a.example.com/x", "http://c.example.org"]
    assert ds.labels == [1, 0] and ds.groups == ["example.com", "example.org"]
    assert (ds.dropped_duplicates, ds.dropped_conflicts) == (2, 1)
    rows = [
        ("https://www.google.com", 0),  # homepage of a known site: counted
        ("https://wikipedia.org/", 0),  # homepage: counted
        ("https://sites.google.com/view/x", 1),  # deep link (often hosted phishing): ignored
        ("http://evil.example", 1),
    ]
    assert label_check(rows) == {"phishing": 0, "benign": 2}


def test_threshold_at_fpr() -> None:
    benign = [i / 100 for i in range(100)]  # 0.00 .. 0.99
    t = _threshold_at_fpr(benign, 0.05)
    assert sum(p >= t for p in benign) <= 5 and t > 0.94
    assert _threshold_at_fpr([], 0.01) == 0.5


# ------------------------------------------------------------------ safe loading


def test_bundled_model_loads_and_scores() -> None:
    model = load_model()
    assert model.t_medium <= model.t_high
    (lure, benign) = model.score(
        ["https://secure-login.paypa1-account.com/verify?id=1", "https://www.wikipedia.org/"]
    )
    assert lure.prob > benign.prob


def test_tampered_model_is_refused(tiny_model: Path, tmp_path: Path) -> None:
    copy = tmp_path / "m"
    shutil.copytree(tiny_model, copy)
    (copy / "url_model.joblib").write_bytes(b"tampered" + (copy / "url_model.joblib").read_bytes())
    with pytest.raises(ModelUnavailable, match="hash does not match"):
        load_model(copy / "url_model.joblib", trust=True)


def test_custom_model_needs_trust(tiny_model: Path) -> None:
    with pytest.raises(ModelUnavailable, match="needs --trust-model"):
        load_model(tiny_model / "url_model.joblib")
    model = load_model(tiny_model / "url_model.joblib", trust=True)
    assert model.notes == [predict.UNTRUSTED_WARNING]
    result = runner.invoke(app, ["analyze", str(ROOT / "tests/fixtures/auth_pass.eml"),
                                 "--model", str(tiny_model / "url_model.joblib")])  # fmt: skip
    assert result.exit_code == 2 and "--trust-model" in result.output


def test_sklearn_version_mismatch_skips(tiny_model: Path, tmp_path: Path) -> None:
    copy = tmp_path / "m"
    shutil.copytree(tiny_model, copy)
    manifest = json.loads((copy / "url_model.manifest.json").read_text("utf-8"))
    manifest["sklearn_version"] = "0.1.0"
    (copy / "url_model.manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    model, note = try_load_model(copy / "url_model.joblib", trust=True)
    assert model is None and note and "trained with scikit-learn 0.1.0" in note


def test_feature_mismatch_and_missing_files(tiny_model: Path, tmp_path: Path) -> None:
    copy = tmp_path / "m"
    shutil.copytree(tiny_model, copy)
    manifest = json.loads((copy / "url_model.manifest.json").read_text("utf-8"))
    manifest["feature_version"] = 99
    (copy / "url_model.manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert "features do not match" in (
        try_load_model(copy / "url_model.joblib", trust=True)[1] or ""
    )
    assert "not found" in (try_load_model(tmp_path / "nope.joblib", trust=True)[1] or "")
    (copy / "url_model.manifest.json").write_text("{not json", encoding="utf-8")
    assert "unreadable" in (try_load_model(copy / "url_model.joblib", trust=True)[1] or "")


def test_missing_sklearn_skips(monkeypatch: pytest.MonkeyPatch, parsed: Parse) -> None:
    monkeypatch.setitem(sys.modules, "sklearn", None)  # import sklearn -> ImportError
    model, note = try_load_model()
    assert model is None and note == NOT_INSTALLED
    out = runner.invoke(app, ["analyze", str(ROOT / "tests/fixtures/html_mismatch.eml"),
                              "--offline"]).output  # fmt: skip
    assert NOT_INSTALLED in out


# ------------------------------------------------------------------ scoring integration


def test_ml_findings_bands_and_url_category() -> None:
    model = load_model()
    email = make_email(urls=[url("https://secure-login.paypa1-account.com/verify?id=1&s=2")])
    section, findings = score_email(email, [], load_context(), model)
    assert section["model_version"] == model.version and section["skipped_reason"] is None
    (scored,) = section["scored"]
    assert scored["band"] in {"high", "medium", "low"}
    for f in findings:
        assert f.category == "url" and f.evidence.startswith("ML model: ")
        assert "hxxps://secure-login[.]paypa1-account[.]com" in f.evidence


def test_ml_weights_per_band_and_diminishing_returns() -> None:
    w = default_weights()
    assert w.points_for("ML_URL_PHISHY", "high") == 20
    assert w.points_for("ML_URL_PHISHY", "medium") == 10
    alone = score_findings([make_finding("ML_URL_PHISHY", "x")], w)
    assert alone.contributions[0].applied_points == 20  # first in `url`: full points
    with_heuristic = score_findings(
        [make_finding("ML_URL_PHISHY", "x"), make_finding("URL_LOOKALIKE", "y")], w
    )
    ml = next(c for c in with_heuristic.contributions if c.finding_id == "ML_URL_PHISHY")
    assert ml.multiplier == 0.5 and ml.applied_points == 10  # correlated signal discounted


def test_ml_url_cap_and_skips() -> None:
    model = load_model()
    many = make_email(urls=[url(f"https://site{i}-shop.example/") for i in range(80)])
    section, _ = score_email(many, [], load_context(), model)
    assert len(section["scored"]) == section["scored_domains"] == MAX_ML_URLS
    skipped = make_email(urls=[url("https://www.google.com/x"), url("https://x.example.net/a.png",
                                                                    "html_img")])  # fmt: skip
    assert score_email(skipped, [], load_context(), model)[0]["scored"] == []
    off, findings = score_email(many, [], load_context(), None, "ML disabled (--no-ml)")
    assert (off["skipped_reason"], findings) == ("ML disabled (--no-ml)", [])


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
def test_calibration_holds_with_ml(parsed: Parse, fixture: str, allowed: set[str]) -> None:
    result = analyze_email(parsed(fixture), ml=load_model())
    assert result.verdict in allowed
    assert result.ml is not None and result.ml["skipped_reason"] is None


# ------------------------------------------------------------------ CLI


def test_predict_url_never_fetches() -> None:
    result = runner.invoke(app, ["predict-url", "https://secure-login.paypa1-account.com/x",
                                 "https://www.wikipedia.org/", "--json"])  # fmt: skip
    assert result.exit_code == 0, result.output
    rows = json.loads(result.output)
    assert [r["url"] for r in rows] == ["https://secure-login.paypa1-account.com/x",
                                        "https://www.wikipedia.org/"]  # fmt: skip
    table = runner.invoke(app, ["predict-url", "http://203.0.113.9/login"]).output
    assert "hxxp://203[.]0[.]113[.]9/login" in table and "never visited" in table
    assert "NEVER visited" in runner.invoke(app, ["predict-url", "--help"]).output


def test_analyze_shows_ml_section_and_no_ml(fixture_path) -> None:  # type: ignore[no-untyped-def]
    path = str(fixture_path("html_mismatch.eml"))
    out = runner.invoke(app, ["analyze", path, "--offline"]).output
    assert "ML URL model" in out
    data = json.loads(runner.invoke(app, ["analyze", path, "--offline", "-f", "json"]).output)
    assert data["ml"]["scored"] and data["ml"]["thresholds"]["high"] > 0
    off = json.loads(runner.invoke(app, ["analyze", path, "--no-ml", "-f", "json"]).output)
    assert off["ml"]["skipped_reason"] == "ML disabled (--no-ml)"
    assert "ML_URL_PHISHY" not in {f["id"] for f in off["findings"]}


def test_train_command(tmp_path: Path) -> None:
    result = runner.invoke(app, ["train-url-model", "--data", str(SAMPLE), "--out",
                                 str(tmp_path), "--url-col", "url", "--phishing-label", "1",
                                 "--max-iter", "10"])  # fmt: skip
    assert result.exit_code == 0, result.output
    assert (tmp_path / "url_model.manifest.json").exists()


def test_ham_urls_from_archive_and_folder(tmp_path: Path) -> None:
    import tarfile

    from phishlens.ml.train import ham_urls

    fixtures = ROOT / "tests" / "fixtures"
    archive = tmp_path / "ham.tar.bz2"
    with tarfile.open(archive, "w:bz2") as tar:
        tar.add(fixtures / "benign_newsletter.eml", arcname="ham/0001")
        tar.add(fixtures / "auth_pass.eml", arcname="ham/0002")
    folder = tmp_path / "dir"
    folder.mkdir()
    (folder / "a.eml").write_bytes((fixtures / "html_mismatch.eml").read_bytes())
    (folder / "broken").write_bytes(b"")  # unparsable: skipped
    urls = ham_urls([archive, folder])
    assert "https://www.contoso-outdoors.com/stores" in urls
    assert "https://www.example.com/news" in urls
    assert not any("sendgrid.net/wf/open" in u for u in urls)  # images are skipped
    assert "https://www.paypal.com/help" in urls
    assert ham_urls([archive], limit=2) == urls[:2]


def test_train_with_ham_check(tmp_path: Path) -> None:
    import tarfile

    archive = tmp_path / "ham.tar.bz2"
    with tarfile.open(archive, "w:bz2") as tar:
        tar.add(ROOT / "tests" / "fixtures" / "benign_newsletter.eml", arcname="ham/1")
    cfg = TrainConfig(max_iter=10, calibration_folds=2, ham_paths=[archive])
    manifest = train(SAMPLE, tmp_path / "m", cfg, url_col="url", phishing_value="1",
                     log=lambda m: None)  # fmt: skip
    assert manifest["cross_dataset"]["ham_urls"] >= 3
    assert all("high" in v["ham_fpr"] for v in manifest["metrics"].values())


def test_plots_skipped_without_matplotlib(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from phishlens.ml import train as train_mod

    monkeypatch.setitem(sys.modules, "matplotlib", None)  # import matplotlib -> ImportError
    train_mod.save_plots(tmp_path / "plots", [], None, None, None, TrainConfig())  # type: ignore[arg-type]
    assert train_mod.PLOTS_SKIPPED in capsys.readouterr().out
    assert not (tmp_path / "plots").exists()


# ------------------------------------------------------------- Phase 6: per-email control


PHISHY = "https://secure-login.paypa1-account.com/verify"


def test_one_score_per_registered_domain() -> None:
    model = load_model()
    links = [url(f"https://a{i}.paypa1-account.com/verify?id={i}") for i in range(40)]
    section, findings = score_email(make_email(urls=links), [], load_context(), model)
    assert section["scored_domains"] == 1
    (scored,) = section["scored"]
    assert scored["domain"] == "paypa1-account.com"
    assert len(findings) <= 1  # 40 links to one domain are one test


def test_trackers_skipped_and_sender_org_kept_by_default() -> None:
    model = load_model()
    links = [url("https://www.example.com/news"), url("https://u1.sendgrid.net/ls/click?x=1")]
    section, _ = score_email(make_email(urls=links), [], load_context(), model)
    assert [s["domain"] for s in section["scored"]] == ["example.com"]  # DMARC pass != safe
    assert section["skipped_domains"] == {"sender_org": 0, "esp_tracker": 1}


def test_optional_sender_org_skip_needs_dmarc_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    model = load_model()
    monkeypatch.setattr(ml_score, "POLICY", ml_score.MlPolicy(skip_sender_org=True))
    links = [url("https://www.example.com/news"), url("https://u1.sendgrid.net/ls/click?x=1")]
    section, _ = score_email(make_email(urls=links), [], load_context(), model)
    assert section["scored"] == []
    assert section["skipped_domains"] == {"sender_org": 1, "esp_tracker": 1}
    failing = make_email(urls=links, auth=auth(dmarc="fail"))
    section, _ = score_email(failing, [], load_context(), model)
    assert [s["domain"] for s in section["scored"]] == ["example.com"]
    assert section["skipped_domains"] == {"sender_org": 0, "esp_tracker": 1}


def test_strict_threshold_for_link_heavy_mail(monkeypatch: pytest.MonkeyPatch) -> None:
    model = load_model()
    assert model.t_high < model.t_strict <= 1
    monkeypatch.setattr(model, "t_strict", 0.999)  # make the effect deterministic
    few = make_email(urls=[url(PHISHY)])
    _, alone = score_email(few, [], load_context(), model)
    fillers = [url(f"https://news{i}-portal.example/") for i in range(STRICT_MIN_DOMAINS)]
    heavy = make_email(urls=[url(PHISHY), *fillers])
    section, crowd = score_email(heavy, [], load_context(), model)
    assert section["strict_applied"] and section["scored_domains"] == STRICT_MIN_DOMAINS + 1
    assert any(f.severity == "high" for f in alone)
    assert crowd == []  # below t_strict in a link-heavy email: recorded, no finding
    row = next(s for s in section["scored"] if s["domain"] == "paypa1-account.com")
    assert row["band"] == "low"
    monkeypatch.setattr(model, "t_strict", 0.5)
    _, crowd = score_email(heavy, [], load_context(), model)
    hit = next(f for f in crowd if "paypa1-account" in f.evidence)
    assert hit.severity == "high" and "strict threshold" in hit.evidence


def test_policy_switches_restore_v050_behaviour(monkeypatch: pytest.MonkeyPatch) -> None:
    model = load_model()
    monkeypatch.setattr(ml_score, "POLICY", ml_score.MlPolicy(False, False, False, False))
    links = [url(f"https://a{i}.paypa1-account.com/x") for i in range(3)]
    section, _ = score_email(make_email(urls=links), [], load_context(), model)
    assert len(section["scored"]) == 3 and not section["strict_applied"]


def test_manifest_strict_threshold_policy() -> None:
    manifest = json.loads((bundled_dir() / "url_model.manifest.json").read_text("utf-8"))
    assert manifest["thresholds"]["high"] <= manifest["thresholds"]["strict"] <= 1
    assert "0.2%" in manifest["threshold_policy"]["strict"]
