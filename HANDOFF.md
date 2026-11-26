# Handoff — Phase 5: ML URL classifier + real-world evaluation (v0.5.0)

## Completed
- **Phase 4 follow-ups**
  - Report points come from the breakdown (`report/view.py::finding_rows`): the counted
    instance shows applied points (`10 (20 × 0.5)`), extra instances `+0 · counted once`
    (muted), info rows `0 (context)`; HTML, Markdown and terminal all inherit it. A test checks
    that shown points sum to `raw_total` for all 25 fixtures.
  - `--fail-on-error` (exit 1 when a folder email can't be analyzed), in `--help` + README.
  - ML category reasoning in `docs/scoring.md` ("Why the ML finding shares the `url` category").
  - `auth_fail_only.eml` → **suspicious, 39** (DMARC 25 + SPF 20 × 0.5 + DKIM 15 × 0.25).
    `auth_fail.eml` scores 95 = **auth 39 + lure 56** (URL_LOOKALIKE 25, Reply-To mismatch 15,
    credential request 10, urgency 3, Return-Path 3): the lure, not authentication alone, makes it
    malicious (pinned by `test_auth_fail_is_malicious_because_of_its_lure`).
- **ML** `src/phishlens/ml/`: `features.py` (57 lexical features, `FEATURE_VERSION = 1`,
  feature sets full / host_tokens / host / domain), `train.py` (dedupe, domain-grouped stratified
  70/15/15 split, LogReg baseline + HGB with isotonic calibration, validation thresholds at FPR
  1% / 5%, ablations, cross-dataset benign check, plots, manifest), `predict.py` (hash-verified
  loading, `--trust-model`, sklearn major.minor check, graceful skip), `score.py` (URL selection
  reusing Phase 3 rules, ≤ 50 URLs, `ML_URL_PHISHY` high 20 / medium 10 in `url`).
  Bundled model `src/phishlens/ml/models/url_model.joblib` (**1.2 MB**) + manifest.
- **CLI**: `analyze --no-ml / --model / --trust-model`, `predict-url URL...` (never visits),
  `train-url-model --data [--out] [--ham] [--plots]`. ML section in terminal / JSON
  (`schema_version` 1.1) / Markdown / HTML (inline CSS probability bars, no JS).
- **Data & evaluation**: `scripts/download_data.py`, `scripts/download_eval.py` (resumable, SHA-256
  recorded, data gitignored), `scripts/evaluate.py` (mbox / tar.bz2 / folders in memory, offline,
  with and without ML), `data/sample_urls.csv` (200 rows), `docs/eval/results.json`.
- **Docs**: `docs/ml-model.md` (model card), `docs/evaluation.md`, plots in `docs/images/ml/`,
  README headline metrics, CHANGELOG 0.5.0, regenerated examples and screenshots.

## Test & quality status
- pytest: **807 passed**, coverage **98%** total; `phishlens.ml` 97–100% per module
- ruff check / ruff format --check / mypy --strict src: clean; `gen_detection_docs.py --check`
  and `gen_examples.py --check`: up to date
- Safe-loading tests: tampered model refused (hash), custom path without `--trust-model` refused
  (exit 2), sklearn version mismatch skipped, missing sklearn skipped with the note. Training smoke
  test on `sample_urls.csv` in ~5 s. `predict-url` with the socket block: zero network.
- Phase 4 calibration fixtures keep their verdicts **with ML on** (`test_calibration_holds_with_ml`).

## Demo
```
$ phishlens predict-url "https://secure-login.paypa1-account.com/verify" "https://www.wikipedia.org/" \
      "http://203.0.113.9/login" "https://login-verify.web.app/m365"
ML URL model url-hgb_domain-20261126 (URLs never visited)
│ hxxps://secure-login[.]paypa1-account[.]com/verify │ 0.98 │ high │
│ hxxps://www[.]wikipedia[.]org/                     │ 0.17 │ low  │
│ hxxp://203[.]0[.]113[.]9/login                     │ 1.00 │ high │
│ hxxps://login-verify[.]web[.]app/m365              │ 0.78 │ high │
thresholds: high 0.69 · medium 0.51

$ phishlens analyze tests/fixtures/html_mismatch.eml --offline
… ML URL model
│ hxxps://secure-login[.]paypa1-account[.]com/verify?id=8842&s=1 │ 0.98 █████████ │ high │
│ hxxps://www[.]paypal[.]com/help                                │ 0.46 ████      │ low  │
```

### URL model — held-out test split + real-world benign links

| Variant | ROC-AUC | Recall @high | Test FPR @high | **Real benign FPR @high / @medium** |
|---|---:|---:|---:|---:|
| logreg_full (baseline) | 0.999 | 0.998 | 0.7% | **100% / 100%** |
| hgb_full | 0.999 | 0.998 | 0.8% | **100% / 100%** |
| hgb_host_tokens (ablation) | 0.989 | 0.963 | 0.7% | **99.97% / 99.97%** |
| hgb_host (ablation) | 0.937 | 0.801 | 0.8% | **50.8% / 54.2%** |
| **hgb_domain (shipped)** | **0.727** | 0.456 (precision 0.984) | 0.6% | **0.67% / 2.2%** |

Real benign = 11,441 URLs from SpamAssassin easy_ham + hard_ham. Thresholds: `t_high` 0.695
(validation FPR ≤ 1%), `t_medium` 0.512 (≤ 5%).

### Email-level evaluation (offline; 403 phishing Nazario 2024 / 500 easy_ham / 250 hard_ham)

| ≥ suspicious | Recall | Precision | F1 | easy_ham FPR | hard_ham FPR |
|---|---:|---:|---:|---:|---:|
| v0.4.0 rules (baseline) | 29.8% | 0.968 | 0.455 | 0.8% | 42.8% |
| tuned rules | 29.5% | 0.984 | 0.454 | 0.4% | 19.2% |
| **tuned rules + ML** | **42.4%** | 0.972 | **0.591** | 1.0% | 26.8% |

≥ malicious: recall 2.7% → 4.7% with ML, precision 1.0, benign FPR 0%.

## Deviations from PLAN.md
All in PROGRESS.md → "Decisions & deviations → Phase 5", including the verified label mapping
(PhiUSIIL `label=1` = legitimate, `0` = phishing; checked from the data because the UCI page
returned HTTP 500) and the tuning table with before/after metrics. Main ones:
- **Shipped model uses registered-domain features only.** PhiUSIIL's legitimate URLs are 100%
  `https://www.<domain>` with no path, so path / https / `www.` / subdomain features are
  shortcuts (real benign FPR 50–100%). Added 8 registered-domain features, `www.` stripping and
  the `host` / `domain` feature sets; the variant is chosen by real-world benign FPR.
- Three evaluation-driven detector fixes (credential-capable forms only; subdomain brand tokens
  need a phishing token; bare display-name domains only if brand or recipient domain). No
  weight changes in Phase 5.
- `ml` extra = scikit-learn (pinned 1.9.x) + matplotlib + joblib (no pandas); CI installs it.
- No per-feature contributions in ML evidence (not cheap for calibrated HGB).

## Known issues / TODOs
- **abuse.ch live smoke test still pending** (Phase 3, needs a key).
- ML fires on 15% of link-heavy hard_ham newsletters: per-URL FPR is 0.67%, but an email with
  dozens of links gets dozens of chances.
- The shipped URL model is narrow (domain + TLD priors, `.app` most important) and ages as
  attackers change TLDs; it cannot use paths with this dataset.
- Evaluation corpora are small and old on the benign side (2002 ham has no auth headers, so
  `AUTH_MISSING` fires on all of it).
- Example reports now depend on the bundled model; retraining changes them (`gen_examples.py`).

## Questions for the planner
- ML multiple-comparison effect on link-heavy mail: cap ML at one finding per email (already
  counted once by ID) *and* require ≥ 2 URLs over `t_high` for emails with > N links, or
  accept the 26.8% hard_ham FPR at ≥ suspicious?
- Is there a modern, licensed source of legitimate *deep links* (e.g. Tranco + crawl, or an
  enterprise ham sample) we may use? It would let the model use path features honestly.
- Phase 6: should `docs/evaluation.md` numbers be regenerated in CI from a pinned corpus hash,
  or stay a documented one-off run?
