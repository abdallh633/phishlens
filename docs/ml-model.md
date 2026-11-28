# Model card — PhishLens URL model (`url-hgb_domain-20261126`)

A small lexical classifier that gives a phishing probability for a URL **string**. It adds
one finding, `ML_URL_PHISHY`, to the rule-based score. It never decides a verdict alone.

## Intended use

- **For:** one extra signal on URLs found in suspicious email (body links, form actions, QR
  codes), especially when no URL heuristic fired: the case where rules miss.
- **Not for:** blocking URLs on its own, scoring web traffic, judging a page (it never sees
  one), or anything outside email triage. It is not a standalone verdict.

## Data

- **PhiUSIIL Phishing URL Dataset** — Prasad, A. & Chandra, S. (2024), UCI Machine Learning
  Repository, dataset 967, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
  Archive SHA-256 `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a`
  (`scripts/download_data.py` re-downloads and re-checks it; the raw data is never committed).
- **Label mapping (verified):** in PhiUSIIL `label = 1` is **legitimate** and `label = 0` is
  **phishing**. Raw label 1 rows are sites like `uni-mainz.de`; raw label 0 rows are
  `*.xsph.ru`, `*.gq` and `*.firebaseapp.com` lures; 10.5% of label-0 URLs use a suspicious TLD
  vs 0.0% of label-1. Mapped to PhishLens' convention **1 = phishing, 0 = benign**.
- After normalising and de-duplicating: **235,152 unique URLs** (100,302 phishing), 643
  duplicates dropped, 0 label conflicts. Only the raw URL string is used; PhiUSIIL's 50+
  precomputed columns (some need the page content) are ignored, so training and inference
  compute exactly the same features.
- A balanced 200-row sample is committed as `data/sample_urls.csv` for tests.

### The dataset's traps (the most important part)

| Trap | What the data shows | What we did |
|---|---|---|
| **Homepage bias** | 0.0% of "legitimate" URLs have a path (all `https://www.<domain>`); 27% of phishing do. | Ablations + a cross-dataset benign check decide the shipped feature set. |
| **Scheme bias** | 100% of "legitimate" URLs are https vs 41% of phishing. | `is_https` excluded from the host / domain feature sets. |
| **`www.` bias** | 100% of "legitimate" URLs start with `www.` vs 55% of phishing. | `www.` is stripped before host features are computed. |
| **Domain leakage** | The same registered domain appears many times. | Split **grouped by registered domain** (StratifiedGroupKFold). |
| **Duplicates** | 643 duplicate normalised URLs. | De-duplicated before splitting. |

## Features (`FEATURE_VERSION = 1`, 57 features)

All lexical, pure and deterministic (`src/phishlens/ml/features.py`), no network. Shared
reference data with the heuristics (shorteners, suspicious TLDs, brands).

- **Host:** lengths, dots, hyphens, digits, subdomains, digit/letter and vowel ratios, Shannon
  entropy, IP / IDN / non-standard port / https flags, shortener, suspicious TLD, brand token
  in a non-brand domain, suspicious-token count, TLD one-hot (14 common TLDs + other).
- **Registered domain** (the label before the public suffix): length, hyphens, digits,
  digit and vowel ratios, entropy, suspicious tokens, brand token.
- **Path tokens:** suspicious tokens in path/query, has-query, `@`, `//` in path.
- **Path lengths:** URL / path / query length, counts of `% = & ~ . - digits`, query
  params, path depth, path entropy.

Feature sets: `full` (all), `host_tokens` (no path lengths), `host` (host + domain, no https),
`domain` (**registered domain + IP / IDN / shortener / TLD only**).

## Method

- Grouped, stratified **70 / 15 / 15** train / validation / test split by registered domain
  (164,257 / 35,072 / 35,823 URLs). No domain is in two splits.
- Models: `LogisticRegression` (scaled) baseline and `HistGradientBoostingClassifier`
  (300 iterations, 31 leaves), wrapped in `CalibratedClassifierCV` (isotonic, grouped CV on
  the training split) because thresholds are probabilities. Seed 1337 everywhere.
- **Thresholds** on the validation split: `t_high` at FPR ≤ 1% → **0.695**, `t_medium` at FPR
  ≤ 5% → **0.512**. These replace PLAN's 0.8 / 0.6 placeholders.
- **Cross-dataset benign check:** 11,441 unique URLs extracted with PhishLens' own parser from
  real legitimate mail (SpamAssassin `easy_ham` + `hard_ham`, deep links included). The
  variant with real-world benign FPR at `t_high` ≤ 3% (then highest AUC) is shipped.

## Results (held-out test split + real-world benign links)

| Variant | Features | ROC-AUC | PR-AUC | Precision @high | Recall @high | F1 @high | Test FPR @high / @medium | **Real benign FPR @high / @medium** |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| logreg_full (baseline) | full | 0.999 | 0.999 | 0.991 | 0.998 | 0.994 | 0.7% / 4.9% | **100% / 100%** |
| hgb_full | full | 0.999 | 0.999 | 0.989 | 0.998 | 0.994 | 0.8% / 4.7% | **100% / 100%** |
| hgb_host_tokens (ablation) | no path lengths | 0.989 | 0.990 | 0.990 | 0.963 | 0.977 | 0.7% / 3.8% | **99.97% / 99.97%** |
| hgb_host (ablation) | host + domain, no https | 0.937 | 0.942 | 0.987 | 0.801 | 0.884 | 0.8% / 4.9% | **50.8% / 54.2%** |
| **hgb_domain (shipped)** | registered domain + TLD | **0.727** | 0.748 | 0.984 | 0.456 | 0.623 | 0.6% / 3.2% | **0.67% / 2.2%** |

**This table is the point of the model card.** On the dataset's own test split the full
models look almost perfect (ROC-AUC 0.999), yet they flag **every single** real legitimate
link, because they learned "has a path / no `www.` / http = phishing". Each ablation removes a
shortcut and the real-world false-positive rate falls; only the registered-domain model is
usable. Its honest in-dataset ROC-AUC is 0.73: it catches about half of the phishing domains
(precision 0.98) from the domain name alone and leaves the rest to the heuristics and intel.

Plots (`docs/images/ml/`, held-out test split):

![ROC curves](images/ml/roc_curve.png) ![Precision-recall curves](images/ml/pr_curve.png)

![Confusion matrix](images/ml/confusion_matrix.png) ![Feature importance](images/ml/feature_importance.png)

Permutation importance shows the shipped model leans mostly on **TLD priors** (`.app`, which
includes Firebase `*.web.app` hosting, `.org`, `.uk`, suspicious TLDs) and on the vowel ratio
of the registered label (random-looking names).

Email-level impact (offline, [evaluation.md](evaluation.md)): on 403 real phishing / 500
benign emails, adding the model raises recall at ≥ suspicious from 29.5% to 42.4% (F1 0.454 →
0.591) for a benign FPR of 0.4% → 1.0%. It fires on 6.4% of hard_ham (link-heavy legitimate
mail), down from 15.2% before the per-email control described under Scoring.

## Scoring

`ML_URL_PHISHY`: **high** (prob ≥ `t_high`) 20 points, **medium** (`t_medium` ≤ prob <
`t_high`) 10 points, category `url` (shared on purpose with the URL heuristics; see
[scoring.md](scoring.md)). Candidate URLs: body links, form actions (body and HTML
attachments) and QR codes. Not scored: `data:` URIs, images, allowlisted orgs, the
DMARC-authenticated sender *brand's* own domains, and ESP click-tracker domains. Evidence
example: `ML model: 0.98 phishing probability for hxxps://secure-login[.]paypa1-account[.]com/verify?id=8842&s=1 (domain paypa1-account[.]com, threshold 0.69)`.

### Per-email multiple-comparison control (v1.0.0)

Thresholds are set per URL (validation FPR 1% / 5%), but a verdict is per email. An email
with 30 links gets 30 chances to cross a threshold. Two rules keep the per-email error rate in
check:

1. **One test per registered domain.** The model only sees the registered domain and TLD, so
   40 links to one domain are a single test. Each domain is scored once, and its
   highest-probability URL is kept as evidence (at most 50 domains per email).
2. **A stricter threshold for link-heavy mail.** When an email has **more than 5** distinct
   scored domains, only `prob ≥ t_strict` raises a finding. `t_strict` = 0.7765 is the
   threshold at validation FPR ≤ 0.2%, and it's stored in the manifest. Lower probabilities
   are still listed in the report, but they add nothing.

This is a simplified, Bonferroni-style family-wise correction: more tests per email, so a
stricter threshold per test. It isn't an exact Bonferroni bound, because the threshold steps
once at 5 domains instead of scaling with the count, and the domains in one email aren't
independent. On the evaluation corpora it cut the hard_ham firing rate from 15.2% to 6.4%
without losing a single phishing email: every phishing email where ML fired had 4 or fewer
scored domains. The measurements, including two variants that were tried and rejected, are in
[evaluation.md](evaluation.md#per-email-ml-control-v100).
Per-feature contributions are not shown: they are not cheap to compute for a calibrated
gradient-boosting model.

## Security: safe model loading

joblib / pickle files **run code when they are loaded**, so a model file is code and a
supply-chain risk. PhishLens therefore:

- loads only the **bundled** model by default, and only after its **SHA-256 matches the
  manifest** (`url_model.manifest.json`). On a mismatch it refuses and adds a note;
- requires **both** `--model PATH --trust-model` for a custom model, prints a warning, and
  still checks that model's own manifest hash;
- skips ML (with a note) when the manifest's **scikit-learn major.minor** differs from the
  installed one, rather than risking silent prediction drift. The `ml` extra pins
  `scikit-learn>=1.9,<1.10` to match the bundled model;
- skips ML with `ML skipped: install phishlens[ml]` when scikit-learn is missing, and never
  crashes;
- computes features from the URL **string only**. `phishlens predict-url` never visits a URL.

## Limitations

- **Lexical only, so evadable:** a phishing page on a clean-looking, well-aged domain, or on
  a big platform (Google Sites, SharePoint), looks benign to it.
- **Narrow by construction:** the shipped model sees only the registered domain and TLD, so
  it cannot use paths, subdomains or query strings. The dataset makes those features
  shortcuts, not signal. A dataset with legitimate *deep links* would let it learn more.
- **Dataset bias:** PhiUSIIL's legitimate side is homepages of popular sites; its phishing
  side is 2019–2023 feeds. TLD priors (`.app`, `.org`) drift as attackers move.
- **Old benign check:** SpamAssassin ham is from 2002–2003 (http links, older domains). It is
  the only freely licensed corpus of real deep links we found, but it is not modern mail.
- Not a standalone verdict: it adds at most 20 points in a category with diminishing returns.
- **Platform priors:** on abused hosting (`workers.dev`, `r2.dev`, `pages.dev`, Google Forms)
  the model scores the *platform's* registered domain, not the attacker's subdomain. A high
  probability there means "this platform is abused a lot", which is useful but coarse. The
  `URL_ABUSED_HOSTING` finding and intel lookups are the more specific signals.
- **Link-heavy phishing:** a phishing email that pads itself with more than 5 benign-looking
  domains is held to `t_strict`. In the 2024 corpus no such email depended on ML, but an
  attacker could use this deliberately.

## How to retrain

```bash
pip install -e ".[train]"           # [ml] + matplotlib for the plots
python scripts/download_data.py          # data/raw/PhiUSIIL_Phishing_URL_Dataset.csv (gitignored)
python scripts/download_eval.py          # data/eval/ (gitignored, untrusted)
phishlens train-url-model --data data/raw/PhiUSIIL_Phishing_URL_Dataset.csv \
    --ham data/eval/spamassassin/20030228_easy_ham.tar.bz2 \
    --ham data/eval/spamassassin/20030228_hard_ham.tar.bz2 --plots docs/images/ml
python scripts/gen_examples.py && pytest
```

Training takes about 5 minutes on a laptop and writes `src/phishlens/ml/models/url_model.joblib`
(1.2 MB) plus its manifest (feature names, thresholds, sklearn version, dataset hash, metrics,
model hash). The manifest records every variant's metrics, so the choice is auditable.
