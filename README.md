# PhishLens

**Explainable phishing email triage for SOC analysts.** PhishLens parses an `.eml`, runs
30+ heuristic detections and a small ML URL model, optionally checks indicators against
VirusTotal / URLhaus / MalwareBazaar, and explains every point of a 0–100 risk score, without
ever visiting a link or opening an attachment.

[![CI](https://github.com/OWNER/phishlens/actions/workflows/ci.yml/badge.svg)](https://github.com/OWNER/phishlens/actions/workflows/ci.yml)
[![CodeQL](https://github.com/OWNER/phishlens/actions/workflows/codeql.yml/badge.svg)](https://github.com/OWNER/phishlens/actions/workflows/codeql.yml)
![coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)
![python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![release](https://img.shields.io/github/v/release/OWNER/phishlens)](https://github.com/OWNER/phishlens/releases)

![Terminal output for a Microsoft 365 credential-harvest sample](docs/images/terminal.png)

## Highlights

- **Explainable scoring:** every point traces back to a named finding with defanged
  evidence and a MITRE ATT&CK ID. Correlated findings are discounted, not stacked.
- **Threat intel done carefully:** VirusTotal, URLhaus and MalwareBazaar lookups (hashes and
  indicators only, never uploads), with an sqlite cache, token-bucket rate limits, a VT daily
  budget and a fully offline mode.
- **Modern attacks:** QR-code phishing (quishing), HTML smuggling and credential forms in
  attachments, homoglyph and punycode lookalikes, abused hosting (`*.pages.dev`,
  `*.r2.dev`, Google Forms…), SafeLinks / Proofpoint unwrapping.
- **An honest ML model:** I shipped a registered-domain URL model with a real-world benign FPR
  of 0.67%, not the 0.999-AUC model that flagged 100% of real links. It's hash-verified at load
  time, and custom models need `--trust-model` ([model card](docs/ml-model.md)).
- **Safe reports:** self-contained HTML (no JavaScript, strict CSP, autoescaped, no live
  links), ticket-ready Markdown, and JSON with a [schema](docs/report.schema.json) for SIEMs.
- **Measured on real email:** offline on 403 real phishing and 500 legitimate emails: F1 0.59 at ≥ suspicious, precision 0.97, benign FPR 1.0% ([evaluation](docs/evaluation.md)).

## Quickstart

```bash
pip install "phishlens[ml] @ git+https://github.com/OWNER/phishlens"
phishlens analyze samples/01_m365_credential_harvest.eml --offline
phishlens analyze samples/ --offline --format html -o reports/
```

Or with Docker (QR decoding and all extras included, runs as a non-root user):

```bash
docker build -t phishlens .
docker run --rm -v "$PWD:/data" phishlens analyze /data/samples/03_quishing_mfa.eml --offline
docker run --rm -v "$PWD:/data" --env-file .env phishlens analyze /data/mail.eml   # with intel
```

From a clone: `pip install -e ".[ml]"`. Add `[full]` for QR codes (needs libzbar), libmagic
file typing, Office macros and DKIM. Threat intel is optional: copy `.env.example` to `.env`
and add free API keys ([docs/intel.md](docs/intel.md)).

## Example output

| Sample | Verdict | Report |
|---|---|---|
| Microsoft 365 "mailbox full" lure | 🔴 malicious 100 | [HTML](docs/examples/01_m365_credential_harvest.html) · [Markdown](docs/examples/01_m365_credential_harvest.md) · [JSON](docs/examples/01_m365_credential_harvest.json) |
| MFA re-enrollment QR code (quishing) | 🔴 malicious | [HTML](docs/examples/03_quishing_mfa.html) · [Markdown](docs/examples/03_quishing_mfa.md) |
| Newsletter with 30+ tracked links | 🟢 clean 0 | [HTML](docs/examples/06_legit_newsletter.html) · [Markdown](docs/examples/06_legit_newsletter.md) |

![HTML report](docs/images/report-html.png)

The [7 showcase samples](samples/) are synthetic and inert. They cover credential harvest,
HTML smuggling from a DMARC-passing domain, quishing, internal IT impersonation, gift-card
BEC, and two legitimate emails that must stay clean.

## How it works

```mermaid
flowchart LR
    EML[".eml file"] --> P["parser<br/>headers · auth · hops<br/>URLs · attachments · QR"]
    P --> D["detectors<br/>30+ heuristic findings"]
    P --> I["threat intel (optional)<br/>VirusTotal · URLhaus · MalwareBazaar<br/>cache + rate limits"]
    P --> M["ML URL model<br/>one score per domain"]
    D --> S["scoring<br/>weights.yaml · category multipliers<br/>cap 100 · intel floor 80"]
    I --> S
    M --> S
    S --> R["reports<br/>terminal · JSON · Markdown · HTML<br/>IOC CSV · recommended actions"]
```

1. **Parse** with the stdlib `email` package: SPF/DKIM/DMARC/ARC from the receiving server's
   headers, the Received chain, text and HTML bodies, URLs (unwrapping SafeLinks), and
   attachments, which are hashed, typed by magic bytes and statically inspected for macros,
   archive members, smuggling and forms. QR codes in images are decoded.
2. **Detect:** pure functions emit findings with evidence. Reference data (brands, freemail,
   abused hosting, keywords in English and Arabic) lives in `src/phishlens/data/`.
3. **Enrich (optional):** prioritised IOC lookups, cached and budgeted.
4. **Score** deterministically and **report**, with defanged indicators everywhere a human
   reads them.

## Detection coverage

| Category | Findings | Examples |
|---|---:|---|
| Authentication | 6 | SPF/DKIM/DMARC fail, missing auth, DKIM domain misaligned |
| Headers | 5 | display-name spoof (brand or recipient's own domain), freemail brand, Reply-To / Return-Path mismatch, Received time anomaly |
| URLs | 10 | link-text mismatch, lookalike/homoglyph, punycode, IP host, credential form action, QR code, abused hosting, `data:` HTML |
| Attachments | 7 | double extension, executable, type mismatch, macros, HTML smuggling, HTML credential form, encrypted archive |
| Content | 3 | urgency, credential request, payment / gift-card (BEC) request |
| Intel / ML | 5 | VirusTotal, URLhaus, MalwareBazaar hits; ML URL model |

Every finding, with its logic, points, ATT&CK ID and false-positive notes:
[docs/detections.md](docs/detections.md).

## Scoring

Each finding ID counts once. Within a category the 1st, 2nd and 3rd+ findings count ×1.0,
×0.5 and ×0.25. The total is capped at 100, and a confirmed intel hit sets a floor of 80.
Thresholds: **≥ 30 suspicious, ≥ 60 malicious**. There are no "trust" points for passing
authentication, because attackers pass DMARC on domains they own.
Details and a worked example: [docs/scoring.md](docs/scoring.md).

## Evaluation

Offline (no threat intel), on real email: 403 phishing emails (Nazario 2024), 500 legitimate
emails (SpamAssassin easy_ham) and 250 "hard" legitimate emails (hard_ham).

| At ≥ suspicious | Recall (phishing) | Precision | F1 | easy_ham FPR | hard_ham FPR |
|---|---:|---:|---:|---:|---:|
| Heuristics only | 29.5% | 0.984 | 0.454 | 0.4% | 19.2% |
| **Heuristics + ML** | **42.4%** | **0.972** | **0.591** | **1.0%** | **22.4%** |

At ≥ malicious, precision is 1.000 and the benign FPR is 0%, with recall 4.7%. The thresholds
are deliberately conservative without intel. The URL model alone has a 0.67% false-positive
rate on 11,441 real legitimate links. In emails with many links, a per-email correction holds
it to firing on 6.4% of hard_ham, down from 15.2%.

**Why recall is about 40%:** most missed phishing *passes* SPF, DKIM and DMARC
from attacker-owned domains and carries no lookalike or keyword a static rule knows. That's
what threat intel is for, and this evaluation leaves it out on purpose. In
[case study 03](case-studies/03-real-phish-2024.md), a real email that's "suspicious, 56"
offline becomes "malicious, 96" once VirusTotal reports 12/92 engines on its URL. The benign
corpus is from 2002, so it has no auth headers. Full method and limitations:
[docs/evaluation.md](docs/evaluation.md).

## ML model

It's a calibrated HistGradientBoosting model trained on PhiUSIIL, using **registered-domain
and TLD features only**. Path, `https` and `www.` features were shortcuts in that dataset,
and they gave 50–100% false positives on real links. Each domain is scored once per email,
and link-heavy emails need a stricter threshold (a per-email family-wise correction). See the
[model card](docs/ml-model.md).

## Safety and privacy

- **Never visits extracted URLs, and never executes or writes attachments.** Everything is
  parsed in memory, and `predict-url` scores strings only.
- **What leaves the machine:** with intel enabled, URLs, domains, IPs and SHA-256 hashes are
  sent as lookups to the providers you configured (VirusTotal `GET` only, never a submit).
  Attachment content is never uploaded. With `--offline`, or without keys, nothing is sent.
- **Defanged output:** `hxxps://evil[.]com` in the terminal, Markdown and HTML. The JSON and
  `--export-iocs` CSV keep raw values for tooling, with a warning header.
- **Safe model loading:** SHA-256 check against the manifest and a scikit-learn version
  check. A custom model needs `--trust-model`, because model files can run code.
- PhishLens is a triage aid, not a security boundary. See [SECURITY.md](SECURITY.md).

## Configuration

`.env` (see `.env.example`): `VT_API_KEY`, `URLHAUS_AUTH_KEY` (abuse.ch),
`PHISHLENS_CACHE_DIR`, `PHISHLENS_OFFLINE`.

| Flag | Meaning |
|---|---|
| `--format terminal\|json\|md\|html` | Repeatable (default `terminal`) |
| `-o PATH` | Output file (one email, one format) or folder (`<stem>.<ext>` per email, plus `summary.json/.md`) |
| `--offline` | No network calls at all |
| `--refresh` | Bypass cache reads for a live incident (still writes) |
| `--export-iocs PATH.csv` | Raw IOCs for block lists |
| `--fail-on suspicious\|malicious` | Exit 1 at or above this verdict (mail pipelines, CI) |
| `--fail-on-error` | Exit 1 if an email in a folder can't be analysed |
| `--recursive` | Include sub-folders |
| `--weights PATH` | Custom `weights.yaml` (validated) |
| `--no-ml` · `--model PATH --trust-model` | Disable ML · use a custom model |

**Exit codes:** `0` OK · `1` the `--fail-on` threshold was reached (or a batch error with
`--fail-on-error`) · `2` usage error, or a parse error on single-file input.

Other commands: `phishlens parse FILE`, `phishlens predict-url URL…`,
`phishlens train-url-model --data CSV`, `phishlens cache stats|clear`.

## Case studies

1. [Microsoft 365 "mailbox full" credential harvest](case-studies/01-m365-credential-harvest.md):
   layered evidence without intel
2. [Invoice with HTML smuggling from a DMARC-passing domain](case-studies/02-html-smuggling-invoice.md):
   passing DMARC isn't the same as safe
3. [A real 2024 phish on Cloudflare R2, with live VirusTotal](case-studies/03-real-phish-2024.md):
   including what PhishLens missed

## Development

```bash
pip install -e ".[dev,ml]"
ruff check . && ruff format --check . && mypy src && pytest --cov=phishlens
python scripts/gen_detection_docs.py --check && python scripts/gen_examples.py --check
python scripts/make_samples.py --check
```

The tests never touch the network: sockets are blocked and keys are blanked. Generators:
`gen_detection_docs.py`, `gen_examples.py`, `make_samples.py`, `gen_screenshots.py` (headless
Edge or Chrome) and `gen_social_preview.py`. To retrain the model, see the
[model card](docs/ml-model.md#how-to-retrain). To add a detector, see
[CONTRIBUTING.md](CONTRIBUTING.md). The project was built in reviewed phases; the plan and
log are in [docs/dev-log/](docs/dev-log/).

## Roadmap

- Normalise obfuscated wording (`passvvord`, soft hyphens) before keyword checks
  ([case study 03](case-studies/03-real-phish-2024.md#11-detection-gaps-and-lessons))
- Domain age (RDAP) as an intel signal, and a live abuse.ch check
- A web UI (FastAPI or Streamlit), IMAP mailbox mode, Sigma-style rule export
- An optional LLM-assisted summary, with the score staying deterministic

## License and acknowledgements

MIT, see [LICENSE](LICENSE). Data used for training and evaluation (none of it is
redistributed in this repository, except one sanitized email):

- **PhiUSIIL Phishing URL Dataset:** Prasad & Chandra (2024), UCI Machine Learning
  Repository, CC BY 4.0 (URL model training).
- **Nazario phishing corpus** (`phishing-2024`): José Nazario, CC BY 4.0 (evaluation, and
  the sanitized email in `samples/real/`).
- **SpamAssassin public corpus** (`easy_ham`, `hard_ham`, 2003): Apache SpamAssassin project
  (evaluation and the benign-link check).
