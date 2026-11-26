# PhishLens

> Phishing email analysis & detection tool — **work in progress** (v0.5.0; the v1.0 polish
> is still to come, see [PLAN.md](PLAN.md)).

PhishLens takes a `.eml` file (or a folder of them) and produces an explainable verdict: it
parses the message, runs 30 heuristic detections and a small ML URL model, optionally checks
the indicators against VirusTotal / URLhaus / MalwareBazaar (lookups only), scores the
result 0–100, and writes a terminal, JSON, Markdown or self-contained HTML report.

**Evaluation (offline, real mail):** on 403 real phishing emails (Nazario 2024) and 500
legitimate ones (SpamAssassin easy_ham), F1 **0.59** at ≥ suspicious (recall 42%, precision
0.97, benign FPR 1.0%; 0.45 without ML). URL model: FPR **0.67%** on 11,441 real legitimate
links at the high threshold (validation FPR ≤ 1%); in-dataset ROC-AUC 0.73, deliberately
restricted to registered-domain features because the dataset's path / https / `www.`
patterns are shortcuts ([evaluation](docs/evaluation.md), [model card](docs/ml-model.md)).

![HTML report](docs/images/report-html.png)

## Quickstart

```bash
pip install -e ".[dev,ml]"     # the ml extra enables the URL model
phishlens analyze tests/fixtures/html_mismatch.eml --offline
phishlens analyze tests/fixtures/html_mismatch.eml --format html -o report.html --offline
phishlens analyze tests/fixtures/ -o out/ --format md --format json --offline
```

Threat intel is optional: copy `.env.example` to `.env` and add free VirusTotal / abuse.ch
keys (see [docs/intel.md](docs/intel.md)). Without keys, or with `--offline`, PhishLens makes
no network calls at all.

## Usage

```
phishlens analyze FILE_OR_DIR [--format terminal|json|md|html]... [-o PATH]
                  [--offline] [--weights PATH] [--export-iocs PATH]
                  [--fail-on suspicious|malicious] [--fail-on-error] [--recursive]
                  [--refresh] [--no-ml]
phishlens parse FILE [--json]
phishlens predict-url URL...            # scores URL strings, never visits them
phishlens train-url-model --data PATH   # needs the ml extra
phishlens cache stats | clear
```

- `--format` can be repeated (default: `terminal`). With one file and one format, `-o` is the
  output file; otherwise `-o` is a folder (`<stem>.<ext>` per email).
- A folder input analyzes every `*.eml` (`--recursive` for sub-folders) and also writes
  `summary.json` / `summary.md`, highest score first. A broken file shows up as `error` and the
  batch continues.
- `--export-iocs iocs.csv` writes the raw (live!) indicators for block lists.

**Exit codes:** `0` OK · `1` the `--fail-on` threshold was reached (for CI / mail pipelines),
or, with `--fail-on-error`, an email in a folder could not be analyzed (possible evasion) ·
`2` usage error, or parse error on single-file input.

![Terminal](docs/images/terminal.png)

## Documentation

- [Detection catalog](docs/detections.md): every finding, its logic, points and ATT&CK ID
- [Scoring](docs/scoring.md): the algorithm, a worked example, tuning `weights.yaml`
- [Threat intel](docs/intel.md): providers, what data leaves the machine, quotas, caching
- [ML model card](docs/ml-model.md) · [Email-level evaluation](docs/evaluation.md)
- [Example reports](docs/examples/): JSON, Markdown and HTML for three sample emails
- [Report JSON schema](docs/report.schema.json) · [Changelog](CHANGELOG.md)

## Safety

PhishLens never fetches extracted URLs, never executes attachments and never writes them to
disk. Intel lookups send only URLs, domains, IPs and hashes; nothing is submitted for
scanning. All IOCs are defanged in human-readable output, and the HTML report contains no
script and loads nothing from the network.

## License

MIT — see [LICENSE](LICENSE).
