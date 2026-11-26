# Changelog

All notable changes to PhishLens are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2026-11-26

### Added
- ML URL classifier ([docs/ml-model.md](docs/ml-model.md)): 57 lexical features shared by
  training and inference, a domain-grouped 70/15/15 split, isotonic calibration, thresholds at
  validation FPR 1% / 5%, and a cross-dataset benign check on 11,441 real legitimate links that
  picks the shipped variant (registered-domain features: real-world FPR 0.67% at `t_high`).
- `ML_URL_PHISHY` (url category, 20 high / 10 medium points), an ML section in every report,
  `analyze --no-ml / --model / --trust-model`, `phishlens predict-url` (never visits URLs)
  and `phishlens train-url-model`.
- Safe model loading: SHA-256 verified against the manifest, custom models need
  `--trust-model`, scikit-learn major.minor check, graceful skip without the `ml` extra.
- Email-level evaluation on real corpora ([docs/evaluation.md](docs/evaluation.md)):
  `scripts/evaluate.py`, `scripts/download_data.py`, `scripts/download_eval.py`; README
  headline metrics.
- `--fail-on-error` (exit 1 when a batch email cannot be analyzed).
- `auth_fail_only.eml` calibration guard (authentication failure alone = suspicious, 39).
- `data/sample_urls.csv` (200-row PhiUSIIL sample) for tests.

### Changed
- Report points come from the score breakdown: the counted instance shows its applied points
  (`10 (20 × 0.5)`), extra instances `+0 · counted once`; shown points sum to `raw_total`.
- JSON report `schema_version` 1.1 (additive `ml` section).
- From the real-corpus evaluation (hard_ham FPR 42.8% → 19.2%, recall unchanged):
  `URL_FORM_ACTION` only for forms that can carry credentials (POST or credential inputs);
  brand tokens only in a subdomain of an unrelated org need a phishing token; bare domains in a
  display name count only when they are a known brand or the recipient's own domain.
- The `ml` extra now pins `scikit-learn>=1.9,<1.10` and uses matplotlib instead of pandas;
  CI installs it.

## [0.4.0] - 2026-11-26

### Added
- Scoring engine: deterministic 0–100 score and verdict (once per finding ID, per-category
  diminishing returns, cap, `force_malicious` floor), intel coverage and top reasons
  ([docs/scoring.md](docs/scoring.md)).
- `scoring/weights.yaml` as the single source of points, validated with pydantic; per-severity
  overrides (`ATT_MACRO: {default: 25, critical: 35}`); `analyze --weights PATH`.
- Rule-based recommended actions (`scoring/actions.yaml`), up to six per report.
- Reports from one `AnalysisResult` in a shared section order: JSON (schema
  [docs/report.schema.json](docs/report.schema.json), `schema_version` 1.0), GitHub Markdown and
  a self-contained HTML report (autoescaping, strict CSP, no JavaScript, IOCs never linked).
- Terminal verdict panel with top reasons and recommended actions.
- Batch mode: `analyze DIR [--recursive]` writes one report per email plus `summary.json` and
  `summary.md`; the intel cache and rate limits are shared across the batch.
- `--format` (repeatable), `-o`, `--export-iocs` (CSV of raw IOCs), `--fail-on`,
  `--refresh`; exit codes 0 / 1 (`--fail-on` reached) / 2 (usage or parse error).
- IOC records (`AnalysisResult.iocs`) with related findings and intel status.
- `URL_ABUSED_HOSTING` finding and `data/intel_never_allowlist.txt`: phishing on Google Forms,
  Firebase, Cloudflare Pages, IPFS, etc. is always looked up and flagged.
- `docs/examples/` (generated, checked in CI), README screenshots, `xss_payload.eml` fixture.
- Hidden `PHISHLENS_FIXED_TIME` environment variable for reproducible output.

### Changed
- VirusTotal thresholds per IOC type (`intel_thresholds`); single-engine domain / IP hits are
  shown as `info` / 0 points instead of `INTEL_VT_SUSPICIOUS` medium.
- Attachment-hash IOCs carry the file name (`attachment:<filename>`), shown as
  `invoice.pdf.exe (sha256 275a021b…fd0f)`.
- Intel cache TTL for `unknown` results 6 h → 1 h; all TTLs configurable
  (`PHISHLENS_TTL_*`).
- Calibrated weights: `ATT_DOUBLE_EXT` 35 → 50, `ATT_HTML_CREDENTIAL_FORM` 20 → 50,
  `HDR_DISPLAYNAME_SPOOF` 20 → 25.
- `analyze` JSON output is now the full report (the old `--json` flag still works, hidden).
- Parse errors on single-file input exit with code 2 (was 1).

### Fixed
- The CLI no longer crashes on consoles that can't encode a character (e.g. `→` on a Windows
  cp1252 console); unencodable characters are replaced.

## [0.3.0] - 2026-11-23

### Added
- Threat-intel enrichment: VirusTotal (lookup-only, GET-only client), URLhaus and MalwareBazaar.
- sqlite intel cache with TTLs, token-bucket rate limiting, persisted VirusTotal daily budget,
  per-run wait budget, prioritised and allowlisted IOC selection.
- `INTEL_VT_MALICIOUS`, `INTEL_VT_SUSPICIOUS`, `INTEL_URLHAUS_HIT`, `INTEL_MALWAREBAZAAR_HIT`.
- `analyze --offline / --no-vt / --no-urlhaus / --no-malwarebazaar / --max-lookups /
  --intel-wait`, threat-intel table, `phishlens cache stats|clear`.
- EICAR test-file fixture and `scripts/smoke_intel.py`; [docs/intel.md](docs/intel.md).
- OLE2 macro string-scan fallback when oletools is not installed.

### Changed
- Brand-token lookalikes in DMARC-authenticated brand mail and ESP click-tracker link
  mismatches are downgraded to `info` instead of reported at full severity.
- Ambiguous brand names (Apple, Chase, Visa, …) need a service word or a phishing token.
- IP addresses are defanged in human-readable output.


## [0.2.0] - 2026-11-23

### Added
- Heuristic detector framework with 29 finding IDs (authentication, headers, Received chain,
  URLs, brand lookalikes, attachments, content) and a generated
  [detection catalog](docs/detections.md).
- Reference data: brands (incl. Egypt/MENA), freemail, shorteners, suspicious TLDs, English and
  Arabic keywords, homoglyph confusables.
- Parser checks for archive members, macros, HTML smuggling and credential forms.
- Defang utility for URLs, domains and e-mail addresses; `phishlens analyze`.

## [0.1.0] - 2026-11-20

### Added
- Project bootstrap: packaging, settings, data model, CI.
- `.eml` parser: headers (RFC 2047), Authentication-Results, Received hops, text/HTML bodies,
  URL extraction (SafeLinks / Proofpoint unwrapping), attachments (hashes, magic-byte type,
  risk flags), optional QR-code decoding.
- `phishlens parse` with Rich tables and `--json`.
