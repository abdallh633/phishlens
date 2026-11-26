# Handoff — Phase 4: Scoring engine + reports + batch mode (v0.4.0)

## Completed
- **Phase 3 follow-ups**
  - VirusTotal thresholds per IOC type (`intel_thresholds` in weights.yaml: url/sha256 1/3,
    domain 2/3, ip 2/4); below-threshold hits → `INTEL_VT_SUSPICIOUS` info/0
    ("1/92 engines flag example[.]net (below threshold for domain; likely noise)"), with the
    example.net regression test.
  - Hash IOCs carry `attachment:<filename>`; humans see `invoice.pdf.exe (sha256 275a021b…fd0f)`;
    JSON / CSV keep full hash and filename separately.
  - TTLs: malicious/suspicious 24 h, clean 6 h, **unknown 1 h**, configurable
    (`PHISHLENS_TTL_*`); `analyze --refresh` bypasses cache reads but still writes.
  - `data/intel_never_allowlist.txt` (50 patterns) overrides the intel allowlist; new
    `URL_ABUSED_HOSTING` (low, 5, T1566.002) for body URLs, body form actions and HTML-attachment
    form actions, skipped for the platform's own DMARC-authenticated mail / own SharePoint tenant.
- **Weights** `src/phishlens/scoring/weights.yaml` (only source of points, pydantic-validated,
  per-severity `{default, critical}` form), `--weights PATH` with clear errors (exit 2).
- **Engine** `scoring/engine.py`: info dropped → once per ID (max instance) → category
  multipliers 1.0/0.5/0.25 with half-up rounding → cap 100 → force_malicious floor 80 →
  thresholds 30/60. `ScoreBreakdown` (contributions, raw_total, overrides, intel_coverage,
  top_reasons) on `AnalysisResult.breakdown`.
- **Recommended actions** `scoring/actions.yaml` + `actions.py` (10 rules, max 6, by priority).
- **Pipeline** `phishlens/analysis.py` (`analyze_email`, IOC records, CSV export,
  `PHISHLENS_FIXED_TIME`); one shareable `IntelSession` (cache, buckets, budgets).
- **Reports** `src/phishlens/report/`: `view.py` (single `SECTIONS` order + defanged view model),
  `json_report.py` (schema_version 1.0, `docs/report.schema.json`), `markdown_report.py`
  (GFM, escaped), `html_report.py` + `templates/report.html.j2` (autoescape, CSP meta, no JS,
  SVG score ring, severity pills, `<details>` findings, context section, light/dark + print CSS,
  permalink-only links, escaped/defanged/truncated text preview). Terminal: verdict panel, top
  reasons, context table, recommended actions.
- **CLI / batch**: `analyze FILE_OR_DIR [--format …]… [-o] [--offline] [--weights]
  [--export-iocs] [--fail-on] [--recursive] [--refresh]`; per-email reports + `summary.json` /
  `summary.md`; errors don't stop a batch; exit codes 0/1/2 in `--help` and README.
- **Docs & extras**: `docs/scoring.md`, `docs/examples/` (9 files, `scripts/gen_examples.py
  --check` in CI), `docs/images/report-html.png` + `terminal.png` (`scripts/gen_screenshots.py`,
  headless Edge, not in CI), `CHANGELOG.md` (0.1–0.4), README rewritten, `docs/intel.md`
  updated, `xss_payload.eml` fixture, version 0.4.0.

## Test & quality status
- pytest: 716 passed, coverage 98% total (scoring / report / analysis modules 97–100%)
- ruff check / ruff format --check / mypy --strict src: clean
- `gen_detection_docs.py --check` and `gen_examples.py --check`: up to date
- Calibration (offline): benign_newsletter 5 clean · auth_pass 0 clean · html_mismatch 100
  malicious · html_login_attachment 60 malicious · attachment_double_ext 73 malicious ·
  lookalike_from 35 suspicious · freemail_brand 33 suspicious · eicar + mocked VT 80 malicious
  (floor). Monotonicity: every ID × 5 base sets × 2 severities. Schema: all 24 fixtures validate.
  XSS: no `<script>` / `<img>` / `on*=` attributes in HTML or Markdown; `{{7*7}}` stays literal.

## Demo
```
$ phishlens analyze tests/fixtures/html_mismatch.eml --format html -o report.html --offline
(exit 0; self-contained report — see docs/images/report-html.png)

$ phishlens analyze tests/fixtures/ -o out/ --format md --format json --offline
Batch summary (24 emails)
│ html_mismatch.eml         │ MALICIOUS  │ 100 │ AUTH_DMARC_FAIL          │ none │
│ auth_fail.eml             │ MALICIOUS  │ 95  │ AUTH_DMARC_FAIL          │ none │
│ attachment_double_ext.eml │ MALICIOUS  │ 73  │ ATT_DOUBLE_EXT           │ none │
│ html_login_attachment.eml │ MALICIOUS  │ 60  │ ATT_HTML_CREDENTIAL_FORM │ none │
│ …                         │            │     │                          │      │
(out/: 48 reports + summary.json + summary.md)
```

### Worked example — `html_mismatch.eml` (offline)

| Finding | Category | Base | × | Points |
|---|---|---:|---:|---:|
| AUTH_DMARC_FAIL | auth | 25 | 1.0 | 25 |
| HDR_DISPLAYNAME_SPOOF | header | 25 | 1.0 | 25 |
| URL_LOOKALIKE (2 instances) | url | 25 | 1.0 | 25 |
| CNT_CREDENTIAL_REQUEST | content | 10 | 1.0 | 10 |
| URL_TEXT_MISMATCH | url | 20 | 0.5 | 10 |
| HDR_REPLYTO_MISMATCH | header | 15 | 0.5 | 8 |
| AUTH_SPF_SOFTFAIL | auth | 10 | 0.5 | 5 |
| CNT_URGENCY | content | 5 | 0.5 | 3 |
| **Raw total** | | | | **111** |

→ score **100** (capped) → **MALICIOUS**; intel coverage `none` ("Score computed without
threat intel."). Top actions: quarantine tenant-wide; block URLs/domains + search mail logs;
reset credentials if anyone submitted; report to the brand's abuse contact.

## Deviations from PLAN.md
All in PROGRESS.md → "Decisions & deviations → Phase 4". Highlights: three calibrated weights
(`ATT_DOUBLE_EXT` 50, `ATT_HTML_CREDENTIAL_FORM` 50, `HDR_DISPLAYNAME_SPOOF` 25), the
per-severity mapping form, extra AnalysisResult fields (`iocs`, `actions`, `source`, `notes`),
`parse` parse errors now exit 2, `--json` kept as a hidden alias, recursive-batch name
collisions resolved as `sub__name`, CSV export adds `filename` / `source`, HTML text preview is
also defanged, CLI output uses `errors="replace"` (fixed a cp1252 crash).

## Known issues / TODOs
- **abuse.ch live smoke test still pending** (Phase 3): needs an abuse.ch key in `.env`.
- Weights are calibrated on crafted fixtures only, not a labelled corpus.
- The HTML report shows each finding instance with its base points; duplicates of one ID
  (e.g. two URL_LOOKALIKE) both show 25 pts while the breakdown counts it once. The breakdown
  table is the source of truth.
- Rich's terminal width decides wrapping in the terminal screenshot; regenerate screenshots with
  `python scripts/gen_screenshots.py` after visual changes (needs Edge/Chrome; not in CI).
- `xss_payload.eml` and other fixtures make `summary` show "AUTH_MISSING" as top finding for
  many crafted emails (they have no Authentication-Results headers by design).

## Questions for the planner
- Should duplicate instances of a finding ID be marked "evidence only (0 pts)" in the reports to
  avoid the 25 + 25 confusion, or is the breakdown table enough?
- Batch mode: should `--fail-on` also trigger on `error` entries (an unparseable email in a mail
  pipeline might deserve attention)?
- Phase 5 (ML): should the ML URL finding count in the `url` category (sharing diminishing
  returns with the URL heuristics) or get its own `ml` category?
