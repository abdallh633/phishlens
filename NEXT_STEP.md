# NEXT_STEP.md — Phase 4: Scoring Engine + Reports + Batch Mode

Read `CLAUDE.md`, `PLAN.md` §6 (scoring rule) and `PROGRESS.md` first.

Phase 3 is accepted. The VirusTotal live test is done. The abuse.ch live check stays "pending",
so keep it marked that way in PROGRESS.md and docs/intel.md. Don't block on it, and don't ask
Mohamed for the key again. He'll say "done" if he adds it.

Goal of this phase: turn findings into an explainable 0–100 score and verdict, and produce
reports good enough to screenshot for the README.

Bump the version to `0.4.0` and start a `CHANGELOG.md` (Keep a Changelog format) with entries
for 0.1–0.4.

## 0. Phase 3 follow-ups (answers to your handoff questions; do these first)

**Q1: One VT engine flagging a domain or IP (example.net).** Single-engine hits on domains and
IPs are mostly noise, so make the thresholds depend on the IOC type and keep them configurable
in `weights.yaml`:

```yaml
intel_thresholds:
  url:    {suspicious: 1, malicious: 3}
  sha256: {suspicious: 1, malicious: 3}
  domain: {suspicious: 2, malicious: 3}
  ip:     {suspicious: 2, malicious: 4}
```

Below the suspicious threshold with ≥ 1 engine, emit `INTEL_VT_SUSPICIOUS` at info/0, with the
evidence `"1/92 engines (below threshold for domain; likely noise)"`, so it stays visible. Keep
example.net as a regression test.

**Q2: File name next to hash findings?** Yes.
- Set the IOC origin to `attachment:<filename>`.
- Human-readable output shows the file name plus a short hash:
  `invoice.pdf.exe (sha256 275a021b…fd0f)`. Escape the file name, which is attacker-controlled,
  but don't defang it, as decided earlier.
- JSON and the IOC export keep the full hash and the file name in separate fields.

**Q3: Can downgraded info findings add points?** No, never. Info findings carry 0 points
(already §2 step 1). Reports show them in a separate collapsible "Context (downgraded /
informational)" section below the main findings, so they don't clutter the main table.

**Q4: Is 6 h right for unknown URLs?** No; fresh campaigns show up fast. New TTLs:
- malicious/suspicious: 24 h (unchanged)
- clean: 6 h
- unknown: 1 h

Also add `--refresh` to `analyze`, which bypasses cache reads but still writes, for re-checking
a live incident. Make the TTLs configurable in Settings.

**Extra fix: abused hosting services** (from your known-issues list). The allowlist must not
hide phishing hosted on legitimate platforms.
- Add `data/intel_never_allowlist.txt`, a list of host or host+path patterns that override the
  allowlist and are always looked up: `docs.google.com/forms`, `forms.gle`, `sites.google.com`,
  `drive.google.com`, `storage.googleapis.com`, `firebasestorage.googleapis.com`, `*.web.app`,
  `*.firebaseapp.com`, `forms.office.com`, `forms.microsoft.com`, `*.blob.core.windows.net`,
  `*.sharepoint.com` (non-sender tenants), `*.r2.dev`, `*.pages.dev`, `*.workers.dev`,
  `*.netlify.app`, `*.vercel.app`, `*.github.io`, `*.glitch.me`, `ipfs.io`, `*.ipfs.dweb.link`
  and similar.
- New finding `URL_ABUSED_HOSTING` (low, 5, T1566.002) fires when a body URL or form action
  points to one of these services and the sender isn't that platform's own DMARC-authenticated
  domain. The evidence names the service.
- Add a positive and a negative test, and regenerate the detection docs.

## 1. Weights config (`src/phishlens/scoring/weights.yaml`)
- Points move here. `findings.py` keeps the metadata (title, severity, category, ATT&CK, logic,
  FP note); `weights.yaml` is the only source of points. Add a test that every finding ID has a
  weight and every weight has an ID.
- Severity escalations (for example, ATT_MACRO becoming critical when auto-exec keywords exist)
  need their own points key, such as `ATT_MACRO: {default: 25, critical: 35}`, or a simple
  per-severity override. Pick one approach and document it.
- Thresholds and overrides go in the same file:
  ```yaml
  verdict_thresholds: {suspicious: 30, malicious: 60}
  category_multipliers: [1.0, 0.5, 0.25]   # 1st, 2nd, 3rd+ finding in a category
  force_malicious:                          # any of these sets verdict to malicious
    - INTEL_VT_MALICIOUS
    - INTEL_URLHAUS_HIT
    - INTEL_MALWAREBAZAAR_HIT
  force_malicious_score_floor: 80
  ```
- Add a `--weights PATH` CLI option to use a custom file, validated with pydantic and failing
  with a clear message if it's malformed.

## 2. Scoring engine (`src/phishlens/scoring/engine.py`)
The algorithm must be deterministic and pure:
1. Drop `info` findings (0 points; they still appear in reports).
2. Count each finding ID once, taking the instance with the highest points. The other
   instances are evidence only.
3. Group by category and sort by points (descending). Apply `category_multipliers` (1st ×1.0,
   2nd ×0.5, 3rd and later ×0.25), rounding each contribution half-up.
4. Sum the contributions and cap at 100.
5. Overrides: if any `force_malicious` ID is present, the verdict is `malicious` and the score
   is `max(score, floor)`.
6. Assign the verdict from the thresholds.

Output:
```python
@dataclass
class Contribution:
    finding_id: str; category: str; base_points: int
    multiplier: float; applied_points: int; instances: int

@dataclass
class ScoreBreakdown:
    contributions: list[Contribution]
    raw_total: int
    score: int                 # after cap + floor
    verdict: Literal["clean", "suspicious", "malicious"]
    overrides: list[str]       # e.g. ["force_malicious: INTEL_VT_MALICIOUS"]
    intel_coverage: Literal["full", "partial", "none"]  # none = offline / no keys
    top_reasons: list[str]     # 3 short, defanged, human sentences from the highest contributions
```
- `intel_coverage` is `none` when offline or keyless, `partial` when some IOCs were skipped or
  errored or a provider was disabled, and `full` otherwise. Reports must show this clearly, for
  example: "Score computed without threat intel." Analysts need to know when a "clean" verdict
  is weaker.
- There are no negative ("trust") points. Explain why in `docs/scoring.md`: attackers can pass
  SPF/DKIM/DMARC on domains they own, so passing authentication proves who sent it, not that
  it's safe. Phase 3's downgrades already cover legitimate brand mail.
- `AnalysisResult` gets `breakdown: ScoreBreakdown`; `score` and `verdict` come from it.

Calibration tests (`tests/test_scoring.py`)
- Unit tests: once-per-ID, the multipliers, the cap, the force_malicious floor, info ignored,
  thresholds at exact boundaries (29/30, 59/60).
- Monotonicity: adding any non-info finding never lowers the score. Check this with a
  parametrized loop over all IDs.
- Fixture calibration, all offline:
  - `benign_newsletter.eml` and `auth_pass.eml` → clean
  - `html_mismatch.eml`, `html_login_attachment.eml`, `attachment_double_ext.eml` → malicious
  - `lookalike_from.eml`, `freemail_brand.eml` → at least suspicious
  - `eicar_attachment.eml` with mocked VT malicious → malicious, with the floor applied
- If a calibration test fails, tune `weights.yaml`, not the test. Log every weight change and
  the reason for it in PROGRESS.md.

## 3. Recommended actions (`src/phishlens/scoring/actions.yaml` + `actions.py`)
These are rule-based next steps a SOC analyst would take, triggered by the verdict and finding
IDs. For example:
- malicious, or any URL_* / INTEL_* finding → block the listed URLs/domains at the proxy/DNS and
  search mail logs for other recipients
- HDR_DISPLAYNAME_SPOOF / URL_LOOKALIKE involving a brand → report the domain to the brand's
  abuse contact and consider a takedown
- CNT_CREDENTIAL_REQUEST or ATT_HTML_CREDENTIAL_FORM → if anyone clicked or submitted, reset
  their credentials and revoke sessions/MFA tokens
- ATT_* → block the hashes in the EDR, quarantine the message tenant-wide, and don't open it
  outside a sandbox
- clean → no action, and if `intel_coverage == none`, re-run with intel enabled before closing

Show up to 6 actions, deduplicated and ordered by priority.

## 4. IOC export
- `AnalysisResult.iocs`: a deduplicated list of
  `{type, value, defanged, origin, related_findings: [ids], intel_status}`.
- `--export-iocs PATH.csv` writes the CSV with raw values (block lists need raw values) and a
  header comment saying it contains live IOCs and must be handled with care.

## 5. Reports (`src/phishlens/report/`)
All three formats render from the same `AnalysisResult`. Put the content order in a single
helper so the formats never drift:
1. Verdict, score, intel coverage
2. Top reasons
3. Summary
4. Authentication
5. Findings
6. Threat intel
7. URLs
8. Attachments
9. Received hops
10. IOCs
11. Recommended actions
12. Metadata

**json_report.py**
- Add `"schema_version": "1.0"` and the tool version.
- Write a JSON Schema at `docs/report.schema.json` and validate the output against it in tests
  (`jsonschema` as a dev dependency).
- Values are raw, except defanged companion fields where they already exist.

**markdown_report.py**
- GitHub-flavored and ticket-friendly. The verdict line goes on top (for example
  `## 🔴 MALICIOUS — 92/100`), followed by tables. Everything human-readable is defanged.
- Escape Markdown and HTML in every attacker-controlled field (subject, display names, link
  text, filenames). Pipes `|` break tables, and raw `<` can render as HTML on GitHub.

**html_report.py + templates/report.html.j2.** This is a single self-contained file that can
be emailed or attached to a ticket.
- Security, which is critical because email content is attacker-controlled:
  - Turn Jinja2 `autoescape` on (`select_autoescape(default=True)`). `|safe` is allowed only on
    markup we generate, such as the SVG gauge.
  - Add a CSP meta tag: `default-src 'none'; style-src 'unsafe-inline'; img-src data:;`. That
    means no scripts, no external fonts/CSS/images, and nothing that phones home.
  - IOCs are never rendered as `<a>` links. Show them as defanged text in `<code>`. The only
    links allowed are VirusTotal/URLhaus permalinks, with `rel="noopener noreferrer"`.
  - Never render the email's HTML body. At most, show its text version, escaped, in a
    collapsible `<details>`, truncated to about 5,000 characters.
- Design: clean, professional and readable when printed.
  - Show the score as an inline-SVG gauge or ring, colored by verdict.
  - Use severity pills.
  - Make each findings row expandable (`<details>`) to show the evidence, ATT&CK ID and FP note.
  - Support light and dark mode with `prefers-color-scheme`, and print-friendly CSS.
  - Don't use JavaScript; `<details>` covers the interactivity.
- XSS test: add an `xss_payload.eml` fixture with `<script>alert(1)</script>`,
  `"><img src=x onerror=…>` and `{{7*7}}` in the subject, display name, link text and
  attachment filename. Assert that none of it renders as active content in the HTML or Markdown
  output (no unescaped `<script`, `onerror=`, or evaluated `49`).

**Terminal output** (the existing Rich view)
- Add a verdict/score panel at the top, plus top reasons and recommended actions.
- Make the terminal the default `--format`.

## 6. CLI & batch mode
```bash
phishlens analyze FILE_OR_DIR [--format terminal|json|md|html]... [-o PATH]
                  [--offline] [--weights PATH] [--export-iocs PATH]
                  [--fail-on suspicious|malicious] [--recursive]
```
- `--format` can be repeated. With one file and one format, `-o` is the output file path;
  otherwise `-o` is a directory.
- Directory input analyzes every `*.eml` file (`--recursive` for subfolders) and writes one
  report per email, as `<stem>.<ext>`, into `-o DIR`. It also writes `summary.json` and
  `summary.md` (file, verdict, score, top finding, intel coverage), sorted with the highest
  score first. The terminal shows a summary table and a progress bar.
- In batch mode, one bad file logs an error, shows up in the summary as `error`, and the batch
  continues.
- The intel cache and rate limiter are shared across the whole batch, so the daily budget is
  respected.
- Exit codes:
  - 0 = OK
  - 1 = `--fail-on` threshold reached (for CI or mail-pipeline use)
  - 2 = usage or parse error on single-file input
  - Document these in `--help` and the README.
- For reproducible output, add a hidden env var `PHISHLENS_FIXED_TIME` (ISO timestamp) that
  overrides `analyzed_at`. Tests and example generation use it.

## 7. Example reports & screenshots
- `scripts/gen_examples.py` generates `docs/examples/` with offline, fixed-time JSON + MD + HTML
  reports for `html_mismatch.eml`, `benign_newsletter.eml` and `html_login_attachment.eml`. Add
  a CI `--check` like the detection docs have, so the examples never go stale.
- Screenshots go in `docs/images/report-html.png` and `docs/images/terminal.png`:
  - If Playwright or a headless browser is easily available, generate the HTML screenshot with
    a script, and keep it out of CI.
  - Otherwise, leave a TODO in HANDOFF.md and Mohamed will take the screenshots manually.

## 8. Docs
- `docs/scoring.md`: the algorithm step by step, a worked example using `html_mismatch.eml`
  (the contribution table, then the total, then the verdict), the rationale for no negative
  points, what intel coverage means, how to tune weights, and the known limitations.
- Keep `gen_detection_docs.py` working now that the points live in weights.yaml.

## Done when
- `phishlens analyze tests/fixtures/html_mismatch.eml --format html -o report.html --offline`
  produces a polished, self-contained report
- `phishlens analyze tests/fixtures/ -o out/ --format md --format json --offline` produces
  per-email reports + summary files
- The calibration, monotonicity, schema and XSS tests pass
- `docs/scoring.md`, `docs/examples/` and CHANGELOG.md exist, and all generators' `--check` pass
- All checks in CLAUDE.md rule 4 pass, with coverage ≥ 90%
- PROGRESS.md is updated (weight changes and deviations recorded, abuse.ch still marked
  pending), HANDOFF.md is written and includes the worked-example score table, and the work is
  committed and tagged `v0.4.0`
- Stop there and don't start Phase 5 (ML).
