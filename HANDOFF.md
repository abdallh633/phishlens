# Handoff — Phase 3: Threat-intel enrichment (+ Phase 2 tune-ups)

## Completed
- **Part A tune-ups** (detectors, with tests in `tests/test_detectors_tuneups.py`)
  - `sender_trust()` in `_domains.py`: a brand-token URL_LOOKALIKE in mail DMARC-authenticated
    as that same brand → `info`/0 with "(sender is DMARC-authenticated paypal; likely brand
    marketing domain)". Homoglyph / edit-distance matches are never downgraded.
  - `data/esp_trackers.txt` (43 ESP tracker domains): URL_TEXT_MISMATCH → `info`/0
    "via ESP click tracker sendgrid[.]net" when DMARC passes, the link text shows the From
    organisation, and the target is a tracker.
  - `ambiguous: true` brands (apple, chase, visa, steam, meta, zoom, ups, stripe, telegram):
    display names must be brand + service words; domains need a phishing token.
  - OLE2 macro fallback: `_VBA_PROJECT` (UTF-16LE/ASCII) or `Attribute VB_Name` →
    `macro_source="ole_string_scan"`, labelled heuristic.
  - `defang_ip()` (IPv4 last dot, IPv6 `[:]`), applied to hop tables, free text and the intel table.
- **Part B intel** `src/phishlens/intel/`
  - `models.py`: `IOC`, `IntelResult`; `AnalysisResult.intel: list[IntelResult]`.
  - `iocs.py`: prioritised, deduplicated selection (hash → form action → QR → flagged URL →
    URL → sender domains → sender IP), allowlist (`data/intel_allowlist.txt` + authenticated
    brand domains), URL normalisation, private/reserved IP skipping.
  - `virustotal.py` (GET-only client, refuses POST), `urlhaus.py`, `malwarebazaar.py`.
  - `http.py` (timeout, retries, 401/403 → disable, 429 Retry-After), `cache.py` (sqlite,
    24 h / 6 h TTLs, persisted daily budget), `ratelimit.py` (token bucket, wait budget,
    daily budget), `enrich.py` (pipeline, notes, progress).
  - `detectors/intel_checks.py`: INTEL_VT_MALICIOUS / _SUSPICIOUS / INTEL_URLHAUS_HIT /
    INTEL_MALWAREBAZAAR_HIT.
- **CLI**: `analyze` flags `--offline --no-vt --no-urlhaus --no-malwarebazaar --max-lookups
  --intel-wait`, Rich progress bar, Threat intel table, JSON `intel` + `intel_notes`
  (permalinks in JSON only); `phishlens cache stats` / `cache clear`.
- **Docs/fixtures**: `docs/intel.md`, regenerated `docs/detections.md`, `eicar_attachment.eml`,
  `scripts/smoke_intel.py`.

## Test & quality status
- pytest: 413 passed, coverage 99% total; `phishlens.intel` 93–100% per module
- ruff check / ruff format --check / mypy --strict src: clean; `gen_detection_docs.py --check`: up to date
- All HTTP is mocked with `responses`; an autouse fixture blocks real sockets and blanks API
  keys. Covered: VT malicious / suspicious / clean / 404 / 401 / 429→success / 429 give-up /
  5xx retry / URL-id encoding / **no POST ever**; URLhaus ok / no_results / invalid / auth;
  MalwareBazaar; cache hit + TTL + no error caching; token refill, daily budget persistence,
  wait cap in priority order; IOC selection; offline and no-keys → `len(responses.calls) == 0`;
  key-leak test; end-to-end `analyze --json` on `html_mismatch.eml` and the EICAR fixture.

## Demo
Live VirusTotal smoke test (2026-11-26, `python scripts/smoke_intel.py`, VT key only):
```
$ phishlens analyze eicar_attachment.eml
│ CRITICAL │ INTEL_VT_MALICIOUS  │ VirusTotal: 65/74 engines flag 275a021b…fd0f (origin: attachment)
│ MEDIUM   │ INTEL_VT_SUSPICIOUS │ VirusTotal: 1/92 engines flag example[.]net (origin: from)
$ phishlens analyze auth_pass.eml
No findings.   (intel: hxxps://www[.]example[.]com/news clean 0/93, example[.]com clean 0/92)
# re-run: all 4 results cached, VT budget unchanged (4/500); key absent from all output
```

Without keys / offline:
```
$ phishlens analyze tests/fixtures/eicar_attachment.eml          # no keys configured
│ MEDIUM │ AUTH_MISSING │ No authentication results │ no SPF, DKIM or DMARC result in the headers │
Intel skipped: no API keys configured (see .env.example)

$ phishlens analyze --offline tests/fixtures/auth_pass.eml
No findings.
Intel skipped: offline mode (no network calls made)

# mocked providers (tests/test_intel_enrich.py), analyze --json html_mismatch.eml:
CRITICAL INTEL_VT_MALICIOUS  VirusTotal: 7/97 engines flag
         hxxps://secure-login[.]paypa1-account[.]com/verify?id=8842&s=1 (origin: html_href)
```

## Deviations from PLAN.md
All recorded in PROGRESS.md → "Decisions & deviations → Phase 3", including what was verified
about the abuse.ch API. In short: IOC/IntelResult in `models.py`; extra `enrich()` keyword
arguments; MalwareBazaar built, sharing the abuse.ch key (`ABUSECH_AUTH_KEY` alias,
`--no-malwarebazaar`); blank keys = not configured; documentation IP ranges skipped for intel;
allowlist trimmed of user-content hosts; ambiguous-brand rule extended to HDR_FREEMAIL_BRAND
and to edit-distance lookalikes.

## Known issues / TODOs
- **Live smoke test: VirusTotal done, abuse.ch pending.** Mohamed's abuse.ch key isn't
  configured yet, and the old public URLhaus feed
  now returns HTTP 410, so the live URLhaus / MalwareBazaar check (and the "URL from the
  recent list" step) waits for that key: `python scripts/smoke_intel.py`.
- The abuse.ch docs don't say how a bad key is reported. PhishLens treats 401/403 and
  key-related `query_status` values as "key rejected"; still unconfirmed live.
- Real FP seen live: one VT engine flags `example.net` → medium INTEL_VT_SUSPICIOUS.
- MalwareBazaar's get_info `ok` status isn't listed verbatim in its docs; a hit is also
  recognised by a non-empty `data` list.
- Allowlisted google.com / office.com mean phishing forms hosted on Google Forms or MS Forms
  aren't looked up.
- oletools is still untested against real files; the OLE string scan is a heuristic.

## Questions for the planner
- A single VT engine flagging a sender domain gives a medium INTEL_VT_SUSPICIOUS (seen live on
  example.net). Keep the threshold and let Phase 4 weigh it, or require ≥ 2 engines for
  domain/IP lookups?
- Should reports show the attachment file name next to hash-based intel findings (the IOC
  origin is just "attachment")?
- Phase 4 scoring: should a downgraded `info` finding (ESP tracker, brand marketing domain)
  ever add points, or only appear as context?
- Is a 6 h TTL right for `unknown` URL results, given that a fresh phishing URL often appears
  in VirusTotal/URLhaus within hours of the campaign starting?
