# Threat-intel enrichment

`phishlens analyze` looks up the email's indicators (IOCs) with up to three free services after
the heuristic detectors run. Every lookup is optional: with no API keys, or with `--offline`,
PhishLens makes **zero network calls** and still produces the full heuristic analysis.

## Providers

| Provider | What is looked up | Endpoint (lookup only) | Key (`.env`) |
|---|---|---|---|
| VirusTotal API v3 | URL, domain, IP, SHA-256 | `GET /api/v3/{urls,domains,ip_addresses,files}/{id}` | `VT_API_KEY` |
| abuse.ch URLhaus | URL, host (domain / IPv4), payload SHA-256 | `POST /v1/url/`, `/v1/host/`, `/v1/payload/` | `URLHAUS_AUTH_KEY` |
| abuse.ch MalwareBazaar | SHA-256 | `POST /api/v1/` `query=get_info` | same abuse.ch key |

Free keys: VirusTotal (account → API key) and abuse.ch (<https://auth.abuse.ch/>, one key for
URLhaus and MalwareBazaar; `ABUSECH_AUTH_KEY` works as an alias). Copy `.env.example` to `.env`
and fill them in. `.env` is git-ignored. Keys are `SecretStr` and only unwrapped to build the
request header. They never appear in logs, errors or output, and a test enforces this.

Verdicts:
- **VirusTotal** (`last_analysis_stats`), thresholds per IOC type from `intel_thresholds` in
  `scoring/weights.yaml`: malicious engines ≥ `malicious` → `malicious`; malicious + suspicious
  engines ≥ `suspicious` → `suspicious`; otherwise `clean`. Defaults: URL / SHA-256 1 and 3,
  domain 2 and 3, IP 2 and 4 (single-engine hits on domains and IPs are mostly noise — one engine
  flags the reserved domain example.net). A `clean` result with ≥ 1 engine still shows up as
  `INTEL_VT_SUSPICIOUS` at `info` / 0 points ("below threshold for domain; likely noise").
  **404 → `unknown`, never `clean`.**
- **URLhaus / MalwareBazaar**: a hit (`query_status: ok`) → `malicious`;
  `no_results` / `hash_not_found` → `unknown`; anything else → `error`.

Findings: `INTEL_VT_MALICIOUS` (critical 40), `INTEL_VT_SUSPICIOUS` (medium 15),
`INTEL_URLHAUS_HIT` (critical 40), `INTEL_MALWAREBAZAAR_HIT` (critical 40). See
[detections.md](detections.md). Permalinks appear only in `--json` output.

## What data leaves the machine, and to whom

| Sent | To | Never sent |
|---|---|---|
| URLs (with path and query), registered domains, the first public sender IP | VirusTotal, URLhaus | e-mail bodies, headers, recipient addresses |
| SHA-256 of each attachment | VirusTotal, URLhaus, MalwareBazaar | **attachment content** (no uploads, ever) |

- **Nothing is ever submitted for scanning.** VirusTotal `POST /urls` makes VT *fetch* the URL,
  which can tip off the attacker and burn one-time tokens in the link. `POST /files` uploads the
  file. The VirusTotal HTTP client is GET-only: a POST raises before anything is sent, and a
  test asserts no POST is made. URLhaus and MalwareBazaar lookups are POSTs, but they only
  query by value.
- PhishLens itself **never visits** an extracted URL.
- **Privacy:** VirusTotal states that anything queried through its API is added to its dataset.
  Phishing URLs often embed the victim's e-mail address or a session token in the query string.
  For sensitive mail (an executive's inbox, an internal incident), use `--offline`, or
  `--no-vt` to keep URLs out of VirusTotal.

## Which IOCs, in what order

IOCs are deduplicated, then looked up in priority order, so quota goes to the most valuable
ones first:

| Priority | IOC | Why |
|---|---|---|
| 0 | attachment SHA-256 | cheapest, highest signal |
| 1 | form action URLs + their domains (body and HTML attachments) | the credential-exfiltration endpoint |
| 2 | QR-code URLs | nothing else inspects them |
| 3 | URLs that already have a heuristic finding | most likely malicious |
| 4 | other body URLs | |
| 5 | registered domains of From / Reply-To / Return-Path | |
| 6 | first public sender IP from the Received chain | |

Skipped, with no lookup at all: `data:` / `mailto:` URIs, inline images (`html_img`, except QR
codes), and private, reserved and documentation IP addresses. **Allowlisted** (reported as
`skipped / allowlisted`, so it is visibly not forgotten): domains in
`data/intel_allowlist.txt` (big infrastructure such as google.com and microsoft.com), and
the sender brand's own domains when the mail is DMARC-authenticated as that brand.
**Never allowlisted:** URLs on commonly abused hosting (`data/intel_never_allowlist.txt`:
Google Forms / Sites / Drive, Firebase, MS Forms, Azure Blob, SharePoint, Cloudflare Pages /
Workers / R2, Netlify, Vercel, GitHub Pages, IPFS, …) are always looked up, even though their
platform's domain is allowlisted, and also raise `URL_ABUSED_HOSTING` (low).

## Quotas, rate limiting and waiting

- **VirusTotal public API:** 4 requests/min and 500/day. PhishLens uses a 4/min token bucket
  plus a **500/day budget persisted** in the cache database (UTC days), so separate runs share
  it. Only real HTTP lookups count; cache hits do not.
- **abuse.ch:** 60/min token bucket.
- `--max-lookups N` (default 20): IOCs per email, counted after the allowlist. The rest are
  `skipped / max lookups`.
- `--intel-wait SECONDS` (default 60): total time a run may spend waiting for rate-limit
  tokens. When it runs out, the remaining (lowest-priority) IOCs are `skipped / rate limit
  budget`. `--intel-wait 0` never waits.
- HTTP: 10 s timeout; 2 retries with exponential backoff on connection errors and 5xx;
  `429` → wait `Retry-After` if ≤ 60 s and retry once, else `skipped / rate limited`;
  `401/403` → that provider is disabled for the rest of the run with one message
  (e.g. "VirusTotal key rejected, check VT_API_KEY in .env").

## Cache

sqlite at `$PHISHLENS_CACHE_DIR/intel.db` (default `~/.cache/phishlens/intel.db`), keyed on
(provider, IOC type, IOC value). TTL: **malicious / suspicious 24 h, clean 6 h, unknown 1 h**
(fresh campaigns reach the feeds within hours), configurable with `PHISHLENS_TTL_MALICIOUS`,
`PHISHLENS_TTL_CLEAN` and `PHISHLENS_TTL_UNKNOWN` (seconds). `analyze --refresh` skips cache
reads (still writing the fresh results) for re-checking a live incident.
`error` and `skipped` results are never cached. URLs are normalised before lookup and caching
(lower-case scheme and host, fragment dropped, path and query kept, since they carry the
phishing-kit path).

```
phishlens cache stats    # live entries per provider + VirusTotal budget used today
phishlens cache clear    # delete cached results (the daily quota record is kept)
```

## CLI

```
phishlens analyze mail.eml                 # heuristics + intel (if keys are configured)
phishlens analyze mail.eml --offline       # zero network calls
phishlens analyze mail.eml --no-vt         # abuse.ch only
phishlens analyze mail.eml -f json         # full report incl. intel results (with permalinks)
phishlens analyze mail.eml --refresh       # ignore cached intel for this run
```

## Smoke test (real APIs, run once)

**Status (2026-11-26): VirusTotal verified against the real API; abuse.ch (URLhaus /
MalwareBazaar) pending a key.** No abuse.ch key was configured yet. All provider behaviour is also covered by mocked tests
(`tests/test_intel_*.py`). To re-run (it uses whichever keys are in `.env`):

```
python scripts/smoke_intel.py
```

It does lookups only, with nothing visited or submitted:
1. `eicar_attachment.eml`: the EICAR anti-virus *test* string (harmless by design) as an
   attachment. Its SHA-256 `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`
   is looked up on VirusTotal, URLhaus and MalwareBazaar. Expected: `INTEL_VT_MALICIOUS`.
2. `auth_pass.eml`: `example.com` (domain + one URL). Expected: `clean` or `unknown`.
3. One URL from URLhaus's recent list (fetched from the abuse.ch API, never opened),
   written to a temporary `.eml` and analysed. Expected: `INTEL_URLHAUS_HIT`. Needs the
   abuse.ch key: the old public feed (`/downloads/text_recent/`) now answers **HTTP 410 Gone**.

Real run, VirusTotal key only (2026-11-26; output trimmed, IOCs defanged, keys redacted;
the key was checked to appear nowhere in table or JSON output):

```
$ phishlens analyze eicar_attachment.eml --intel-wait 120 --max-lookups 4
Findings (3)
│ CRITICAL │ INTEL_VT_MALICIOUS  │ VirusTotal: 65/74 engines flag
│          │                     │ 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f (origin: attachment)
│ MEDIUM   │ AUTH_MISSING        │ no SPF, DKIM or DMARC result in the headers
│ MEDIUM   │ INTEL_VT_SUSPICIOUS │ VirusTotal: 1/92 engines flag example[.]net (origin: from)
Threat intel (2 results)
│ 275a021b…fd0f  │ sha256 │ attachment │ virustotal │ malicious  │ 65/74 engines │ no │
│ example[.]net  │ domain │ from       │ virustotal │ suspicious │ 1/92 engines  │ no │

$ phishlens analyze auth_pass.eml --intel-wait 120 --max-lookups 4
No findings.
Threat intel (2 results)
│ hxxps://www[.]example[.]com/news │ url    │ text_body │ virustotal │ clean │ 0/93 engines │ no │
│ example[.]com                    │ domain │ from      │ virustotal │ clean │ 0/92 engines │ no │

# second run of both: all 4 results "Cached: yes", VT daily budget unchanged at 4/500
```

What this confirmed: the URL-id encoding, domain and file endpoints, verdict thresholds and
permalinks work against the live API; the cache serves repeat runs without spending quota.
It also showed a **real false positive worth knowing about**: one VirusTotal engine flags the
reserved domain `example.net`, which produced a medium `INTEL_VT_SUSPICIOUS`. A single engine
is weak evidence, which is why the suspicious tier is only medium / 15 points.

Key-less run (verified 2026-11-23, real CLI, no network calls made):

```
$ phishlens analyze tests/fixtures/eicar_attachment.eml
Findings (1)
│ MEDIUM │ AUTH_MISSING │ No authentication results │ no SPF, DKIM or DMARC result in the headers │
Intel skipped: no API keys configured (see .env.example)
Score: available in Phase 4

$ phishlens analyze --offline tests/fixtures/auth_pass.eml
No findings.
Intel skipped: offline mode (no network calls made)

$ phishlens cache stats
│ (empty) │ 0 │
VirusTotal daily budget: 0/500 used today (UTC)
```

Mocked end-to-end (from `tests/test_intel_enrich.py`, `analyze --json` on `html_mismatch.eml`):

```
INTEL_VT_MALICIOUS  VirusTotal: 7/97 engines flag
                    hxxps://secure-login[.]paypa1-account[.]com/verify?id=8842&s=1 (origin: html_href)
```

*(Pending: add the abuse.ch part of `scripts/smoke_intel.py`'s output once an abuse.ch key
is configured.)*
