# NEXT_STEP.md — Phase 3: Threat-Intel Enrichment (+ Phase 2 tune-ups)

Read `CLAUDE.md`, `PLAN.md` §7 and `PROGRESS.md` first.

Phase 2 review: very strong. 293 tests, accurate evidence strings, and the FP and phishing guards pass. All deviations are accepted. The limitations you documented honestly are exactly what reviewers like to see.

---

## Answers to your questions

**Q1: Defang IPs?** Yes, everywhere a human reads them: hop tables, evidence and the intel table (`198.51.100[.]23`; for IPv6, replace `:` with `[:]`). JSON stays raw. Add `defang_ip` to `utils/defang.py`.

**Q2: Suppress brand-token lookalikes for real brand mail?** Yes, but do it **now in the detectors (Part A below), not in scoring.** Scoring should only weigh findings. Whether something *is* a finding belongs in detector logic. Also, **downgrade instead of suppressing**: emit the finding at `info` / 0 points with a reason, so the analyst still sees it.

**Q3: Look up `form_action` hosts from HTML attachments?** **Yes, at the highest priority.** A form action is the credential-exfiltration endpoint, the most valuable IOC in the email. QR-code URLs get high priority too, because nothing else inspects them.

---

## Part A: Phase 2 tune-ups (do these first, keep them small)

1. **Authenticated-brand context.** Add `sender_trust(email, ctx) -> SenderTrust` to `_domains.py`. It returns `brand_authenticated` when DMARC = pass **and** the From domain is owned by a brand in brands.yaml. When that's true:
   - for a brand-token `URL_LOOKALIKE` on a URL whose token matches the *same* brand, downgrade to info/0 with evidence suffix `"(sender is DMARC-authenticated <brand>; likely brand marketing domain)"`;
   - never downgrade edit-distance/homoglyph lookalikes. Those stay high even from authenticated senders.
2. **Click-tracker FP for `URL_TEXT_MISMATCH`.** Add `data/esp_trackers.txt`, a list of the registered domains of common email-service link trackers (sendgrid.net, list-manage.com, mandrillapp.com, mailchi.mp, hubspotlinks.com, hs-sites.com, exacttarget.com, sfmc-content.com, mailgun.org, sparkpostmail.com, klclick.com, rs6.net, cmail19/20.com and similar). When DMARC passes, the display-text domain's org equals the From org, and the href's org is in esp_trackers, downgrade to info/0 with the evidence `"via ESP click tracker <domain>"`.
3. **Ambiguous brand words.** In brands.yaml, add `ambiguous: true` for brands whose name is a common word (apple, chase, visa, steam, meta, and any others you spot). For ambiguous brands:
   - a brand-token `URL_LOOKALIKE` fires only if the same domain also contains a phishing token (`login, signin, secure, verify, account, support, update, billing, id, auth, wallet, recovery`);
   - `HDR_DISPLAYNAME_SPOOF` case (b) fires only if the display name is the brand alone or the brand plus a service word (`support, id, account, security, billing, team, service`). Matching is case-insensitive, so "Apple Support" fires and "Big Apple Bakery" doesn't.
4. **Cheap OLE macro fallback** (no oletools): for OLE2 files (magic `D0 CF 11 E0`), search the bytes for `_VBA_PROJECT` or `Attribute VB_Name` and set the macro flag with `details["macro_source"]="ole_string_scan"`. Label it heuristic in the docs.
5. Add a positive and a negative test for each of the four items above, and regenerate `docs/detections.md`.

---

## Part B: Phase 3 threat intel (`src/phishlens/intel/`)

### B1. Data model
```python
IOCType = Literal["url", "domain", "ip", "sha256"]

@dataclass(frozen=True)
class IOC:
    type: IOCType
    value: str            # normalized
    origin: str           # "form_action" | "qr_code" | "html_href" | "attachment" | "sender_ip" | ...
    priority: int         # lower = looked up first

@dataclass
class IntelResult:
    provider: str         # "virustotal" | "urlhaus" | "malwarebazaar"
    ioc: IOC
    status: Literal["malicious", "suspicious", "clean", "unknown", "skipped", "error"]
    malicious: int = 0
    suspicious: int = 0
    total: int = 0
    detail: str = ""      # e.g. "7/94 engines", "URLhaus: online, tags: emotet"
    permalink: str | None = None
    cached: bool = False
    raw: dict = field(default_factory=dict)   # trimmed, no huge blobs
```
`AnalysisResult.intel` becomes `list[IntelResult]`.

### B2. IOC selection (`intel/iocs.py`)
Build a deduplicated, prioritized list from `ParsedEmail` + `Attachment.details`:

| Priority | IOC |
|---|---|
| 0 | attachment SHA-256 hashes |
| 1 | `form_action` hosts/URLs (body + HTML attachments) |
| 2 | `qr_code` URLs |
| 3 | URLs that already have a Phase 2 finding |
| 4 | other body URLs |
| 5 | registered domains of From / Reply-To / Return-Path |
| 6 | first public sender IP from the Received chain |

Rules:
- Skip `data:`, `mailto:`, private/reserved IPs, and image-only URLs (`html_img`), except when they come from a QR code.
- **Skip lookups for allowlisted orgs** to save quota: any domain in brands.yaml when DMARC-authenticated for that brand, plus a small `data/intel_allowlist.txt` (for example google.com, microsoft.com, apple.com, w3.org, schema.org, gstatic.com and the like). Emit `status="skipped"` with `detail="allowlisted"` so the report shows the domain wasn't simply forgotten.
- Normalize URLs before lookup and cache: lowercase the scheme and host, drop the fragment. Keep the path and query (they carry the phishing kit path).
- Add `--max-lookups N` (default 20), counted per email after the allowlist is applied.

### B3. Providers (one module each, all implementing `IntelProvider`)
```python
class IntelProvider(Protocol):
    name: str
    supports: frozenset[IOCType]
    def lookup(self, ioc: IOC) -> IntelResult: ...
```

**virustotal.py (API v3, header `x-apikey`)**
- URL: `GET /api/v3/urls/{id}`, where id = base64url(url) with the `=` padding stripped.
- Domain: `GET /api/v3/domains/{d}`, IP: `GET /api/v3/ip_addresses/{ip}`, file: `GET /api/v3/files/{sha256}`.
- Read `data.attributes.last_analysis_stats`. Use malicious ≥ 3 → malicious, malicious 1–2 or suspicious ≥ 1 → suspicious, else clean.
- **404 → `unknown`, never `clean`.**
- Permalink: `https://www.virustotal.com/gui/{url|domain|ip-address|file}/{id}`.
- **Never POST** to `/urls` or `/files`. Do lookups only. Submitting makes VT fetch the URL (which can alert the attacker and burn victim tokens), and uploading files leaks content. This is a safety rule: put it in a docstring and add a test asserting that no POST is ever made to VT.

**urlhaus.py (abuse.ch, header `Auth-Key`)**
- URL: `POST https://urlhaus-api.abuse.ch/v1/url/` with form `url=…`. Host: `POST /v1/host/` with `host=…`. Hash: `POST /v1/payload/` with `sha256_hash=…`.
- `query_status: "ok"` → malicious (put `url_status`, `threat` and `tags` in the detail). `"no_results"` → unknown. Anything else → error.
- **Check the current abuse.ch API docs before coding.** The Auth-Key requirement and field names may have changed. Record what you verified in PROGRESS.md.

**malwarebazaar.py (optional, same abuse.ch Auth-Key, hashes only)**
- `POST https://mb-api.abuse.ch/api/v1/` with `query=get_info&hash=<sha256>`. A hit → malicious, with the signature and file type in the detail. Implement it only if time allows; it's cheap and valuable.

### B4. HTTP, cache, rate limiting
- `intel/http.py`: one `requests.Session` per provider with a 10 s timeout. Retry twice with exponential backoff, on connection errors and 5xx only.
  - **401/403** → disable that provider for the rest of the run, with one clear message ("VirusTotal key rejected, check VT_API_KEY in .env").
  - **429** → honor `Retry-After` if it's ≤ 60 s, then retry once. Otherwise mark the IOC skipped (`"rate limited"`).
- **Never log or print API keys.** Keep `SecretStr` and only unwrap it when building headers. Add a test that error messages and logs don't contain the key.
- `intel/cache.py`: sqlite at `settings.cache_dir / "intel.db"`, keyed on (provider, ioc_type, ioc_value).
  - TTL: **malicious/suspicious 24 h, clean/unknown 6 h**. Never cache `error` or `skipped`.
  - Inject a `clock` callable so tests control time.
- `intel/ratelimit.py`: a token bucket per provider, with an injectable clock and sleep. Defaults: VT 4/min plus a **daily budget of 500**, persisted in the same sqlite DB. abuse.ch gets a generous 60/min. Tests must never really sleep.
- **Wait policy:** `--intel-wait SECONDS` (default 60) caps the total time spent waiting for rate-limit tokens per run. When it's exhausted, the remaining IOCs get `skipped` / `"rate limit budget"`. Since the IOCs are prioritized, the most important ones are always looked up first. Show a Rich progress bar during lookups.

### B5. Pipeline + findings
- `intel/enrich.py`: `enrich(email, findings, settings, providers, cache) -> list[IntelResult]`. Ask every provider that supports the IOC type, cache-first.
- `detectors/intel_checks.py` converts `list[IntelResult]` into findings. It stays pure because it only reads results, never makes HTTP calls. Use the existing catalog IDs `INTEL_VT_MALICIOUS`, `INTEL_VT_SUSPICIOUS` and `INTEL_URLHAUS_HIT`, plus `INTEL_MALWAREBAZAAR_HIT` (critical, 40) if you built that provider.
  - The evidence looks like `"VirusTotal: 7/94 engines flag hxxps://secure-login[.]paypa1-account[.]com/verify (origin: html_href)"`.
  - Put the permalink in the JSON only.
- `analyze` flow: parse → detectors → enrich → intel findings → (score in Phase 4).
- CLI flags on `analyze`: `--offline` (zero network calls), `--no-vt`, `--no-urlhaus`, `--max-lookups`, `--intel-wait`.
- Show a new **Threat intel table** in the output: IOC (defanged), type, origin, provider, status (colored), detail, and whether it was cached.
- With no API keys configured, behave the same as offline plus print one note: `"Intel skipped: no API keys configured (see .env.example)"`. It must never error.
- Add `phishlens cache stats` (entries per provider, plus VT daily budget used) and `phishlens cache clear`.

### B6. Tests (all HTTP mocked with `responses`; a real network call in tests must fail)
- VT: malicious / suspicious / clean / 404-unknown / 401-disables-provider / 429-then-success / 5xx-retry-then-error, the url-id encoding, and **no POST ever**.
- URLhaus: ok / no_results / invalid / auth failure.
- Cache: a hit skips HTTP, TTLs expire correctly with the fake clock, errors aren't cached.
- Rate limiter: token refill, daily budget persistence, the wait cap leading to skipped IOCs, priority order respected.
- IOC selection: priorities, dedupe, the allowlist, private-IP skipping, form_action from an HTML attachment included.
- `--offline` and missing keys → zero HTTP calls (assert `len(responses.calls) == 0`).
- Key-leak test: the key never appears in logs, exceptions or output.
- An end-to-end `analyze --json` with mocked providers on `html_mismatch.eml` produces intel findings.
- Keep coverage ≥ 90% overall and ≥ 90% on `phishlens.intel`.

### B7. Real-world smoke test (manual, done once by Mohamed's machine)
Mohamed will put his keys in `.env`. **Never ask him to paste keys into chat or commit them.**

Run these lookups only, and visit nothing:
- `phishlens analyze` on a fixture whose attachment is the **EICAR test string**. It's a harmless, industry-standard test file that VT reliably flags. Add an `eicar_attachment.eml` fixture; this is safe.
- A known-clean domain lookup (example.com), which should come back clean or unknown.
- One URL taken from URLhaus's recent public list, by lookup only.

Write `docs/intel.md` covering: the providers, **what data leaves the machine and to whom** (URLs, domains, IPs and hashes are sent; file contents never are), quotas, caching/TTL, the wait policy, the privacy note (URLs can contain the victim's email or tokens, so use `--offline` for sensitive mail), and the defanged smoke-test output with keys redacted.

---

## Done when
- All the Part A tune-ups are in, with tests
- `phishlens analyze <fixture> --offline` works, and with keys it shows the intel table and intel findings
- The smoke test is documented in `docs/intel.md`
- All checks in CLAUDE.md rule 4 pass, and `gen_detection_docs.py --check` is clean
- PROGRESS.md is updated (record what you verified about the abuse.ch API, and any deviations), **HANDOFF.md is written**, and the work is committed
- Stop there and don't start Phase 4 (scoring/reports).
