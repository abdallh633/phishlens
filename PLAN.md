# PhishLens — Phishing Email Analysis & Detection Tool

> Master plan. This file is the source of truth for scope and architecture.
> Claude Code: read this fully before starting any phase. Do not change scope without a note in PROGRESS.md.

---

## 1. What we are building

A Python CLI tool (with an importable library) that takes a `.eml` file and produces:

1. **Parsed evidence**: headers, authentication results (SPF / DKIM / DMARC), the Received hop chain, URLs, attachments, and QR codes in images.
2. **Detections**: heuristic checks that explain *why* an email looks suspicious (for example, a Reply-To mismatch, a lookalike domain, or a URL whose display text doesn't match its real target).
3. **Threat-intel enrichment**: URL, domain and file-hash reputation from VirusTotal and URLhaus, cached and rate-limited, with an offline mode.
4. **ML URL classifier**: a small scikit-learn model trained on lexical URL features.
5. **Risk score (0–100) + verdict** (`clean` / `suspicious` / `malicious`), mapped to MITRE ATT&CK.
6. **Reports** in JSON (for machines/SIEM), Markdown (for GitHub/tickets) and HTML (for humans).

**Usage target:**
```bash
phishlens analyze samples/invoice_lure.eml --format html -o report.html
phishlens analyze samples/ --format json            # batch a folder
phishlens analyze mail.eml --offline                 # no API calls
phishlens train-url-model --data data/urls.csv       # retrain ML model
```

### Why this stands out on a CV (vs. a basic parser)
- Explainable scoring: every point in the score traces back to a named finding with evidence.
- Modern threats: QR-code phishing ("quishing"), homoglyph/punycode domains, HTML-smuggling attachments.
- Engineering quality: tests, CI, typed code, Docker, caching, rate limiting, offline mode.
- SOC realism: defanged IOCs, ATT&CK mapping, JSON output a SIEM could ingest.
- Case study write-ups that show analyst thinking as well as code.

---

## 2. Safety rules (non-negotiable)

1. **Never fetch, open or click extracted URLs.** Only send them to reputation APIs. No HTTP GET to the target URLs.
2. **Never execute attachments.** Only hash them, identify their type, and analyze them statically.
3. **Defang IOCs in all human-readable output** (`hxxps://evil[.]com`). JSON keeps the raw value plus a defanged field.
4. **No secrets in git.** API keys come from env vars / `.env` (gitignored). Ship `.env.example`.
5. **Sanitized samples only** in the repo. Replace real recipient names/emails with `victim@example.com` and strip internal IPs. Never commit live malware. For attachment tests, use the EICAR string or harmless crafted files.
6. Uploading file hashes is fine. **Never upload attachment content** to VirusTotal (it may contain private data). Hash lookup only.

---

## 3. Tech stack

| Purpose | Choice |
|---|---|
| Language | Python 3.11+ |
| Packaging | `pyproject.toml` (hatchling or setuptools), installable with `pip install -e .` |
| CLI | `typer` + `rich` (pretty terminal output) |
| Email parsing | stdlib `email` with `policy.default` |
| HTML parsing | `beautifulsoup4` |
| URL parsing | `tldextract`, stdlib `urllib.parse` |
| Homoglyph/punycode | stdlib `idna` / `encodings.idna`, plus a confusables map |
| File type | `python-magic` (fallback: magic-bytes table) |
| Office macros (optional) | `oletools` |
| QR decoding (optional) | `pyzbar` + `Pillow` (feature-flag it if libzbar is missing) |
| DKIM verify (optional) | `dkimpy` (needs DNS; off by default) |
| HTTP | `requests` with a timeout + retry adapter |
| Cache | `sqlite3` (stdlib), TTL-based |
| Config | `pydantic-settings` + `.env` |
| ML | `scikit-learn`, `pandas`, `joblib` |
| Reports | `jinja2` templates |
| Testing | `pytest`, `pytest-cov`, `responses` (to mock HTTP) |
| Quality | `ruff` (lint + format), `mypy` |
| CI | GitHub Actions |
| Container | Docker |

---

## 4. Architecture

```
          .eml file
              │
              ▼
   ┌─────────────────────┐
   │ parser/             │  → ParsedEmail (dataclass)
   │  headers, auth,     │
   │  received, body,    │
   │  urls, attachments  │
   └─────────┬───────────┘
             ▼
   ┌─────────────────────┐     ┌──────────────────┐
   │ detectors/          │     │ intel/           │
   │ heuristic checks    │     │ VirusTotal       │
   │ → list[Finding]     │     │ URLhaus          │
   └─────────┬───────────┘     │ cache + ratelimit│
             │                 └────────┬─────────┘
             │     ┌──────────────┐     │
             │     │ ml/          │     │
             │     │ URL model    │     │
             │     └──────┬───────┘     │
             ▼            ▼             ▼
   ┌───────────────────────────────────────┐
   │ scoring/  weighted, capped, explained │ → AnalysisResult
   └─────────────────┬─────────────────────┘
                     ▼
   ┌───────────────────────────────────────┐
   │ report/   json | markdown | html      │
   └───────────────────────────────────────┘
```

### Core data model (`phishlens/models.py`)
```python
Severity = Literal["info", "low", "medium", "high", "critical"]

@dataclass
class Finding:
    id: str              # e.g. "AUTH_SPF_FAIL", "URL_TEXT_MISMATCH"
    title: str
    severity: Severity
    score: int           # points contributed
    evidence: str        # human-readable proof
    category: str        # "auth" | "header" | "url" | "attachment" | "intel" | "ml" | "content"
    attack_id: str | None = None   # e.g. "T1566.002"

@dataclass
class ExtractedURL:
    raw: str
    defanged: str
    domain: str
    registered_domain: str
    display_text: str | None    # anchor text if from <a>
    source: str                 # "html_href" | "text_body" | "qr_code" | "attachment"

@dataclass
class Attachment:
    filename: str
    content_type_declared: str
    content_type_detected: str
    size: int
    md5: str; sha1: str; sha256: str
    flags: list[str]            # "double_extension", "macro", "html_smuggling", "encrypted_archive" ...

@dataclass
class ReceivedHop:
    index: int
    from_host: str | None
    by_host: str | None
    ip: str | None
    timestamp: datetime | None
    delay_seconds: float | None

@dataclass
class AuthResults:
    spf: str | None    # pass/fail/softfail/neutral/none/temperror/permerror
    dkim: str | None
    dmarc: str | None
    spf_domain: str | None
    dkim_domain: str | None
    raw: list[str]

@dataclass
class ParsedEmail:
    subject, from_addr, from_display, reply_to, return_path, to, date, message_id
    headers: dict[str, list[str]]
    auth: AuthResults
    received: list[ReceivedHop]
    body_text: str
    body_html: str | None
    urls: list[ExtractedURL]
    attachments: list[Attachment]

@dataclass
class AnalysisResult:
    email: ParsedEmail
    findings: list[Finding]
    intel: dict          # per-IOC lookup results
    ml: dict | None
    score: int           # 0–100
    verdict: Literal["clean", "suspicious", "malicious"]
    analyzed_at: datetime
    tool_version: str
```

---

## 5. Repository layout

```
phishlens/
├── README.md
├── CLAUDE.md               # instructions for Claude Code
├── PLAN.md                 # this file
├── PROGRESS.md             # phase tracker, updated every session
├── HANDOFF.md              # written by Claude Code at end of each phase
├── LICENSE                 # MIT
├── pyproject.toml
├── .env.example
├── .gitignore
├── Dockerfile
├── .github/workflows/ci.yml
├── src/phishlens/
│   ├── __init__.py
│   ├── cli.py
│   ├── config.py
│   ├── models.py
│   ├── parser/
│   │   ├── __init__.py
│   │   ├── loader.py         # read .eml, handle encodings/malformed input
│   │   ├── headers.py        # from/reply-to/return-path, display names
│   │   ├── auth.py           # Authentication-Results, Received-SPF, ARC
│   │   ├── received.py       # hop chain, IPs, timestamps, delays
│   │   ├── body.py           # text/html parts, decoding
│   │   ├── urls.py           # extraction from text, href, src, forms
│   │   ├── attachments.py    # hashing, type detection, flags
│   │   └── qr.py             # optional QR extraction from images
│   ├── detectors/
│   │   ├── __init__.py       # registry: all detectors auto-run
│   │   ├── base.py           # Detector protocol
│   │   ├── auth_checks.py
│   │   ├── header_checks.py
│   │   ├── url_checks.py
│   │   ├── lookalike.py      # homoglyph, punycode, typosquat vs brand list
│   │   ├── attachment_checks.py
│   │   └── content_checks.py # urgency/credential keywords
│   ├── intel/
│   │   ├── __init__.py
│   │   ├── base.py           # IntelProvider protocol
│   │   ├── virustotal.py
│   │   ├── urlhaus.py
│   │   ├── cache.py          # sqlite TTL cache
│   │   └── ratelimit.py      # token bucket (VT free = 4 req/min)
│   ├── ml/
│   │   ├── features.py       # lexical URL features
│   │   ├── train.py
│   │   ├── predict.py
│   │   └── models/url_model.joblib   # small, committed
│   ├── scoring/
│   │   ├── engine.py
│   │   └── weights.yaml      # tunable weights, documented
│   ├── report/
│   │   ├── json_report.py
│   │   ├── markdown_report.py
│   │   ├── html_report.py
│   │   └── templates/report.html.j2
│   └── data/
│       ├── brands.txt        # brand domains for lookalike detection
│       ├── confusables.json  # homoglyph map
│       └── keywords.yaml     # phishing language
├── samples/
│   ├── README.md             # provenance + sanitization notes
│   ├── benign_newsletter.eml
│   ├── credential_harvest.eml
│   ├── invoice_attachment.eml
│   ├── quishing_qr.eml
│   └── lookalike_domain.eml
├── case-studies/
│   ├── 01-credential-harvesting.md
│   ├── 02-malicious-attachment.md
│   └── 03-qr-code-phishing.md
├── docs/
│   ├── detections.md         # every Finding ID, logic, score, ATT&CK
│   ├── scoring.md
│   ├── ml-model.md           # dataset, features, metrics, limitations
│   └── images/               # screenshots, demo GIF
└── tests/
    ├── conftest.py
    ├── fixtures/             # tiny crafted .eml files per test case
    ├── test_parser_*.py
    ├── test_detectors_*.py
    ├── test_intel_*.py       # all HTTP mocked
    ├── test_scoring.py
    ├── test_ml.py
    └── test_cli.py
```

---

## 6. Detection catalog (initial)

| ID | Logic | Sev | Pts | ATT&CK |
|---|---|---|---|---|
| AUTH_SPF_FAIL | spf = fail | high | 20 | T1566 |
| AUTH_SPF_SOFTFAIL | spf = softfail | medium | 10 | T1566 |
| AUTH_DKIM_FAIL | dkim = fail | high | 15 | T1566 |
| AUTH_DMARC_FAIL | dmarc = fail | high | 25 | T1566 |
| AUTH_MISSING | no auth results at all | medium | 10 | — |
| AUTH_DKIM_DOMAIN_MISALIGNED | DKIM d= ≠ From domain | low | 5 | — |
| HDR_REPLYTO_MISMATCH | Reply-To domain ≠ From domain | medium | 15 | T1566 |
| HDR_RETURNPATH_MISMATCH | Return-Path domain ≠ From domain | low | 5 | — |
| HDR_DISPLAYNAME_SPOOF | display name contains an email/brand different from the actual address | high | 20 | T1566 |
| HDR_FREEMAIL_BRAND | brand name in display name, sender on gmail/outlook etc. | medium | 15 | T1566 |
| RCV_TIME_ANOMALY | hop timestamps go backwards or show a large delay | low | 5 | — |
| URL_TEXT_MISMATCH | anchor text shows domain A, href goes to domain B | high | 20 | T1566.002 |
| URL_IP_HOST | URL host is a raw IP | medium | 15 | T1566.002 |
| URL_SHORTENER | bit.ly etc. | low | 5 | T1566.002 |
| URL_PUNYCODE | xn-- in host | high | 20 | T1566.002 |
| URL_LOOKALIKE | Levenshtein/homoglyph close to a brand in brands.txt | high | 25 | T1566.002 |
| URL_SUSPICIOUS_TLD | .zip .mov .top .xyz … (configurable) | low | 5 | — |
| URL_FORM_ACTION | HTML `<form>` posting to an external domain | high | 20 | T1566.002 |
| URL_QR_CODE | URL found inside an image QR code | medium | 15 | T1566.002 |
| ATT_DOUBLE_EXT | invoice.pdf.exe | critical | 35 | T1566.001 |
| ATT_EXECUTABLE | exe/scr/js/vbs/hta/lnk/iso/img… | high | 25 | T1566.001 |
| ATT_TYPE_MISMATCH | declared MIME ≠ detected magic | medium | 15 | T1566.001 |
| ATT_MACRO | Office file with VBA macros (oletools) | high | 25 | T1566.001 |
| ATT_HTML_SMUGGLING | .html/.htm attachment with JS blob / atob / data: payload | high | 25 | T1027.006 |
| ATT_ENCRYPTED_ARCHIVE | password-protected zip (password often in body) | medium | 15 | T1566.001 |
| CNT_URGENCY | urgency/threat language (keywords.yaml) | low | 5 | — |
| CNT_CREDENTIAL_REQUEST | "verify your account", "password", "login" … | medium | 10 | — |
| INTEL_VT_MALICIOUS | ≥3 VT engines flag URL/domain/hash | critical | 40 | — |
| INTEL_VT_SUSPICIOUS | 1–2 engines | medium | 15 | — |
| INTEL_URLHAUS_HIT | URL/host listed in URLhaus | critical | 40 | — |
| ML_URL_PHISHY | model probability ≥ 0.8 (0.6–0.8 = medium/10) | high | 20 | — |

**Scoring rule:** sum the points, then apply a cap of `min(100, total)`. Findings in the same category stack with diminishing returns (first full, second ×0.5, third and later ×0.25) so one noisy category can't max out the score. Verdict: `0–29 clean`, `30–59 suspicious`, `60+ malicious`, and **any critical intel hit sets the verdict to malicious**. Weights live in `weights.yaml` and are documented in `docs/scoring.md`.

---

## 7. Threat-intel integration details

- **VirusTotal API v3** (free key: 4 req/min, 500/day). Endpoints:
  `GET /api/v3/urls/{url_id}` (url_id = base64url of the URL without `=` padding), `GET /api/v3/domains/{domain}`, `GET /api/v3/files/{sha256}`. Header: `x-apikey`. Treat 404 as "unknown", not "clean".
- **URLhaus (abuse.ch)**: `POST https://urlhaus-api.abuse.ch/v1/url/` and `/v1/host/`. abuse.ch now requires a free **Auth-Key** header (get one from auth.abuse.ch). Claude Code should verify the current docs when implementing this.
- Both providers implement one `IntelProvider` protocol: `lookup_url`, `lookup_domain`, `lookup_hash` → `IntelResult(provider, ioc, verdict, malicious_count, total, permalink, raw)`.
- **Cache:** sqlite at `~/.cache/phishlens/intel.db`, TTL 24h, keyed on (provider, ioc_type, ioc).
- **Rate limiter:** token bucket per provider. Never crash on 429; back off and retry, or mark the IOC as skipped.
- **Offline mode / missing keys:** skip intel gracefully and print a note in the report. The tool must fully work with zero API keys.
- Deduplicate IOCs before lookup. Look up registered domains, not every subdomain variant.

---

## 8. ML URL classifier

- **Dataset:** a public, documented one, such as PhiUSIIL Phishing URL Dataset (UCI, 2024), or a mix of PhishTank/OpenPhish (phishing) + Tranco top sites (benign). Record the source, date and license in `docs/ml-model.md`. Don't commit huge datasets: add a `scripts/download_data.py` and commit only a small sample plus the trained model (<5 MB).
- **Features (lexical only, so no network calls):** URL length, host length, path length, number of dots, hyphens, digits, `@`, `//` in path, subdomain count, IP host, punycode, TLD (one-hot top-N), Shannon entropy of host, suspicious tokens (login, verify, secure, account, update…), query param count, `https` flag, ratio of digits to letters.
- **Model:** start with LogisticRegression as a baseline, then RandomForest or GradientBoosting. Stratified train/test split, 5-fold CV.
- **Report:** precision, recall, F1, ROC-AUC, confusion matrix image, top features. **Be honest about limitations** (dataset bias, a lexical-only model is evadable). Recruiters value that honesty.
- The model contributes a finding. It never decides the verdict alone.

---

## 9. Phases & timeline (≈2 weeks)

| Phase | Days | Goal | Done when |
|---|---|---|---|
| **0. Bootstrap** | 0.5 | Repo skeleton, pyproject, ruff/mypy/pytest, CI green, CLI `--version` works | CI passes on an empty test |
| **1. Parser** | 2 | `ParsedEmail` from any .eml: headers, auth, received chain, bodies, URLs, attachments | `phishlens parse x.eml` prints rich tables; ≥85% coverage on parser |
| **2. Heuristic detectors** | 2 | All non-intel, non-ML detectors in the catalog | Each detector has a positive and a negative test fixture |
| **3. Threat intel** | 2 | VT + URLhaus providers, cache, rate limit, offline mode | Mocked tests; one real manual run documented |
| **4. Scoring + reports** | 2 | Scoring engine, JSON/MD/HTML reports, batch folder mode | Polished HTML report screenshot in docs/images |
| **5. ML classifier** | 2 | Features, training script, metrics doc, integrated finding | `docs/ml-model.md` with real metrics |
| **6. Ship it** | 2 | Samples, 3 case studies, README, Docker, demo GIF, v1.0.0 release | Fresh clone → `pip install` → analyze works in <2 min |
| **7. Stretch (optional)** | — | Streamlit/FastAPI web UI, IMAP mailbox mode, Sigma-style rules export, LLM-assisted summary | — |

---

## 10. Definition of done (whole project)

- [ ] `pip install -e .` and `docker run` both work from a fresh clone
- [ ] Works with no API keys (offline), and works better with them
- [ ] ≥80% test coverage, CI green, ruff + mypy clean
- [ ] 5+ sanitized sample emails, 3 written case studies
- [ ] README has: badges, demo GIF, a quickstart in 3 commands, an architecture diagram, a detection table, sample output, safety notes and a roadmap
- [ ] `docs/detections.md`, `docs/scoring.md`, `docs/ml-model.md` complete
- [ ] Tagged release `v1.0.0` with a changelog

---

## 11. CV / LinkedIn line (use after v1.0)

> **PhishLens** — Python phishing-email analysis tool: parses .eml headers (SPF/DKIM/DMARC, Received chain), extracts URLs/attachments/QR codes, enriches IOCs via VirusTotal & URLhaus (cached, rate-limited), detects lookalike domains and HTML smuggling, and scores risk with explainable, MITRE ATT&CK-mapped findings plus an ML URL classifier (F1 = X.XX). Includes CI, Docker and 3 published phishing case studies.
