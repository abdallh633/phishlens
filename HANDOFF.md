# Handoff — Phase 0 + 1: Bootstrap & Parser

## Completed
- **Bootstrap (Phase 0)**
  - `pyproject.toml`: hatchling, Python ≥3.11, core deps, extras `full` / `ml` / `dev`, `phishlens` script,
    ruff (E,F,I,B,UP,SIM; line 100), mypy strict, pytest + coverage (branch) config.
  - `src/phishlens/models.py`: dataclasses from PLAN §4 plus `to_jsonable()` / `to_json()`.
  - `src/phishlens/config.py`: pydantic-settings `Settings` (`VT_API_KEY`, `URLHAUS_AUTH_KEY` as `SecretStr`,
    `PHISHLENS_CACHE_DIR`, `PHISHLENS_OFFLINE`), reads `.env`.
  - `.gitignore`, `.gitattributes` (LF, `*.eml` byte-exact), `.env.example`, MIT `LICENSE`, placeholder
    `README.md`, `.github/workflows/ci.yml` (3.11/3.12: ruff, ruff format --check, mypy, pytest --cov).
- **Parser (Phase 1)**: `src/phishlens/parser/`
  - `loader.py`: `load_eml`, `parse_email`, `parse_message`; size limit (50 MB), empty/non-email
    detection → `PhishLensParseError`.
  - `headers.py`: RFC 2047 decoding (never raises), surrogate/charset repair, address and date parsing.
  - `auth.py`: Authentication-Results → ARC-Authentication-Results → Received-SPF precedence (topmost
    first), DMARC `header.from`, optional dkimpy verification.
  - `received.py`: hop chain origin → destination, sending IP from the `from` clause only, non-public
    IPs skipped (kept in `raw`), per-hop delay.
  - `body.py`: text/HTML extraction with charset fallbacks, HTML → text.
  - `urls.py`: text + HTML extraction (a, area, img, form, iframe, meta refresh, data URIs), SafeLinks
    and Proofpoint v2/v3 unwrapping (original kept in `wrapped_url`), registered domain via bundled
    tldextract snapshot (no network), defanging.
  - `attachments.py`: SHA-256/MD5, magic-byte type detection (python-magic optional), flags
    `double_extension`, `executable_ext`, `type_mismatch`, `encrypted_archive`, `html_file`,
    `office_ooxml`, `office_ole`. In memory only — nothing written to disk or executed.
  - `qr.py`: optional pyzbar QR decoding of image parts → URLs with source `qr_code`.
- **CLI**: `src/phishlens/cli.py`: `phishlens parse FILE [--json]` (Rich tables, everything defanged,
  markup never interpreted), `--version`, `analyze` stub.
- **Fixtures** (`tests/fixtures/`, 13, all sanitized): auth_pass, auth_fail, no_auth, received_chain,
  html_mismatch, html_extras, multipart_alt, encoded_subject, safelinks, malformed, plus generated
  attachment_double_ext, attachment_zip_encrypted, bad_charset (`scripts/make_fixtures.py`).

## Test & quality status
- pytest: 114 passed, coverage 98% total (parser modules 93–100%; cli 100%)
- ruff check / ruff format --check / mypy --strict src: clean (ruff 0.17.6, mypy 2.4.1, Python 3.12)

## Demo
```
$ phishlens parse tests/fixtures/html_mismatch.eml
┌─ Email summary ─┐
│ Subject      Action required: your account is limited
│ From         "PayPal" <service@paypa1-account.com>
│ Reply-To     help@paypal-resolution-center.com
│ 1 hops · 2 URLs · 0 attachments
Authentication (source: authentication-results)
│ SPF   │ softfail │ paypa1-account.com │
│ DKIM  │ none     │ —                  │
│ DMARC │ fail     │ paypa1-account.com │
Received hops (origin → destination)
│ 1 │ smtp.paypa1-account.com │ mx.example.net │ 198.51.100.66 │ 2024-11-06T14:22:12+00:00 │ — │
URLs (defanged — never visited)
│ hxxps://secure-login[.]paypa1-account[.]com/verify?id=8842&s=1 │ paypa1-account.com │ html_href │ hxxps://paypal[.]com │
│ hxxps://www[.]paypal[.]com/help                                │ paypal.com         │ html_href │ Help Center          │
No attachments.
```

## Deviations from PLAN.md
- See PROGRESS.md → "Decisions & deviations". Summary: additive model fields (`ExtractedURL.wrapped_url`,
  `ReceivedHop.raw`, `AuthResults.dmarc_domain` / `source`); typed `ParsedEmail` fields; extra URL
  `source` values; text-body regex only on real `text/plain` parts; documentation IP ranges treated as
  public; explicit auth precedence; `analyze` is a stub (exit 2) until Phase 4; ruff excludes `*.md`
  (ruff ≥0.17 would otherwise reformat the code samples in PLAN.md).

## Known issues / TODOs
- Email addresses in the summary panel are not defanged (only URLs are). Addresses aren't clickable,
  but Phase 4 reports may want `service@paypa1-account[.]com` for consistency.
- DKIM signature verification (dkimpy) is wired but untested against real signed mail (marked no cover).
- QR decoding is tested with an injected fake decoder only; the pyzbar backend needs the zbar DLL.
- Dev machine notes: Windows Smart App Control blocked compiled wheels and Git until it was turned off;
  the venv lives outside the repo because of Windows path-length limits.

## Questions for the planner
- Phase 2 needs attachment *content* for ATT_MACRO (oletools) and ATT_HTML_SMUGGLING. Compute those
  flags in `parser/attachments.py` (keeps detectors pure, recommended) or add a non-serialized
  `content: bytes` field to `Attachment`?
- Should the human-readable output also defang email addresses and bare domains?
