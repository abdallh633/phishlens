# NEXT_STEP.md — Phase 0 (Bootstrap) + Phase 1 (Parser)

Read `CLAUDE.md` and `PLAN.md` first.

---

## Phase 0 — Bootstrap

1. `git init`, then create the folder layout from PLAN.md §5 (empty `__init__.py` files where needed; skip folders for later phases if they'd be empty, except keep `docs/` and `samples/`).
2. `pyproject.toml`:
   - name `phishlens`, version `0.1.0`, `src/` layout, Python ≥3.11
   - console script: `phishlens = phishlens.cli:app`
   - core deps: typer, rich, beautifulsoup4, tldextract, requests, pydantic-settings, jinja2, pyyaml
   - extras: `full = [python-magic, oletools, pyzbar, Pillow, dkimpy]`, `ml = [scikit-learn, pandas, joblib]`, `dev = [pytest, pytest-cov, responses, ruff, mypy, types-requests, types-PyYAML]`
   - ruff config (line length 100, rules E,F,I,B,UP,SIM), mypy config (strict-ish, `ignore_missing_imports = true`), pytest config (testpaths, `--cov` defaults optional)
   - tldextract tip: configure it to use its bundled suffix list snapshot (no network fetch) so tests run offline.
3. `.gitignore` (Python, .env, .cache, *.joblib except the committed model path, data/raw/), `.env.example` (`VT_API_KEY=`, `URLHAUS_AUTH_KEY=`), MIT `LICENSE` (holder: Mohamed), a minimal `README.md` placeholder.
4. `src/phishlens/config.py`: a pydantic-settings `Settings` (vt_api_key, urlhaus_auth_key, cache_dir, offline: bool).
5. `src/phishlens/models.py`: all dataclasses from PLAN.md §4.
6. `cli.py`: Typer app with `--version` and stub commands `parse` and `analyze`.
7. `.github/workflows/ci.yml`: on push/PR, Python 3.11 + 3.12 matrix, install `.[dev]`, run ruff, mypy, pytest.
8. Commit: `chore: bootstrap project`.

## Phase 1 — Parser

Implement `src/phishlens/parser/` and a working `phishlens parse <file.eml>` command.

### loader.py
- `load_eml(path) -> email.message.EmailMessage` using `BytesParser(policy=policy.default)`.
- Handle: missing file, non-.eml input, malformed headers, unknown charsets (fall back to `latin-1`/`errors="replace"`). Never crash on bad input; raise a clear `PhishLensParseError`.
- `parse_email(path) -> ParsedEmail` is the orchestrator that calls the modules below.

### headers.py
- Extract subject, From (display name + address separately), Reply-To, Return-Path, To, Date (parsed to a datetime), Message-ID, and an all-headers multi-dict (headers can repeat).
- Decode RFC 2047 encoded words (`=?utf-8?b?...?=`).

### auth.py
- Parse **all** `Authentication-Results` headers (and `ARC-Authentication-Results`) for `spf=`, `dkim=`, `dmarc=` results plus `smtp.mailfrom` / `header.d` / `header.from` domains.
- Fall back to the `Received-SPF` header when Authentication-Results is missing.
- Prefer the topmost Authentication-Results added by the receiving server. Document this choice in a docstring.
- Optional: `verify_dkim(raw_bytes)` using dkimpy, behind a flag, off by default.

### received.py
- Parse each `Received` header into a `ReceivedHop`: from-host, by-host, first public IPv4/IPv6 (use the `ipaddress` module; skip private/loopback but keep them in raw), and the timestamp after `;`.
- Order the hops from origin → destination (the reverse of header order), and compute the delay between hops.
- Be tolerant: many Received headers are messy. Missing fields = None.

### body.py
- Walk the MIME tree and collect `text/plain` and `text/html` (concatenate multiple parts). Decode transfer encodings and charsets safely.
- If only HTML exists, derive the text version with BeautifulSoup `get_text`.

### urls.py
- Extract from: plain text (a robust regex, including `www.` without a scheme), HTML `a[href]` (keep the anchor text as `display_text`), `img[src]`, `form[action]`, `iframe[src]`, and `meta refresh`.
- Normalize: strip trailing punctuation, unescape HTML entities, and decode common wrappers if easy (for example, Microsoft SafeLinks `url=` param, Proofpoint urldefense v3). Keep the original too.
- Fill `domain` and `registered_domain` (tldextract), and set `defanged` (`http`→`hxxp`, `.`→`[.]` in the host).
- Deduplicate on raw URL + source.
- Skip `mailto:`, `cid:`, `tel:` (but keep `data:` URIs flagged as source `data_uri`, and don't store their full payload).

### attachments.py
- For every part with a filename or `Content-Disposition: attachment`: filename, declared content-type, size, md5/sha1/sha256.
- Detected type: python-magic if installed, else a small magic-bytes table (PDF, ZIP/OOXML, OLE2, PE `MZ`, ELF, PNG, JPEG, GIF, HTML, RAR, 7z, ISO).
- Flags now (detection scoring is Phase 2, but compute the raw signals here): `double_extension`, `executable_ext`, `type_mismatch`, `encrypted_archive` (zipfile flag bit), `html_file`, `office_ooxml`, `office_ole`.
- **Never write attachments to disk or execute them.** Work in memory only.

### qr.py (optional, feature-flagged)
- If pyzbar + Pillow are installed, decode QR codes from image attachments and inline images, and return the URLs as `ExtractedURL(source="qr_code")`. If not installed, return [] and log at debug level.

### CLI: `phishlens parse <file> [--json]`
- Rich output: a summary panel (subject/from/reply-to/return-path/date), an auth table (SPF/DKIM/DMARC with colors), a Received-hops table, a URLs table (defanged, source, display text), and an attachments table (name, type, size, sha256, flags).
- `--json` dumps `ParsedEmail` as JSON (handle datetime serialization).

### Tests (tests/fixtures/ — craft these by hand, keep them tiny)
- `auth_pass.eml`, `auth_fail.eml` (spf=fail, dkim=fail, dmarc=fail), `no_auth.eml`
- `received_chain.eml` (3–4 hops, one with a private IP)
- `html_mismatch.eml` (anchor text `https://paypal.com` → href to another domain)
- `multipart_alt.eml`, `encoded_subject.eml` (RFC 2047), `bad_charset.eml`
- `attachment_double_ext.eml` (`invoice.pdf.exe` with harmless bytes starting `MZ`), `attachment_zip_encrypted.eml`
- `safelinks.eml`
- Target: **≥85% coverage on `phishlens.parser`**.

### Done when
- `phishlens parse tests/fixtures/html_mismatch.eml` shows correct tables
- All checks in CLAUDE.md rule 4 pass
- PROGRESS.md updated, **HANDOFF.md written**, work committed
- Stop there and don't start Phase 2.
