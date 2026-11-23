# NEXT_STEP.md — Phase 2: Heuristic Detectors

Read `CLAUDE.md`, `PLAN.md` §6 (detection catalog) and `PROGRESS.md` first.

Phase 0 + 1 review: excellent work. 114 tests at 98% coverage, and the deviations are all reasonable
and accepted. Keep going this way.

## Answers to your questions

**Q1: Where do attachment content checks live?** In the parser. `Attachment` must never hold raw
bytes. Compute everything in `parser/attachments.py` while the bytes are in memory, then drop them.

- Keep `Attachment.flags: list[str]` for boolean signals.
- Add `Attachment.details: dict[str, str | int | list[str]]` for evidence the detectors need, such
  as macro module names, matched smuggling indicators, or the archive's inner filenames. Keep the
  values short and never store payloads. Record this as a deviation.
- Detectors stay pure: they read `ParsedEmail` and return `list[Finding]`, with no I/O.

**Q2: Defang email addresses and domains?** Yes, in all human-readable output (the CLI now, the
Markdown/HTML reports in Phase 4).

- Create `src/phishlens/utils/defang.py` with `defang_url`, `defang_domain` and `defang_email`
  (`service@paypa1-account[.]com`). Move the existing URL defang logic there so it lives in one place.
- Apply it to the `parse` summary panel (From / Reply-To / Return-Path), the auth-table domains, and
  Received hosts.
- JSON keeps raw values. Where you've added a `defanged` field already, keep it; don't add new
  defanged duplicates to JSON.
- Finding `evidence` strings must always use defanged forms.

## Phase 2 tasks

### 1. Detector framework (`src/phishlens/detectors/`)
- `base.py`: a `Detector` Protocol with `id_prefix: str` and
  `def run(self, email: ParsedEmail, ctx: DetectorContext) -> list[Finding]`.
- `DetectorContext` is a dataclass holding the loaded reference data (brands, freemail, shorteners,
  suspicious TLDs, keywords, confusables). Load it once and pass it in, so tests can inject small
  custom context objects.
- `__init__.py`: an explicit registry list `ALL_DETECTORS` (no auto-discovery magic) plus
  `run_all(email, ctx) -> list[Finding]`. One detector raising must not kill the run: catch the
  exception, log it, and emit an `info` finding `DETECTOR_ERROR` with 0 points.
- `findings.py` (or a shared constant module): a single table of Finding definitions (id → title,
  severity, default points, category, attack_id) so detectors don't hard-code scores. Phase 4 will
  move the points into `weights.yaml`. For now, keep the PLAN §6 values here.
- Multiple findings with the same ID are allowed, one per offending IOC, such as two mismatched
  URLs. Note in `docs/detections.md` that Phase 4 scoring counts each ID once at full points; the
  extra instances are evidence only.

### 2. Reference data (`src/phishlens/data/`)
- Deviation: replace `brands.txt` with `brands.yaml`, mapping each brand to its display-name
  keywords and its legitimate registered domains. Lookalike detection and display-name spoofing
  both need this.
  ```yaml
  paypal:
    names: [paypal]
    domains: [paypal.com, paypal.me, paypalobjects.com]
  microsoft:
    names: [microsoft, office 365, outlook, onedrive, sharepoint]
    domains: [microsoft.com, office.com, outlook.com, live.com, microsoftonline.com, sharepoint.com, onedrive.com]
  ```
  Include about 40 commonly phished brands: banks, Microsoft, Google, Apple, Amazon, PayPal,
  Netflix, DHL, FedEx, UPS, LinkedIn, Meta/Facebook/Instagram, WhatsApp, DocuSign, Dropbox, Adobe,
  Coinbase, Binance and similar. Add a couple of Egypt/MENA ones (for example, CIB and Aramex) for
  regional relevance.
- `freemail.txt`: gmail.com, outlook.com, hotmail.com, yahoo.com, icloud.com, proton.me,
  protonmail.com, aol.com, gmx.com, mail.ru, yandex.com, and so on.
- `shorteners.txt`: bit.ly, tinyurl.com, t.co, goo.gl, ow.ly, is.gd, cutt.ly, rebrand.ly, s.id,
  t.ly, and so on.
- `suspicious_tlds.txt`: zip, mov, top, xyz, click, link, cfd, sbs, rest, quest, buzz, gq, tk, ml,
  cf, ga, and so on. Add a comment that the list is heuristic and tunable.
- `keywords.yaml`: two groups, `urgency` and `credential`, as lowercase phrases in English plus a
  few Arabic ones (`تحديث الحساب`, `تم تعليق حسابك`, `كلمة المرور`).
- `confusables.json`: map common homoglyphs to their ASCII skeletons (Cyrillic а/е/о/р/с/х/і, Greek
  ο/ν, digit lookalikes 0→o, 1→l, plus the `rn`→`m` and `vv`→`w` sequences).
- Load everything with `importlib.resources` so it works when the package is installed.

### 3. Shared helper (`detectors/_domains.py`)
- `same_org(a, b) -> bool` compares registered domains (via tldextract), so `mail.paypal.com` and
  `paypal.com` count as aligned.
- `skeleton(label) -> str`: lowercase it, apply the confusables map, then decode punycode to Unicode
  before skeletonizing.
- `brand_for_domain(domain, ctx) -> str | None` returns the brand if the domain is one of its
  legitimate domains.

### 4. Detectors (one module each, as in PLAN §5)
Implement every PLAN §6 ID except `INTEL_*` and `ML_*`. Details where the plan was vague:

**auth_checks.py**
- SPF/DKIM/DMARC fail and softfail map directly to the catalog IDs.
- `AUTH_MISSING` fires only when all three results are None or `none`.
- `AUTH_DKIM_DOMAIN_MISALIGNED` fires when DKIM passed but `not same_org(dkim_domain, from_domain)`.

**header_checks.py**
- `HDR_REPLYTO_MISMATCH` / `HDR_RETURNPATH_MISMATCH` use `same_org`. Skip them when the field is
  absent. Note: many legitimate mailing services (for example, bounces to `sendgrid.net`) trigger
  the Return-Path check, which is why it's `low`.
- `HDR_DISPLAYNAME_SPOOF` fires in either of two cases:
  - (a) the display name contains an email address or domain whose org ≠ the From org, or
  - (b) the display name matches a brand's `names` but the From domain isn't one of that brand's
    `domains`.
- `HDR_FREEMAIL_BRAND` fires when a brand name is in the display name and the From domain is in
  freemail. When both this and DISPLAYNAME_SPOOF fire, emit both.

**received.py checks** (put them in header_checks.py or a new `received_checks.py`)
- `RCV_TIME_ANOMALY` fires on a negative delay worse than −300 s (allowing for clock skew) or any
  hop delay > 24 h.

**url_checks.py**
- `URL_TEXT_MISMATCH`: only when the `display_text` looks like a URL or domain (regex check plus
  tldextract finding a valid suffix) and `not same_org(display_domain, href_domain)`. "Click here"
  never triggers it. Compare against the unwrapped target (where the victim really ends up), not
  the SafeLinks/Proofpoint wrapper, and mention the wrapper in the evidence.
- `URL_IP_HOST`, `URL_SHORTENER`, `URL_PUNYCODE` (`xn--` in any label), and `URL_SUSPICIOUS_TLD`
  are as described in the catalog.
- `URL_FORM_ACTION`: source `form_action`, where the target is absolute and points to an org
  different from the From domain.
- `URL_QR_CODE`: any URL with source `qr_code` (info level if its org = the From org, else medium).
- Skip `data_uri` and `img_src` URLs for every check except a new `URL_DATA_URI_HTML` finding
  (medium, 10, T1027.006), which fires when a `data:text/html` URI appears in an href.

**lookalike.py → `URL_LOOKALIKE`.** Apply it to every URL domain, and also to the From and Reply-To
domains.
- If the registered domain is a legitimate brand domain, it's not a lookalike. Stop.
- Compare `skeleton(registered label)` against each brand domain's skeleton label. Fire on
  Damerau-Levenshtein distance 1–2 (write a small DL function and don't add a dependency), skipping
  labels shorter than 5 characters to avoid false positives.
- Also fire when a brand name appears as a token inside the domain's labels (for example,
  `paypal-resolution-center.com` or `secure-paypal.login-verify.xyz`), split on `-` and `.`.
- The evidence must name the brand and the method:
  `"paypa1-account.com resembles paypal.com (edit distance 1 after homoglyph normalization)"`.

**attachment_checks.py** maps parser flags to findings:
- `ATT_DOUBLE_EXT` (critical) supersedes `ATT_EXECUTABLE` for the same file, so don't emit both.
- `ATT_EXECUTABLE`: exe, scr, com, pif, bat, cmd, ps1, vbs, vbe, js, jse, wsf, hta, lnk, iso, img,
  vhd, vhdx, msi, jar, cpl, dll, one (OneNote). Also check the inner filenames of a plain
  (unencrypted) zip: list the names via `zipfile` in memory without extracting, store them in
  `details["archive_members"]`, and fire with the evidence "inside archive".
- `ATT_TYPE_MISMATCH`, `ATT_ENCRYPTED_ARCHIVE`: add to the evidence if the body text mentions a
  password (`password`, `pwd`, `كلمة المرور`).
- `ATT_MACRO` is computed in the parser:
  - if oletools is installed, use `VBA_Parser(filename, data=bytes)`, store the module count, and
    store any auto-exec and suspicious keywords from `analyze_macros()`;
  - fallback without oletools: if an OOXML zip contains `vbaProject.bin`, set the flag with
    `details["macro_source"]="ooxml_member"`.
  - Escalate the severity to critical when auto-exec keywords exist (AutoOpen, Document_Open,
    Workbook_Open).
- `ATT_HTML_SMUGGLING` is computed in the parser for HTML attachments. It requires ≥2 indicators
  from: `atob(`, `new Blob(`, `createObjectURL`, `msSaveOrOpenBlob`, an `<a download`, `.click()`
  called on a created element, `window.location` assigned to a blob, or a base64 run > 2000 chars.
  List the matched indicators in `details`.
- New: `ATT_HTML_CREDENTIAL_FORM` (high, 20, T1566.001) fires for an HTML attachment containing a
  `<form>` with a password input. This "local phishing page as attachment" is very common.

**content_checks.py**
- Match on `body_text` + subject, lowercased.
- Emit `CNT_URGENCY` / `CNT_CREDENTIAL_REQUEST` once each, with up to 3 matched phrases in the
  evidence.

### 5. CLI
- `phishlens analyze FILE` now parses, runs all detectors and prints a Rich findings table
  (severity in color, ID, title, defanged evidence, ATT&CK ID), sorted by severity. Below it, print
  the line `Score: available in Phase 4`.
- Add `--json` (dump findings plus the parsed email). Exit code 0.

### 6. Fixtures & tests
- Every finding ID gets one positive and one negative test. Use a parametrized table where it fits.
- New fixtures (sanitized, tiny): `benign_newsletter.eml` (a realistic legitimate marketing email
  with SPF, DKIM and DMARC passing, a sendgrid-style Return-Path, and tracking links),
  `lookalike_from.eml` (Cyrillic `раураl.com` in From), `freemail_brand.eml`, `qr_only.eml` (if
  feasible with the fake decoder), `html_smuggling.eml` (an inert script that only mimics the
  patterns, never real payload code), `html_login_attachment.eml`, `docm_macro.eml` (an OOXML zip
  with a dummy `vbaProject.bin` member is enough for the fallback path), `zip_with_exe.eml`,
  `encrypted_zip_password_in_body.eml`.
- False-positive guard test: `benign_newsletter.eml` and `auth_pass.eml` must produce no findings
  of medium severity or higher. This test matters most.
- Phishing guard test: `html_mismatch.eml` must produce at least AUTH_DMARC_FAIL,
  HDR_REPLYTO_MISMATCH, HDR_DISPLAYNAME_SPOOF, URL_TEXT_MISMATCH and URL_LOOKALIKE.
- Keep coverage ≥ 85% on `phishlens.detectors` and ≥ 90% overall.

### 7. Docs
Create `docs/detections.md`. For every finding ID, list the logic, severity, points, ATT&CK ID, a
false-positive note and an example evidence string. Generate the table part from the findings
definition table with a small script (`scripts/gen_detection_docs.py`) so the docs never drift, and
add a CI check that the generated file is up to date.

## Done when
- `phishlens analyze tests/fixtures/html_mismatch.eml` shows a clear, sorted findings table
- The FP guard and phishing guard tests pass
- All checks in CLAUDE.md rule 4 pass
- `docs/detections.md` is generated and committed
- PROGRESS.md is updated (Phase 2 checked, deviations recorded: `Attachment.details`, `brands.yaml`,
  the new finding IDs `URL_DATA_URI_HTML` and `ATT_HTML_CREDENTIAL_FORM`, and the defang utility),
  HANDOFF.md is written, and the work is committed
- Stop there and don't start Phase 3 (intel).
