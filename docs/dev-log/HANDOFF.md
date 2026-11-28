# Handoff — Phase 6: Ship it (v1.0.0)

> Branch `phase-6/ship-v1`, tag `v1.0.0` (annotated). **Nothing pushed.** The push commands
> are at the end.

## Completed
- **§0 Per-email ML control** (`src/phishlens/ml/score.py`, `predict.py`, `train.py`,
  manifest, `scripts/compute_t_strict.py`, `scripts/evaluate.py --ml-policy`): one score per
  registered domain, ESP trackers skipped, and in emails with > 5 scored domains only
  `t_strict` (0.7765, validation FPR ≤ 0.2%) raises a finding. JSON schema 1.2. Each step was
  measured, and the before/after table is in `docs/evaluation.md`. Model card section on the
  "simplified Bonferroni-style" correction.
- **New detector** `CNT_PAYMENT_REQUEST` (medium 15, T1656, EN + AR phrases) with a
  `payment_fraud` action. Needed so the BEC sample lands suspicious.
- **Samples:** `scripts/make_samples.py` → `samples/01–07` (deterministic, `--check` in CI,
  QR PNG via `qrcode`), `samples/README.md`, plus `samples/real/nazario-2024-057.eml`
  (sanitized, `scripts/sanitize_real_sample.py`, with a `--check` against the corpus).
  `tests/test_samples.py`: calibration with and without ML.
- **Case studies:** `case-studies/01-m365-credential-harvest.md`,
  `02-html-smuggling-invoice.md`, `03-real-phish-2024.md` (live VirusTotal, a gap
  analysis).
- **README** (225 lines): highlights, quickstart (pip + Docker), example table, Mermaid
  diagram, coverage, scoring, evaluation, ML, safety, configuration, case studies,
  development, roadmap, acknowledgements.
- **Docker:** `Dockerfile` (multi-stage, `python:3.12-slim`, libmagic1 + libzbar0,
  `[full,ml]`, non-root uid 10001, `/data` workdir, cache at `/data/.phishlens-cache`),
  `.dockerignore`.
- **CI:** test job (+ samples `--check`, QR deps), `security` (pip-audit, `bandit -ll`),
  `docker` (build, size, offline analyze incl. QR decoding, no-secrets checks),
  `fresh-install` (timed `.[ml]` install on Linux); `codeql.yml`; `dependabot.yml` (pip,
  actions, docker; weekly; scikit-learn minor bumps ignored because the model is
  version-pinned).
- **Hygiene:** `SECURITY.md`, `CONTRIBUTING.md`, issue templates (bug, FP/FN with
  sanitized-only confirmation), bandit fixes, the `[train]` extra (matplotlib out of `[ml]`).
- **Release:** v1.0.0 in `pyproject.toml` and `__init__.py`, CHANGELOG `[1.0.0]`,
  `docs/release-notes/v1.0.0.md`, dist built and verified,
  `docs/images/social-preview.png`, `docs/demo.tape`, screenshots regenerated from sample 01.
- **Root cleanup:** PLAN, PROGRESS, HANDOFF, NEXT_STEP and RESUME_SESSION are in
  `docs/dev-log/` (via `git mv`), with `docs/dev-log/README.md`. `CLAUDE.md` stays in the root
  with its paths updated.

## Test & quality status
- pytest: **847 passed**, coverage **98%**
- ruff check / ruff format --check / mypy src: clean
- `gen_detection_docs.py --check`, `gen_examples.py --check` (18 files),
  `make_samples.py --check`, `sanitize_real_sample.py --check`: all up to date
- bandit `-ll`: clean (1 justified `# nosec B704`, on the SVG gauge built from an int)
- pip-audit: **no known vulnerabilities**
- **Secret scan:** gitleaks 8.30.1 `gitleaks git --log-opts=--all` on the full history:
  **no leaks found**, both before Phase 6 (35 commits) and after tagging v1.0.0 (44 commits,
  all refs). The staged release diff was scanned too (`--pre-commit --staged`, clean).
  `git log --all -- .env` returns nothing: `.env` was never committed.

## Demo
```
$ phishlens analyze samples/ --offline           # verdicts (offline, with ML)
01_m365_credential_harvest     malicious  100
02_invoice_html_smuggling      malicious   86
03_quishing_mfa                malicious   78
04_internal_it_impersonation   malicious   66
05_ceo_gift_card_bec           suspicious  33   (payment request 15 + Reply-To 15 + urgency 3)
06_legit_newsletter            clean        0   (tracker skipped; example.org 0.17)
07_legit_password_reset        clean       10

$ phishlens analyze samples/real/nazario-2024-057.eml        # live VirusTotal, 2026-11-28
 MALICIOUS   96/100   Threat intel: full coverage.   force_malicious: INTEL_VT_MALICIOUS
 URL hxxps://pub-c5260e…[.]r2[.]dev/Javadev5.html  12/92 engines (last VT analysis 2024-02-15 08:44 UTC,
     ~4 h before delivery) · femsco[.]cam 4/92 · 27.100.36[.]53 0/92      (offline: suspicious 56)
```

### §0 ML follow-up (offline, heuristics + ML, at ≥ suspicious)

| Step | Recall | easy_ham FPR | hard_ham FPR | ML fires on hard_ham |
|---|---:|---:|---:|---:|
| v0.5.0 baseline | 42.4% | 1.0% | 26.8% | 15.2% |
| 1 per domain | 42.4% | 1.0% | 28.4% | 19.6% |
| 2 as briefed (+ sender org + trackers) | **38.5%** ✗ | 1.0% | 28.4% | 19.6% |
| 2 shipped (trackers only) | 42.4% | 1.0% | 28.4% | 19.6% |
| 3 as briefed (→ medium) | 38.5% | 1.0% | 22.8% | 19.6% ✗ |
| **3 shipped (only `t_strict` counts in > 5-domain mail)** | **42.4%** | **1.0%** | **22.4%** | **6.4%** ✓ |

The acceptance criteria are met: firing ≤ 8% (6.4%) and a recall drop ≤ 2 points (0).

### Final evaluation numbers (v1.0.0, offline, `docs/eval/results.json`)

| ≥ suspicious | Recall | Precision | F1 | easy_ham FPR | hard_ham FPR |
|---|---:|---:|---:|---:|---:|
| Heuristics only | 29.5% | 0.984 | 0.454 | 0.4% | 19.2% |
| Heuristics + ML | **42.4%** | 0.972 | **0.591** | 1.0% | 22.4% |

At ≥ malicious: recall 4.7%, precision 1.000, benign FPR 0%.

### Fresh-clone timings (this Windows machine, Python 3.12, real-time antivirus on)

| Path | clone + venv + install | first analyze | total |
|---|---:|---:|---:|
| `pip install .` (core, no ML) | 95 s | 3 s | **98 s** ✓ |
| `pip install ".[ml]"`, after the `[train]` split | 216 s | 31 s (cold `.pyc` + AV scan; warm 3.4 s) | 247 s ✗ |
| `pip install ".[ml]"`, before the split (with matplotlib) | 258 s | 32 s | 290 s |

The `[ml]` install puts 293 MB of numpy/scipy/scikit-learn on disk. On this machine that's
bound by disk and antivirus speed, not by PhishLens. The `fresh-install` CI job times the same
`.[ml]` path on Linux (no pip cache) and writes it to the job summary. Docker: not installed
here, so the image is built and run only in CI.

## Deviations from PLAN.md
All are in PROGRESS.md under "Decisions & deviations → Phase 6". The main ones:
- **§0 step 2:** the sender-org skip ships **off** (−4 recall points, no benefit). Trackers are
  skipped.
- **§0 step 3:** sub-`t_strict` probabilities in link-heavy mail raise **no** finding, instead
  of a medium one. The briefed version left the firing rate at 19.6%.
- Some evaluation rows are exact replays from collected per-email data. The shipped policy is
  confirmed by a full run.
- The real sample keeps the attacker's infrastructure raw inside the `.eml`, so the analysis
  and lookups can be reproduced. It's defanged in all prose, and the email is public under
  CC BY.
- New detector `CNT_PAYMENT_REQUEST` (no existing weight changed).
- matplotlib moved to a `[train]` extra.
- The work is on branch `phase-6/ship-v1` (chosen at session start), not directly on `main`.
- The fresh-clone check is under 2 min only for the core install on this machine (see above).

## Known issues / TODOs
- **For Mohamed:**
  - **Docker image size:** read it from the CI `docker` job ("Image size" step) after the
    first push. Docker isn't installed on this machine.
  - **Demo GIF:** `vhs` isn't available here. Either run `vhs docs/demo.tape` (Linux/macOS or
    WSL), or record with ScreenToGif following the tape's steps, and save it as
    `docs/images/demo.gif`. Then swap the README's top image for the GIF.
  - **Social preview:** upload `docs/images/social-preview.png` in GitHub → Settings →
    General → Social preview.
  - **README badges:** replace `OWNER` with your GitHub username. A one-liner is in the push
    commands.
  - **Private vulnerability reporting:** enable it under Settings → Code security, as
    `SECURITY.md` refers to it.
- **abuse.ch live smoke test still pending** (needs a key; mocked tests cover it).
- Keyword rules can be dodged by obfuscated wording (`passvvord`, soft hyphens), as case study
  03 shows. This is on the roadmap rather than tuned on that one email.
- For internal impersonation, the "report to the brand's abuse contact" action isn't quite
  right (case study 03).
- The ML model on abused hosting scores the platform, not the subdomain (documented).

## Push commands (run only with Mohamed's go-ahead)

`gh` isn't installed here: `winget install GitHub.cli`, then `gh auth login`.

```powershell
cd C:\Users\abdal\Documents\phishlens
git switch main
git merge --ff-only phase-6/ship-v1          # main fast-forwards to the tagged release commit
# README / release-notes badge placeholders → your GitHub username (one commit on top of the tag is fine):
#   (Get-Content README.md) -replace 'OWNER','<your-username>' | Set-Content -Encoding utf8 README.md
gh repo create phishlens --public --source . --remote origin --description "Explainable phishing email triage: header/URL/attachment/QR analysis, threat intel, ML URL model, ATT&CK-mapped findings"
git push -u origin main --tags
gh release create v1.0.0 dist/phishlens-1.0.0-py3-none-any.whl dist/phishlens-1.0.0.tar.gz --title "PhishLens v1.0.0" --notes-file docs/release-notes/v1.0.0.md
gh repo edit --add-topic phishing,email-security,threat-intelligence,soc,dfir,python,virustotal,machine-learning,mitre-attack,blue-team
gh run watch                                  # confirm CI (test, security, docker, fresh-install) and CodeQL go green
```

## Questions for the planner
- Should the sender-org ML skip come back once there's a modern, DMARC-era benign corpus to
  measure it on? On the 2002 corpus it can only cost recall.
- `CNT_PAYMENT_REQUEST` is deliberately narrow (0.2% of the phishing corpus). Should Phase 7
  add obfuscation-normalised keyword matching (`vv`→`w`, soft hyphens, homoglyphs) for all
  content rules?
- The fresh-clone "< 2 min" target: accept the core-install timing plus the Linux CI timing
  for `[ml]`, or ship a slimmer inference path (for example, exporting the model to a
  lighter format)?
