# RESUME_SESSION.md — Start here in a new Claude Code chat

> **Mohamed:** open a new Claude Code chat in the project root and paste the prompt below.

## Prompt to paste
```
You are continuing PhishLens, a phishing email analysis tool built in phases.
Before doing anything:
1. Read CLAUDE.md (root), then docs/dev-log/RESUME_SESSION.md, PLAN.md, PROGRESS.md,
   HANDOFF.md and NEXT_STEP.md.
2. Run the quality gate (ruff check, ruff format --check, mypy src, pytest --cov=phishlens)
   and confirm everything is green before changing code. Report any failure first.
3. Tell me in 5 bullets: current phase, what is done, what NEXT_STEP.md asks, any open
   items, and your plan. Then wait for my "go".
Follow CLAUDE.md rules. At the end of the phase write docs/dev-log/HANDOFF.md and stop.
```

---

## Project state (as of 2026-11-28)

| Phase | Status |
|---|---|
| 0 Bootstrap | ✅ |
| 1 Parser | ✅ |
| 2 Heuristic detectors | ✅ |
| 3 Threat intel | ✅ VirusTotal tested live · **abuse.ch live check pending** (needs Mohamed's key; don't block on it, don't ask for it) |
| 4 Scoring + reports | ✅ v0.4.0 |
| 5 ML URL model + evaluation | ✅ v0.5.0 |
| 6 Ship it | ✅ v1.0.0 tagged on branch `phase-6/ship-v1` · **push waits for Mohamed's go-ahead** (commands in HANDOFF.md) |
| 7 Stretch | optional, not started |

## What exists (short map)
- `src/phishlens/parser/` reads .eml: headers, auth (SPF/DKIM/DMARC/ARC), Received hops, bodies, URLs (with SafeLinks/Proofpoint unwrapping), attachments (hashes, magic bytes, archive members, macros, HTML smuggling, credential forms) and QR codes.
- `src/phishlens/detectors/` holds 37 finding IDs. The single metadata table is `findings.py`, and the reference data is in `src/phishlens/data/` (brands.yaml, esp_trackers, allowlist, never-allowlist, keywords EN+AR including BEC payment phrases, and so on).
- `src/phishlens/intel/` has the VirusTotal (GET only), URLhaus and MalwareBazaar providers, an sqlite cache with TTLs, token-bucket rate limits plus the VT daily budget, and IOC prioritization.
- `src/phishlens/scoring/` contains `weights.yaml` (the only source of points), `engine.py` (once per ID, category multipliers 1/0.5/0.25, cap 100, force-malicious floor 80, thresholds 30/60) and `actions.yaml`.
- `src/phishlens/report/` renders JSON (schema 1.2), Markdown and a self-contained HTML report (autoescape, CSP, no JS, no live IOC links), plus the terminal view.
- `src/phishlens/ml/` holds lexical features, training, and the shipped **registered-domain** HistGradientBoosting model (calibrated; t_high 0.695 / t_medium 0.512 / t_strict 0.777). One score per domain; in emails with more than 5 scored domains only t_strict counts. It loads safely (SHA-256 manifest check, `--trust-model` for custom models).
- `samples/` has 7 synthetic showcase emails (`scripts/make_samples.py`) and `samples/real/` one sanitized Nazario 2024 phish (`scripts/sanitize_real_sample.py`). `case-studies/` has 3 write-ups.
- `scripts/` contains the generators (`gen_detection_docs`, `gen_examples`, `make_samples`, `gen_screenshots`, `gen_social_preview`), `make_fixtures`, `download_data`, `download_eval`, `evaluate` (`--ml-policy`), `compute_t_strict` and `smoke_intel`.
- `docs/` has detections, scoring, intel, ml-model (model card), evaluation, examples, images, release notes and `dev-log/` (planning files).
- `Dockerfile` (non-root, `[full,ml]`), CI (tests, security, docker, fresh-install), CodeQL, Dependabot.

## Key numbers (offline, real email)
- Heuristics + ML at ≥ suspicious: recall 42.4%, precision 0.972, F1 0.591, easy_ham FPR 1.0%, hard_ham FPR 22.4%
- URL model: in-dataset ROC-AUC 0.73, real-world benign link FPR 0.67% at t_high, fires on 6.4% of hard_ham emails (was 15.2%)

## Non-negotiable rules (summary; CLAUDE.md and PLAN.md §2 are authoritative)
- Never fetch or visit extracted URLs, never execute or write attachments to disk, and never POST to VirusTotal.
- Defang everything humans read; JSON stays raw.
- **Never ask Mohamed to paste API keys into chat.** Keys live only in `.env` (gitignored), and the tests blank them and block sockets.
- Real corpora live in `data/` (gitignored, untrusted) and are never committed.
- Change weights or detectors only with tests, and log the change in PROGRESS.md. The Phase 4 calibration tests and the sample calibration tests must keep passing.
- **Never push to GitHub without Mohamed's explicit go-ahead.**

## Dev environment notes (Mohamed's machine)
- Windows; Python 3.12; Git for Windows. Smart App Control had to be turned off, because it blocked Git and compiled wheels.
- The venv lives **outside the repo** (`~/.venvs/phishlens`, because of Windows path-length limits). It has pyzbar + qrcode for the QR sample.
- gitleaks is installed via winget. Docker, `gh` and `vhs` are not installed.
- CLI output uses `errors="replace"` to survive cp1252 consoles.
- Screenshots use headless Microsoft Edge (`scripts/gen_screenshots.py`), and they're not run in CI.

## Workflow
Mohamed relays between you (Claude Code) and a planner chat. The planner writes `docs/dev-log/NEXT_STEP.md`. You do only that phase, then write `docs/dev-log/HANDOFF.md` (template in CLAUDE.md) and stop.
