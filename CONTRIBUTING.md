# Contributing

Thanks for helping. Issues and pull requests are welcome. Please read
[SECURITY.md](SECURITY.md) first if your change touches URL handling, attachments, reports or
model loading.

## Setup

```bash
git clone <your fork> && cd phishlens
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev,ml]"                       # add [full] for QR / libmagic / macros
```

## Quality gate (CI runs exactly this)

```bash
ruff check . && ruff format --check . && mypy src && pytest --cov=phishlens
python scripts/gen_detection_docs.py --check
python scripts/gen_examples.py --check
python scripts/make_samples.py --check
```

Tests never touch the network: sockets are blocked and API keys are blanked. Mock HTTP with
`responses`. Never commit real emails, API keys or the `data/` folder.

## Adding a detector

1. **Metadata:** add a `FindingDef` to `src/phishlens/detectors/findings.py` (ID, title,
   severity, category, ATT&CK ID, logic, false-positive note, example evidence).
2. **Points:** add the ID to `src/phishlens/scoring/weights.yaml`. It's the only source of
   points, and a test fails if an ID has no weight or a weight has no ID.
3. **Logic:** implement it in the matching module under `src/phishlens/detectors/`. Keep it
   pure, and defang any attacker-controlled value you put in the evidence.
4. **Tests:** add a positive and a negative test, with a tiny `.eml` in `tests/fixtures/` if
   needed. The calibration tests (`tests/test_scoring.py`, `tests/test_samples.py`) must
   keep passing. If one fails, tune the weights, not the test, and say why in the PR.
5. **Docs:** run `python scripts/gen_detection_docs.py` (and `gen_examples.py` if the example
   reports change).
6. If it affects real-world numbers, re-run `scripts/evaluate.py` (see `docs/evaluation.md`)
   and include the before/after table in the PR.

## Commits

Use small commits with conventional messages: `feat(detectors): ...`, `fix(parser): ...`,
`docs: ...`, `test: ...`.
