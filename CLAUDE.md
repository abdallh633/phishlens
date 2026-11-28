# CLAUDE.md — Instructions for Claude Code

You are building **PhishLens**, a phishing email analysis tool. A human (Mohamed) relays your results to a planning assistant, who writes your next task. Work happens in phases.

## Files you must use
The planning files live in `docs/dev-log/` (moved there in Phase 6 so the repo root stays clean):
- `docs/dev-log/PLAN.md`: master plan (scope, architecture, detection catalog, phases). **Read it first, every session.**
- `docs/dev-log/PROGRESS.md`: phase tracker. Update checkboxes and the log as you work.
- `docs/dev-log/NEXT_STEP.md`: your current task. Do only what it asks; don't start the next phase.
- `docs/dev-log/HANDOFF.md`: **you write this at the end of every phase** (template below). Overwrite it each time; the old content is preserved in git history.
- `docs/dev-log/RESUME_SESSION.md`: how to resume in a new session.

## Working rules
1. Follow the safety rules in `docs/dev-log/PLAN.md` §2 at all times. Never fetch extracted URLs. Never execute attachments. Never commit secrets.
2. Use Python 3.11+, type hints everywhere, and dataclasses from `models.py`. Keep functions small and pure where possible.
3. Every new feature ships with tests. Use tiny hand-crafted `.eml` fixtures in `tests/fixtures/`. Mock all HTTP with `responses`, and never call real APIs in tests.
4. Run before declaring a phase done:
   ```bash
   ruff check . && ruff format --check . && mypy src && pytest --cov=phishlens
   python scripts/gen_detection_docs.py --check && python scripts/gen_examples.py --check
   python scripts/make_samples.py --check
   ```
   All must pass.
5. Use small, logical git commits with conventional messages (`feat(parser): extract received hops`, `test(detectors): ...`, `docs: ...`).
6. If something in the plan is wrong or impossible (an API changed, a library is broken), choose the most reasonable fix, then **record the deviation** in `docs/dev-log/PROGRESS.md` under "Decisions & deviations" with the reason. Don't silently change scope.
7. Optional heavy dependencies (pyzbar, oletools, dkimpy, python-magic) are extras in pyproject (`pip install phishlens[full]`), and the code must degrade gracefully when they're missing.
8. Don't over-engineer. No plugin frameworks, no async, no databases beyond the sqlite cache.

## HANDOFF.md template (write `docs/dev-log/HANDOFF.md` at the end of each phase)
```markdown
# Handoff — Phase N: <name>
## Completed
- bullet list of what was built (files/modules)
## Test & quality status
- pytest: X passed, coverage Y%
- ruff / mypy: clean | issues
## Demo
- exact command(s) run + short trimmed output
## Deviations from PLAN.md
- what & why (or "none")
## Known issues / TODOs
-
## Questions for the planner
-
```
