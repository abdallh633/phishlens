# Development log

PhishLens was planned and built in **phases** (bootstrap → parser → detectors → threat intel
→ scoring and reports → ML → release). These files are the working record of that process,
kept on purpose because they show how decisions were made, not only the result.

| File | What it is |
|---|---|
| [PLAN.md](PLAN.md) | The master plan: scope, safety rules, architecture, detection catalogue, phases. |
| [PROGRESS.md](PROGRESS.md) | The phase tracker, session log and **every deviation from the plan, with its reason** (weight changes, dataset label checks, evaluation-driven fixes). |
| [NEXT_STEP.md](NEXT_STEP.md) | The brief for the last phase (earlier briefs are in git history). |
| [HANDOFF.md](HANDOFF.md) | The end-of-phase report: what was built, test status, demo, deviations, open questions. |
| [RESUME_SESSION.md](RESUME_SESSION.md) | How to resume work in a new coding session. |

**How it was built:** with an AI coding assistant (Claude Code), under human direction.
A planning chat wrote each phase brief (`NEXT_STEP.md`). The coding assistant implemented
only that phase, ran the quality gate (ruff, mypy, pytest with coverage, generator checks)
and wrote a handoff report. The project owner reviewed every phase and its handoff before
the next brief was written, and decided what was accepted, changed or reverted. Design
choices that matter for trust, such as shipping the honest domain-only ML model instead of
the 0.999-AUC shortcut model, came out of that review loop and are documented in
PROGRESS.md and the model card.
