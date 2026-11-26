"""Rule-based recommended actions (``actions.yaml``), ordered by priority, at most 6."""

from __future__ import annotations

from functools import lru_cache
from importlib import resources

import yaml
from pydantic import BaseModel, ConfigDict, Field

from phishlens.models import Finding, ScoreBreakdown

MAX_ACTIONS = 6


class Condition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdict: list[str] | None = None
    ids: list[str] | None = None
    prefixes: list[str] | None = None
    coverage: list[str] | None = None

    def matches(self, verdict: str, coverage: str, ids: set[str]) -> bool:
        if self.verdict is not None and verdict not in self.verdict:
            return False
        if self.coverage is not None and coverage not in self.coverage:
            return False
        if self.ids is not None and not ids & set(self.ids):
            return False
        return self.prefixes is None or any(i.startswith(tuple(self.prefixes)) for i in ids)


class Action(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    priority: int
    text: str
    when: list[Condition] = Field(min_length=1)


class ActionRules(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actions: list[Action]


@lru_cache(maxsize=1)
def default_rules() -> ActionRules:
    text = resources.files("phishlens.scoring").joinpath("actions.yaml").read_text("utf-8")
    return ActionRules.model_validate(yaml.safe_load(text))


def recommend(
    breakdown: ScoreBreakdown,
    findings: list[Finding],
    rules: ActionRules | None = None,
    limit: int = MAX_ACTIONS,
) -> list[str]:
    rules = rules or default_rules()
    ids = {f.id for f in findings if f.severity != "info"}
    chosen = [
        a
        for a in rules.actions
        if any(c.matches(breakdown.verdict, breakdown.intel_coverage, ids) for c in a.when)
    ]
    chosen.sort(key=lambda a: (a.priority, a.id))
    texts = list(dict.fromkeys(" ".join(a.text.split()) for a in chosen))
    return texts[:limit]
