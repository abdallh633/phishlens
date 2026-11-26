"""Load and validate ``weights.yaml`` (pydantic) and look up the points of a finding."""

from __future__ import annotations

from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

Severity = Literal["info", "low", "medium", "high", "critical"]
_SEVERITIES = ("info", "low", "medium", "high", "critical")


class WeightsError(ValueError):
    """A custom weights file is missing, unreadable or invalid (message is user-facing)."""


class SeverityPoints(BaseModel):
    """``{default: 25, critical: 35}`` — per-severity override with a default."""

    model_config = ConfigDict(extra="forbid")
    default: int = Field(ge=0)
    low: int | None = Field(default=None, ge=0)
    medium: int | None = Field(default=None, ge=0)
    high: int | None = Field(default=None, ge=0)
    critical: int | None = Field(default=None, ge=0)

    def for_severity(self, severity: str) -> int:
        value = getattr(self, severity, None) if severity in _SEVERITIES else None
        return self.default if value is None else int(value)


class Thresholds(BaseModel):
    model_config = ConfigDict(extra="forbid")
    suspicious: int = Field(ge=1)
    malicious: int = Field(ge=1)

    @model_validator(mode="after")
    def _ordered(self) -> Thresholds:
        if self.malicious < self.suspicious:
            raise ValueError("malicious threshold must be >= suspicious threshold")
        return self


class VerdictThresholds(BaseModel):
    model_config = ConfigDict(extra="forbid")
    suspicious: int = Field(ge=1, le=100)
    malicious: int = Field(ge=1, le=100)

    @model_validator(mode="after")
    def _ordered(self) -> VerdictThresholds:
        if self.malicious <= self.suspicious:
            raise ValueError("verdict_thresholds.malicious must be > suspicious")
        return self


class IntelThresholds(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: Thresholds
    sha256: Thresholds
    domain: Thresholds
    ip: Thresholds

    def for_type(self, ioc_type: str) -> Thresholds:
        value: Thresholds = getattr(self, ioc_type)
        return value


class Weights(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = 1
    points: dict[str, int | SeverityPoints]
    verdict_thresholds: VerdictThresholds
    category_multipliers: list[float] = Field(min_length=1)
    force_malicious: list[str] = Field(default_factory=list)
    force_malicious_score_floor: int = Field(default=80, ge=0, le=100)
    intel_thresholds: IntelThresholds

    @field_validator("points")
    @classmethod
    def _non_negative(
        cls, points: dict[str, int | SeverityPoints]
    ) -> dict[str, int | SeverityPoints]:
        bad = [k for k, v in points.items() if isinstance(v, int) and v < 0]
        if bad:
            raise ValueError(f"points must be >= 0 (check {', '.join(sorted(bad))})")
        return points

    @field_validator("category_multipliers")
    @classmethod
    def _multipliers(cls, values: list[float]) -> list[float]:
        if any(v < 0 or v > 1 for v in values):
            raise ValueError("category_multipliers must be between 0 and 1")
        if any(b > a for a, b in zip(values, values[1:], strict=False)):
            raise ValueError("category_multipliers must not increase (diminishing returns)")
        return values

    @model_validator(mode="after")
    def _known_ids(self) -> Weights:
        from phishlens.detectors.findings import FINDING_DEFS

        unknown = sorted((set(self.points) | set(self.force_malicious)) - set(FINDING_DEFS))
        if unknown:
            raise ValueError(f"unknown finding IDs: {', '.join(unknown)}")
        missing = sorted(set(FINDING_DEFS) - set(self.points))
        if missing:
            raise ValueError(f"no points for: {', '.join(missing)}")
        return self

    def points_for(self, finding_id: str, severity: str) -> int:
        """Points of one finding instance. ``info`` is always 0."""
        if severity == "info":
            return 0
        value = self.points[finding_id]
        return value.for_severity(severity) if isinstance(value, SeverityPoints) else int(value)

    def multiplier(self, rank: int) -> float:
        """Multiplier for the ``rank``-th (0-based) finding in a category."""
        return self.category_multipliers[min(rank, len(self.category_multipliers) - 1)]


def parse_weights(text: str, source: str = "weights") -> Weights:
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise WeightsError(f"{source}: not valid YAML ({exc.__class__.__name__})") from None
    if not isinstance(raw, dict):
        raise WeightsError(f"{source}: expected a YAML mapping at the top level")
    try:
        return Weights.model_validate(raw)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc']) or '(root)'}: {err['msg']}"
            for err in exc.errors()[:5]
        )
        raise WeightsError(f"{source}: invalid weights file — {problems}") from None


@lru_cache(maxsize=1)
def default_weights() -> Weights:
    text = resources.files("phishlens.scoring").joinpath("weights.yaml").read_text("utf-8")
    return parse_weights(text, "bundled weights.yaml")


def load_weights(path: Path | None = None) -> Weights:
    """The bundled weights, or a custom file (raises :class:`WeightsError` with a clear message)."""
    if path is None:
        return default_weights()
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise WeightsError(f"cannot read weights file {path}: {exc.strerror or exc}") from None
    return parse_weights(text, str(path))
