"""Safe loading and scoring of the URL model.

SECURITY — joblib / pickle files run code when they are loaded, so a model file is code:
- Only the bundled model is loaded by default, and only after its SHA-256 matches the
  manifest. On a mismatch PhishLens refuses to load it (ML is skipped with a note).
- A custom model needs ``--model PATH --trust-model``; the output then carries a warning.
  Its manifest (next to it) is still hash-checked.
- If the manifest's scikit-learn version differs from the installed one at major.minor
  level, ML is skipped rather than risking silent prediction drift.
- Without scikit-learn installed, ML is skipped with "ML skipped: install phishlens[ml]".
Nothing here ever fetches a URL: features are computed from the string only.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from phishlens.ml.features import FEATURE_NAMES, FEATURE_VERSION, feature_vector

log = logging.getLogger(__name__)

MANIFEST_NAME = "url_model.manifest.json"
NOT_INSTALLED = "ML skipped: install phishlens[ml]"
UNTRUSTED_WARNING = "WARNING: using a custom ML model (--trust-model): it can run arbitrary code"


class ModelUnavailable(Exception):
    """ML cannot run; the message is a user-facing note."""


@dataclass
class UrlScore:
    url: str
    prob: float
    band: str  # "high" | "medium" | "low"


@dataclass
class LoadedModel:
    model: Any
    manifest: dict[str, Any]
    feature_names: tuple[str, ...]
    t_high: float
    t_medium: float
    notes: list[str] = field(default_factory=list)
    t_strict: float = 1.0  # link-heavy emails (Phase 6); older manifests: = t_high

    @property
    def version(self) -> str:
        return str(self.manifest.get("model_version", "unknown"))

    def band(self, prob: float) -> str:
        if prob >= self.t_high:
            return "high"
        if prob >= self.t_medium:
            return "medium"
        return "low"

    def score(self, urls: list[str]) -> list[UrlScore]:
        if not urls:
            return []
        import numpy as np

        x = np.asarray([feature_vector(u, self.feature_names) for u in urls], dtype=np.float64)
        probs = self.model.predict_proba(x)[:, 1]
        return [
            UrlScore(u, round(float(p), 4), self.band(float(p)))
            for u, p in zip(urls, probs, strict=True)
        ]


def bundled_dir() -> Path:
    return Path(str(resources.files("phishlens.ml").joinpath("models")))


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _major_minor(version: str) -> tuple[str, ...]:
    return tuple(version.split(".")[:2])


def _sklearn_version() -> str:
    try:
        import sklearn
    except ImportError:
        raise ModelUnavailable(NOT_INSTALLED) from None
    return str(sklearn.__version__)


def load_model(path: Path | None = None, *, trust: bool = False) -> LoadedModel:
    """Load the bundled (or an explicitly trusted custom) model, or raise ModelUnavailable."""
    if path is not None and not trust:
        raise ModelUnavailable(
            "ML skipped: a custom --model needs --trust-model (model files can run code)"
        )
    installed = _sklearn_version()
    model_path = path if path is not None else bundled_dir() / "url_model.joblib"
    manifest_path = model_path.with_name(MANIFEST_NAME)
    if not model_path.is_file() or not manifest_path.is_file():
        raise ModelUnavailable(f"ML skipped: model or manifest not found ({model_path.name})")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ModelUnavailable("ML skipped: unreadable model manifest") from None
    if sha256_file(model_path) != manifest.get("model_sha256"):
        raise ModelUnavailable(
            "ML skipped: model file hash does not match its manifest (refusing to load it)"
        )
    trained = str(manifest.get("sklearn_version", ""))
    if _major_minor(trained) != _major_minor(installed):
        raise ModelUnavailable(
            f"ML skipped: model trained with scikit-learn {trained}, installed {installed}"
        )
    names = tuple(manifest.get("feature_names", []))
    if manifest.get("feature_version") != FEATURE_VERSION or not set(names) <= set(FEATURE_NAMES):
        raise ModelUnavailable("ML skipped: model features do not match this PhishLens version")

    import joblib

    model = joblib.load(model_path)  # safe only because the hash was verified above
    thresholds = manifest.get("thresholds", {})
    loaded = LoadedModel(
        model=model,
        manifest=manifest,
        feature_names=names,
        t_high=float(thresholds["high"]),
        t_medium=float(thresholds["medium"]),
        t_strict=max(
            float(thresholds["high"]), float(thresholds.get("strict", thresholds["high"]))
        ),
    )
    if path is not None:
        loaded.notes.append(UNTRUSTED_WARNING)
    return loaded


def try_load_model(
    path: Path | None = None, *, trust: bool = False
) -> tuple[LoadedModel | None, str | None]:
    """``(model, None)`` or ``(None, note)`` — never raises for an unavailable model."""
    try:
        return load_model(path, trust=trust), None
    except ModelUnavailable as exc:
        log.info("%s", exc)
        return None, str(exc)
