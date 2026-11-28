"""Train the URL model (``phishlens train-url-model``). Needs the ``ml`` extra.

Method (docs/ml-model.md):
- labels mapped to 1 = phishing, 0 = benign; URLs normalised and de-duplicated (URLs seen
  with both labels are dropped);
- 70 / 15 / 15 train / validation / test split, **grouped by registered domain** and
  stratified (StratifiedGroupKFold, 20 folds → 14 / 3 / 3), so no domain is in two splits;
- models: LogisticRegression baseline (scaled) and HistGradientBoosting, wrapped in
  CalibratedClassifierCV (isotonic, grouped CV folds on the training split);
- an ablation without the path-length features (``host_tokens`` feature set);
- thresholds on the validation split: ``t_high`` at FPR <= 1%, ``t_medium`` at FPR <= 5%,
  ``t_strict`` at FPR <= 0.2% (link-heavy emails);
- metrics on the held-out test split; optional cross-dataset benign check on URLs extracted
  from real legitimate mail (``--ham``); the feature set with the lower real-world benign
  FPR at ``t_high`` is shipped.
"""

from __future__ import annotations

import csv
import hashlib
import json
import tarfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from phishlens.ml.features import FEATURE_SETS, FEATURE_VERSION, feature_vector, normalize
from phishlens.parser.urls import registered_domain

SEED = 1337
MODEL_FILE = "url_model.joblib"
MANIFEST_FILE = "url_model.manifest.json"
HIGH_FPR = 0.01
MEDIUM_FPR = 0.05
STRICT_FPR = 0.002  # per-email family-wise correction for link-heavy mail (Phase 6)
STRICT_MIN_DOMAINS = 5  # more distinct scored domains than this -> t_strict for "high"
PLOTS_SKIPPED = "plots skipped: install phishlens[train] (matplotlib)"
MAX_HAM_FPR = 0.03  # above this at t_high the homepage bias is hurting (NEXT_STEP A5)
KNOWN_LEGIT = ("google.com", "wikipedia.org", "microsoft.com", "apple.com", "amazon.com",
               "github.com", "youtube.com", "linkedin.com", "bbc.co.uk", "nytimes.com")  # fmt: skip


@dataclass
class Dataset:
    urls: list[str]
    labels: list[int]  # 1 = phishing, 0 = benign
    groups: list[str]  # registered domain
    dropped_duplicates: int = 0
    dropped_conflicts: int = 0


@dataclass
class TrainConfig:
    max_iter: int = 300
    learning_rate: float = 0.1
    max_leaf_nodes: int = 31
    calibration_folds: int = 3
    importance_samples: int = 4000
    plots_dir: Path | None = None
    ham_paths: list[Path] = field(default_factory=list)


def _host_of(url: str) -> str:
    from urllib.parse import urlsplit

    try:
        return (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return ""


def read_labelled_csv(
    path: Path, *, url_col: str, label_col: str, phishing_value: str
) -> Iterator[tuple[str, int]]:
    """Rows of a CSV as (url, 1 = phishing / 0 = benign). Ignores every other column."""
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.DictReader(line for line in fh if not line.startswith("#"))
        for row in reader:
            url = (row.get(url_col) or "").strip()
            raw = (row.get(label_col) or "").strip()
            if url and raw != "":
                yield url, 1 if raw == phishing_value else 0


def label_check(rows: Iterable[tuple[str, int]]) -> dict[str, int]:
    """How the *homepages* of well-known legitimate sites are labelled (verifies the mapping).

    Only bare homepages count: deep links on google.com / github.com are often phishing pages
    hosted on those platforms (Google Sites, Docs, Pages), so they say nothing about labels.
    """
    from urllib.parse import urlsplit

    counts = {"phishing": 0, "benign": 0}
    for url, label in rows:
        norm = normalize(url)
        try:
            parts = urlsplit(norm)
        except ValueError:
            continue
        host = (parts.hostname or "").removeprefix("www.")
        if host in KNOWN_LEGIT and parts.path.strip("/") == "" and not parts.query:
            counts["phishing" if label else "benign"] += 1
    return counts


def build_dataset(rows: Iterable[tuple[str, int]]) -> Dataset:
    seen: dict[str, int] = {}
    conflicts: set[str] = set()
    total = 0
    for url, label in rows:
        total += 1
        norm = normalize(url)
        if norm in seen and seen[norm] != label:
            conflicts.add(norm)
        seen.setdefault(norm, label)
    urls = [u for u in seen if u not in conflicts]
    labels = [seen[u] for u in urls]
    groups = [registered_domain(_host_of(u)) or u for u in urls]
    return Dataset(urls, labels, groups, total - len(seen), len(conflicts))


def ham_urls(paths: Iterable[Path], limit: int | None = None) -> list[str]:
    """http(s) URLs from real legitimate mail (SpamAssassin tar.bz2 archives or .eml dirs).

    Parsed in memory with PhishLens' own parser; nothing is extracted or visited.
    """
    from phishlens.parser.loader import load_eml_bytes, parse_message

    urls: dict[str, None] = {}

    def add(data: bytes) -> None:
        try:
            email = parse_message(load_eml_bytes(data))
        except Exception:
            return
        for u in email.urls:
            if u.source not in {"html_img", "data_uri", "data_uri_href"} and u.raw.startswith(
                ("http://", "https://")
            ):
                urls.setdefault(u.raw, None)

    for path in paths:
        if path.is_dir():
            for eml in sorted(path.rglob("*")):
                if eml.is_file():
                    add(eml.read_bytes())
        else:
            with tarfile.open(path, "r:*") as tar:
                for member in tar:
                    if member.isfile():
                        fh = tar.extractfile(member)
                        if fh is not None:
                            add(fh.read())
    out = list(urls)
    return out[:limit] if limit else out


def _matrix(urls: list[str], names: tuple[str, ...]) -> Any:
    import numpy as np

    return np.asarray([feature_vector(u, names) for u in urls], dtype=np.float64)


def _threshold_at_fpr(benign_probs: Any, fpr: float) -> float:
    """Smallest threshold whose FPR on these benign probabilities is <= ``fpr``."""
    import numpy as np

    probs = np.sort(np.asarray(benign_probs))
    if len(probs) == 0:
        return 0.5
    allowed = int(np.floor(fpr * len(probs)))  # benign samples allowed at/above threshold
    cut = probs[len(probs) - allowed - 1] if allowed < len(probs) else probs[0]
    return float(min(1.0, np.nextafter(cut, 2.0)))


def _metrics(y: Any, probs: Any, t_high: float, t_medium: float) -> dict[str, float]:
    import numpy as np
    from sklearn.metrics import average_precision_score, roc_auc_score

    y = np.asarray(y)
    probs = np.asarray(probs)
    out: dict[str, float] = {
        "roc_auc": float(roc_auc_score(y, probs)),
        "pr_auc": float(average_precision_score(y, probs)),
    }
    for name, t in (("high", t_high), ("medium", t_medium)):
        pred = probs >= t
        tp = int(np.sum(pred & (y == 1)))
        fp = int(np.sum(pred & (y == 0)))
        fn = int(np.sum(~pred & (y == 1)))
        tn = int(np.sum(~pred & (y == 0)))
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        out[f"precision_{name}"] = precision
        out[f"recall_{name}"] = recall
        out[f"f1_{name}"] = (
            2 * precision * recall / (precision + recall) if precision + recall else 0.0
        )
        out[f"fpr_{name}"] = fp / (fp + tn) if fp + tn else 0.0
    return {k: round(v, 4) for k, v in out.items()}


def _splits(ds: Dataset) -> tuple[Any, Any, Any]:
    import numpy as np
    from sklearn.model_selection import StratifiedGroupKFold

    y = np.asarray(ds.labels)
    folds = np.zeros(len(y), dtype=int)
    n_splits = min(20, max(2, len(set(ds.groups)) // 2))
    sgkf = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=SEED)
    for fold, (_, idx) in enumerate(sgkf.split(np.zeros(len(y)), y, ds.groups)):
        folds[idx] = fold
    train_end = round(n_splits * 0.70)
    val_end = round(n_splits * 0.85)
    return (
        np.where(folds < train_end)[0],
        np.where((folds >= train_end) & (folds < val_end))[0],
        np.where(folds >= val_end)[0],
    )


def _fit_hgb(x: Any, y: Any, groups: list[str], cfg: TrainConfig) -> Any:
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.model_selection import StratifiedGroupKFold

    base = HistGradientBoostingClassifier(
        max_iter=cfg.max_iter,
        learning_rate=cfg.learning_rate,
        max_leaf_nodes=cfg.max_leaf_nodes,
        random_state=SEED,
    )
    cv = list(
        StratifiedGroupKFold(n_splits=cfg.calibration_folds, shuffle=True, random_state=SEED).split(
            x, y, groups
        )
    )
    model = CalibratedClassifierCV(base, method="isotonic", cv=cv, ensemble=False)
    return model.fit(x, y)


def _fit_logreg(x: Any, y: Any) -> Any:
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    return make_pipeline(
        StandardScaler(), LogisticRegression(max_iter=2000, random_state=SEED)
    ).fit(x, y)


@dataclass
class Variant:
    name: str
    feature_set: str
    model: Any
    t_high: float
    t_medium: float
    test: dict[str, float]
    ham_fpr: dict[str, float] = field(default_factory=dict)
    test_probs: Any = None
    t_strict: float = 1.0


def train(data: Path, out_dir: Path, cfg: TrainConfig, *, url_col: str = "URL",
          label_col: str = "label", phishing_value: str = "0", dataset_name: str = "PhiUSIIL",
          log: Any = print) -> dict[str, Any]:  # fmt: skip
    """Train, evaluate, pick the shipped variant, write model + manifest; returns the manifest."""
    import joblib
    import numpy as np
    import sklearn

    rows = list(read_labelled_csv(data, url_col=url_col, label_col=label_col,
                                  phishing_value=phishing_value))  # fmt: skip
    check = label_check(rows)
    log(f"label check on well-known legitimate domains: {check}")
    ds = build_dataset(rows)
    log(f"{len(ds.urls):,} unique URLs ({sum(ds.labels):,} phishing); dropped "
        f"{ds.dropped_duplicates:,} duplicates, {ds.dropped_conflicts:,} conflicting")  # fmt: skip
    y = np.asarray(ds.labels)
    tr, va, te = _splits(ds)
    groups_tr = [ds.groups[i] for i in tr]
    ham = ham_urls(cfg.ham_paths) if cfg.ham_paths else []
    if ham:
        log(f"cross-dataset benign check: {len(ham):,} URLs from real legitimate mail")

    variants: list[Variant] = []
    for name, feature_set, kind in (
        ("logreg_full", "full", "logreg"),
        ("hgb_full", "full", "hgb"),
        ("hgb_host_tokens", "host_tokens", "hgb"),
        ("hgb_host", "host", "hgb"),
        ("hgb_domain", "domain", "hgb"),
    ):
        names = FEATURE_SETS[feature_set]
        x = _matrix(ds.urls, names)
        model = (_fit_logreg(x[tr], y[tr]) if kind == "logreg"
                 else _fit_hgb(x[tr], y[tr], groups_tr, cfg))  # fmt: skip
        val_probs = model.predict_proba(x[va])[:, 1]
        t_high = _threshold_at_fpr(val_probs[y[va] == 0], HIGH_FPR)
        t_medium = min(t_high, _threshold_at_fpr(val_probs[y[va] == 0], MEDIUM_FPR))
        t_strict = max(t_high, _threshold_at_fpr(val_probs[y[va] == 0], STRICT_FPR))
        test_probs = model.predict_proba(x[te])[:, 1]
        test_metrics = _metrics(y[te], test_probs, t_high, t_medium)
        variant = Variant(
            name,
            feature_set,
            model,
            t_high,
            t_medium,
            test_metrics,
            test_probs=test_probs,
            t_strict=t_strict,
        )
        if ham:
            ham_probs = model.predict_proba(_matrix(ham, names))[:, 1]
            variant.ham_fpr = {
                "high": round(float(np.mean(ham_probs >= t_high)), 4),
                "medium": round(float(np.mean(ham_probs >= t_medium)), 4),
            }
        log(f"{name}: test {variant.test} ham FPR {variant.ham_fpr or 'n/a'}")
        variants.append(variant)

    candidates = [v for v in variants if v.name.startswith("hgb")]
    if ham:
        chosen = min(candidates, key=lambda v: (v.ham_fpr["high"] > MAX_HAM_FPR,
                                                v.ham_fpr["high"], -v.test["roc_auc"]))  # fmt: skip
    else:
        chosen = next(v for v in candidates if v.feature_set == "full")
    log(f"shipping {chosen.name} (t_high={chosen.t_high:.4f}, t_medium={chosen.t_medium:.4f})")

    out_dir.mkdir(parents=True, exist_ok=True)
    model_path = out_dir / MODEL_FILE
    joblib.dump(chosen.model, model_path, compress=3)
    model_sha = hashlib.sha256(model_path.read_bytes()).hexdigest()
    data_sha = hashlib.sha256(data.read_bytes()).hexdigest()
    manifest: dict[str, Any] = {
        "model_version": f"url-{chosen.name}-{datetime.now(UTC):%Y%m%d}",
        "model_file": MODEL_FILE,
        "model_sha256": model_sha,
        "model_size_bytes": model_path.stat().st_size,
        "feature_version": FEATURE_VERSION,
        "feature_set": chosen.feature_set,
        "feature_names": list(FEATURE_SETS[chosen.feature_set]),
        "thresholds": {
            "high": round(chosen.t_high, 6),
            "medium": round(chosen.t_medium, 6),
            "strict": round(chosen.t_strict, 6),
        },
        "threshold_policy": {
            "high": f"validation FPR <= {HIGH_FPR:.0%}",
            "medium": f"validation FPR <= {MEDIUM_FPR:.0%}",
            "strict": f"validation FPR <= {STRICT_FPR:.1%} (in an email with more than "
            f"{STRICT_MIN_DOMAINS} distinct scored domains, only this threshold "
            "raises a finding)",
        },  # fmt: skip
        "sklearn_version": sklearn.__version__,
        "dataset": {
            "name": dataset_name,
            "file": data.name,
            "sha256": data_sha,
            "label_mapping": f"{label_col}={phishing_value} -> phishing (1); else benign (0)",
            "label_check": check,
            "unique_urls": len(ds.urls),
            "phishing": int(sum(ds.labels)),
            "dropped_duplicates": ds.dropped_duplicates,
            "dropped_conflicts": ds.dropped_conflicts,
            "split": {
                "train": int(len(tr)),
                "validation": int(len(va)),
                "test": int(len(te)),
                "grouped_by": "registered domain",
            },  # fmt: skip
        },
        "trained_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "seed": SEED,
        "params": {
            "max_iter": cfg.max_iter,
            "learning_rate": cfg.learning_rate,
            "max_leaf_nodes": cfg.max_leaf_nodes,
            "calibration": "isotonic",
            "calibration_folds": cfg.calibration_folds,
        },  # fmt: skip
        "metrics": {
            v.name: {
                "feature_set": v.feature_set,
                "thresholds": {"high": round(v.t_high, 6), "medium": round(v.t_medium, 6)},
                "test": v.test,
                "ham_fpr": v.ham_fpr,
            }
            for v in variants
        },  # fmt: skip
        "cross_dataset": {"ham_urls": len(ham), "max_fpr_at_high": MAX_HAM_FPR},
    }
    (out_dir / MANIFEST_FILE).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    if cfg.plots_dir is not None:
        save_plots(cfg.plots_dir, variants, chosen, y[te], _matrix([ds.urls[i] for i in te],
                   FEATURE_SETS[chosen.feature_set]), cfg)  # fmt: skip
    return manifest


def save_plots(plots_dir: Path, variants: list[Variant], chosen: Variant, y_test: Any,
               x_test: Any, cfg: TrainConfig) -> None:  # fmt: skip
    """Confusion matrix, ROC, PR and permutation importance PNGs (matplotlib, Agg)."""
    try:
        import matplotlib
    except ImportError:
        print(PLOTS_SKIPPED)
        return

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np
    from sklearn.inspection import permutation_importance
    from sklearn.metrics import ConfusionMatrixDisplay, PrecisionRecallDisplay, RocCurveDisplay

    plots_dir.mkdir(parents=True, exist_ok=True)
    pred = chosen.test_probs >= chosen.t_high
    fig, ax = plt.subplots(figsize=(4.5, 4))
    ConfusionMatrixDisplay.from_predictions(y_test, pred, display_labels=["benign", "phishing"],
                                            ax=ax, colorbar=False, cmap="Blues")  # fmt: skip
    ax.set_title(f"{chosen.name} @ t_high={chosen.t_high:.3f} (test)")
    fig.tight_layout()
    fig.savefig(plots_dir / "confusion_matrix.png", dpi=120)
    plt.close(fig)

    for kind, display in (("roc", RocCurveDisplay), ("pr", PrecisionRecallDisplay)):
        fig, ax = plt.subplots(figsize=(5, 4.2))
        for v in variants:
            display.from_predictions(y_test, v.test_probs, name=v.name, ax=ax)
        ax.set_title(f"{'ROC' if kind == 'roc' else 'Precision-recall'} curve (held-out test)")
        fig.tight_layout()
        fig.savefig(plots_dir / f"{kind}_curve.png", dpi=120)
        plt.close(fig)

    rng = np.random.default_rng(SEED)
    idx = rng.choice(len(y_test), size=min(cfg.importance_samples, len(y_test)), replace=False)
    result = permutation_importance(chosen.model, x_test[idx], y_test[idx], scoring="roc_auc",
                                    n_repeats=3, random_state=SEED)  # fmt: skip
    names = FEATURE_SETS[chosen.feature_set]
    order = np.argsort(result.importances_mean)[::-1][:15]
    fig, ax = plt.subplots(figsize=(6, 5))
    ax.barh([names[i] for i in order][::-1], result.importances_mean[order][::-1], color="#1570ef")
    ax.set_xlabel("ROC-AUC drop when permuted")
    ax.set_title(f"Top features ({chosen.name}, permutation importance)")
    fig.tight_layout()
    fig.savefig(plots_dir / "feature_importance.png", dpi=120)
    plt.close(fig)
