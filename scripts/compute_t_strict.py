"""Add ``t_strict`` (validation FPR <= 0.2%) to the bundled model's manifest without retraining.

    python scripts/compute_t_strict.py --data data/raw/PhiUSIIL_Phishing_URL_Dataset.csv [--write]

The validation predictions were not saved at training time, so this re-creates the exact
split (same seed, same grouping), scores the validation URLs with the *bundled* model, and
first verifies that the recomputed ``t_high`` / ``t_medium`` and split sizes equal the
manifest's. Only then is ``t_strict`` computed and (with ``--write``) stored. The model file
itself is not touched, so its SHA-256 stays valid.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

TOLERANCE = 1e-6


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)

    import numpy as np

    from phishlens.ml import train as t
    from phishlens.ml.predict import MANIFEST_NAME, bundled_dir, load_model

    loaded = load_model()
    manifest_path = bundled_dir() / MANIFEST_NAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    rows = list(t.read_labelled_csv(args.data, url_col="URL", label_col="label",
                                    phishing_value="0"))  # fmt: skip
    ds = t.build_dataset(rows)
    tr, va, te = t._splits(ds)
    split = manifest["dataset"]["split"]
    sizes = {"train": len(tr), "validation": len(va), "test": len(te)}
    y = np.asarray(ds.labels)
    x = t._matrix([ds.urls[i] for i in va], loaded.feature_names)
    probs = loaded.model.predict_proba(x)[:, 1]
    benign = probs[y[va] == 0]
    t_high = t._threshold_at_fpr(benign, t.HIGH_FPR)
    t_medium = min(t_high, t._threshold_at_fpr(benign, t.MEDIUM_FPR))
    t_strict = max(t_high, t._threshold_at_fpr(benign, t.STRICT_FPR))
    checks = {
        "split sizes": all(sizes[k] == split[k] for k in sizes),
        "unique urls": len(ds.urls) == manifest["dataset"]["unique_urls"],
        "t_high": abs(round(t_high, 6) - manifest["thresholds"]["high"]) < TOLERANCE,
        "t_medium": abs(round(t_medium, 6) - manifest["thresholds"]["medium"]) < TOLERANCE,
    }
    print(f"sizes {sizes}; t_high {t_high:.6f} t_medium {t_medium:.6f} t_strict {t_strict:.6f}")
    print(f"validation benign FPR at t_strict: {float(np.mean(benign >= t_strict)):.4%}")
    for name, ok in checks.items():
        print(f"  {'OK ' if ok else 'BAD'} {name} matches the manifest")
    if not all(checks.values()):
        print("refusing to write: the re-created split does not reproduce the manifest")
        return 1
    if args.write:
        manifest["thresholds"]["strict"] = round(t_strict, 6)
        manifest["threshold_policy"]["strict"] = (
            f"validation FPR <= {t.STRICT_FPR:.1%} (in an email with more than "
            f"{t.STRICT_MIN_DOMAINS} distinct scored domains, only this threshold raises a "
            "finding)"
        )
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {manifest_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
