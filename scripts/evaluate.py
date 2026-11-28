"""Email-level evaluation on real corpora, fully offline (docs/evaluation.md).

    python scripts/evaluate.py --phish data/eval/nazario/phishing-2024.mbox \\
        --benign data/eval/spamassassin/20030228_easy_ham.tar.bz2 \\
        --stress data/eval/spamassassin/20030228_hard_ham.tar.bz2 \\
        [--limit 500] [--out docs/eval/results.json] [--ml-policy full]

``--ml-policy`` measures the Phase 6 per-email ML steps one at a time: ``urls`` (v0.5.0: every
URL is a test), ``domains`` (step 1: one test per registered domain), ``skip-sender`` (step 2 as
briefed: + skip ESP trackers and the DMARC-passing sender's own org), ``skip-trackers`` (step 2
as shipped: trackers only), ``full`` (step 3: + only ``t_strict`` counts in link-heavy mail;
the shipped default), ``full-sender`` (step 3 with the sender-org skip).

Corpora are real, UNTRUSTED email (the phishing set contains live malicious links). They are
read in memory only (mbox via ``mailbox``, SpamAssassin ``.tar.bz2`` via ``tarfile``): nothing
is extracted, no link is ever visited and no attachment is opened. No threat intel is used, so
the comparison is fair and costs no API quota. Only aggregate numbers are written out.
"""

from __future__ import annotations

import argparse
import json
import mailbox
import random
import sys
import tarfile
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

SEED = 1337
POLICIES = {  # MlPolicy(per_domain, skip_trackers, skip_sender_org, strict_for_link_heavy)
    "urls": (False, False, False, False),
    "domains": (True, False, False, False),
    "skip-sender": (True, True, True, False),
    "skip-trackers": (True, True, False, False),
    "full": (True, True, False, True),
    "full-sender": (True, True, True, True),
}
RANK = {"clean": 0, "suspicious": 1, "malicious": 2}


def iter_messages(path: Path) -> Iterator[bytes]:
    """Raw message bytes from an mbox file, a tar(.bz2) archive or a folder of files."""
    if path.is_dir():
        for f in sorted(path.rglob("*")):
            if f.is_file() and f.name != "cmds":
                yield f.read_bytes()
    elif tarfile.is_tarfile(path):
        with tarfile.open(path, "r:*") as tar:
            for member in tar:
                if member.isfile() and not member.name.endswith("cmds"):
                    fh = tar.extractfile(member)
                    if fh is not None:
                        yield fh.read()
    else:
        box = mailbox.mbox(str(path), create=False)
        for key in box.iterkeys():
            yield box.get_bytes(key)


def sample(paths: list[Path], limit: int) -> list[bytes]:
    messages = [m for p in paths for m in iter_messages(p)]
    if len(messages) > limit:
        messages = random.Random(SEED).sample(messages, limit)
    return messages


def run(messages: list[bytes], model: Any) -> dict[str, Any]:
    from phishlens.analysis import analyze_email
    from phishlens.parser.loader import load_eml_bytes, parse_message

    verdicts: Counter[str] = Counter()
    fired: Counter[str] = Counter()
    scores: list[int] = []
    for raw in messages:
        try:
            email = parse_message(load_eml_bytes(raw))
            result = analyze_email(email, ml=model)
        except Exception:
            verdicts["error"] += 1
            continue
        verdicts[result.verdict] += 1
        scores.append(result.score)
        for finding_id in {f.id for f in result.findings if f.severity != "info"}:
            fired[finding_id] += 1
    analyzed = len(scores)
    return {
        "messages": len(messages),
        "analyzed": analyzed,
        "verdicts": dict(verdicts),
        "mean_score": round(sum(scores) / analyzed, 1) if analyzed else 0.0,
        "firing_rate": {k: round(v / analyzed, 4) for k, v in fired.most_common()}
        if analyzed
        else {},
    }


def metrics(phish: dict[str, Any], benign: dict[str, Any], level: str) -> dict[str, float]:
    """Precision / recall / F1 / FPR treating verdict >= level as 'flagged'."""

    def flagged(d: dict[str, Any]) -> int:
        return sum(n for v, n in d["verdicts"].items() if v in RANK and RANK[v] >= RANK[level])

    tp, fp = flagged(phish), flagged(benign)
    fn, tn = phish["analyzed"] - tp, benign["analyzed"] - fp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(precision, 4),
            "recall": round(recall, 4), "f1": round(f1, 4),
            "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0}  # fmt: skip


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--phish", type=Path, nargs="+", required=True)
    parser.add_argument("--benign", type=Path, nargs="+", required=True)
    parser.add_argument(
        "--stress",
        type=Path,
        nargs="*",
        default=[],
        help="extra benign set reported separately (e.g. hard_ham)",
    )
    parser.add_argument("--limit", type=int, default=500)
    parser.add_argument(
        "--offline",
        action="store_true",
        default=True,
        help="always on: evaluation never uses threat intel",
    )
    parser.add_argument("--out", type=Path, default=Path("docs/eval/results.json"))
    parser.add_argument("--ml-policy", choices=sorted(POLICIES), default="full")
    parser.add_argument("--only-ml", action="store_true", help="skip the without-ML run")
    args = parser.parse_args(argv)  # fmt: skip

    from phishlens.ml import score as ml_score
    from phishlens.ml.predict import try_load_model

    ml_score.POLICY = ml_score.MlPolicy(*POLICIES[args.ml_policy])

    model, note = try_load_model()
    if model is None:
        print(f"warning: {note}; results 'with ML' will equal 'without ML'")
    sets = {"phish": sample(args.phish, args.limit), "benign": sample(args.benign, args.limit)}
    if args.stress:
        sets["stress"] = sample(args.stress, args.limit)
    results: dict[str, Any] = {
        "limit": args.limit,
        "seed": SEED,
        "model_version": model.version if model else None,
        "ml_policy": args.ml_policy,
        "runs": {},
    }
    plan = [("without_ml", None), ("with_ml", model)]
    for label, use_model in plan[1:] if args.only_ml else plan:
        runs = {name: run(msgs, use_model) for name, msgs in sets.items()}
        results["runs"][label] = {
            "sets": runs,
            "at_suspicious": metrics(runs["phish"], runs["benign"], "suspicious"),
            "at_malicious": metrics(runs["phish"], runs["benign"], "malicious"),
        }
        if "stress" in runs:
            results["runs"][label]["stress_at_suspicious"] = metrics(runs["phish"], runs["stress"],
                                                                     "suspicious")  # fmt: skip
        print(label, json.dumps(results["runs"][label]["at_suspicious"]),
              json.dumps(results["runs"][label]["at_malicious"]))  # fmt: skip
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
