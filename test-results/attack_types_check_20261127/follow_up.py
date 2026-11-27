"""THROWAWAY follow-up to check_types.py (2026-11-27). Training rows only, same folds.

1. Identical twins: attack rows whose 16 measurements exactly match a row of another type.
2. Per-type lines: each type gets its own lowest line at which it is right >= 80% (or 85%).
3. Response levels: name the level (1 block, 2 block + check, 3 isolate) instead of the type.
"""
import json
import time

import numpy as np
import pandas as pd
from check_types import (
    COLUMNS,
    FOLDS,
    OUT,
    RUN11,
    SEED,
    key_groups,
    log,
    type_pipeline,
)
from sklearn.model_selection import StratifiedGroupKFold

LEVEL = {"Reconnaissance": 1, "Analysis": 1, "Fuzzers": 1, "DoS": 1, "Generic": 1,
         "Exploits": 2, "Shellcode": 2, "Backdoor": 3, "Worms": 3}
LINES = np.round(np.arange(0.30, 0.9901, 0.01), 2)
MIN_NAMED = 30


def exact_key(frame):
    norm = pd.DataFrame(index=frame.index)
    for column in COLUMNS:
        values = frame[column]
        if pd.api.types.is_numeric_dtype(values):
            norm[column] = values.astype(float).round(9).fillna(-1e18)
        else:
            norm[column] = values.astype(str).str.strip()
    return pd.util.hash_pandas_object(norm, index=False).to_numpy()


def own_lines(y, proba, labels, target):
    """Each class's lowest line at which it is right >= target when named (>= MIN_NAMED rows)."""
    top, conf = proba.argmax(axis=1), proba.max(axis=1)
    lines = {}
    for index in range(len(labels)):
        for line in LINES:
            mask = (top == index) & (conf >= line)
            if mask.sum() >= MIN_NAMED and (y[mask] == index).mean() >= target:
                lines[index] = float(line)
                break
    named = np.array([conf[k] >= lines.get(top[k], 2.0) for k in range(len(y))])
    right = named & (top == y)
    by_true = {labels[i]: {"rows": int((y == i).sum()),
                           "named_right": round(float(right[y == i].mean()), 4),
                           "named_wrong": round(float((named & (top != y))[y == i].mean()), 4),
                           "unclear": round(float((~named)[y == i].mean()), 4)}
               for i in range(len(labels))}
    return {"target": target,
            "lines": {labels[i]: line for i, line in lines.items()},
            "never_named": [labels[i] for i in range(len(labels)) if i not in lines],
            "coverage": round(float(named.mean()), 4),
            "precision": round(float(right.sum() / max(named.sum(), 1)), 4),
            "by_true": by_true}


def main():
    started = time.time()
    training = pd.read_csv(RUN11 / "training.csv").replace([np.inf, -np.inf], np.nan)
    types = pd.read_csv(RUN11 / "training_categories.csv")["attack_cat"].astype(str).str.strip()
    is_attack = training["label"].astype(int) == 1
    frame = training.loc[is_attack, COLUMNS].reset_index(drop=True)
    names = types[is_attack].reset_index(drop=True)
    classes = sorted(names.unique())
    y = names.map({name: i for i, name in enumerate(classes)}).to_numpy()
    report = {}

    # 1. Identical twins with a different type.
    keys = pd.Series(exact_key(frame))
    distinct = names.groupby(keys.values).nunique()
    conflicted = keys.map(distinct).to_numpy() > 1
    majority = names.groupby(keys.values).agg(lambda s: s.value_counts().iloc[0]).sum()
    report["twins"] = {
        "rows_with_a_twin_of_another_type": round(float(conflicted.mean()), 4),
        "best_possible_accuracy": round(float(majority / len(names)), 4),
        "by_type": {name: round(float(conflicted[names.to_numpy() == name].mean()), 4)
                    for name in classes},
    }
    log("twins: " + json.dumps(report["twins"]))

    # Same out-of-fold probabilities as check_types.py's balanced setting.
    proba_path = OUT / "oof_balanced.npy"
    if proba_path.exists():
        proba = np.load(proba_path)
    else:
        proba = np.zeros((len(frame), len(classes)))
        splits = StratifiedGroupKFold(n_splits=FOLDS, shuffle=True, random_state=SEED).split(
            frame, y, key_groups(frame))
        for fold, (train_index, test_index) in enumerate(splits, start=1):
            pipeline = type_pipeline(frame, weighted=True)
            pipeline.fit(frame.iloc[train_index], y[train_index])
            proba[test_index] = pipeline.predict_proba(frame.iloc[test_index])
            log(f"fold {fold}/{FOLDS} after {time.time() - started:.0f} s")
        np.save(proba_path, proba)

    # 2. Per-type lines.
    report["per_type_lines"] = [own_lines(y, proba, classes, target) for target in (0.80, 0.85)]
    for result in report["per_type_lines"]:
        log(f"\nper-type lines at {result['target']:.0%}: named {result['coverage']:.1%}, "
            f"right {result['precision']:.1%}; lines {result['lines']}; "
            f"never named {result['never_named']}")
        for name, row in result["by_true"].items():
            log(f"  {name:15s} named right {row['named_right']:.1%}  "
                f"wrong {row['named_wrong']:.1%}  unclear {row['unclear']:.1%}")

    # 3. Response levels from summed type probabilities.
    level_names = ["1 block", "2 block+check", "3 isolate"]
    level_of = np.array([LEVEL[name] - 1 for name in classes])
    level_y = level_of[y]
    level_proba = np.zeros((len(y), 3))
    for index in range(len(classes)):
        level_proba[:, level_of[index]] += proba[:, index]
    level_top = level_proba.argmax(axis=1)
    matrix = pd.crosstab(pd.Series(level_y, name="true"), pd.Series(level_top, name="named"))
    report["levels"] = {
        "argmax_accuracy": round(float((level_top == level_y).mean()), 4),
        "true_vs_named": {level_names[i]: {level_names[j]: int(matrix.loc[i, j])
                                           for j in matrix.columns}
                          for i in matrix.index},
        "own_lines": [own_lines(level_y, level_proba, level_names, target)
                      for target in (0.80, 0.85)],
    }
    log(f"\nlevels: argmax accuracy {report['levels']['argmax_accuracy']:.1%}")
    log("true level -> named level: " + json.dumps(report["levels"]["true_vs_named"]))
    for result in report["levels"]["own_lines"]:
        log(f"level lines at {result['target']:.0%}: named {result['coverage']:.1%}, "
            f"right {result['precision']:.1%}; lines {result['lines']}; "
            f"never named {result['never_named']}")
        for name, row in result["by_true"].items():
            log(f"  {name:15s} named right {row['named_right']:.1%}  "
                f"wrong {row['named_wrong']:.1%}  unclear {row['unclear']:.1%}")

    (OUT / "follow_up.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    log(f"\ndone in {(time.time() - started) / 60:.1f} min")


if __name__ == "__main__":
    main()
