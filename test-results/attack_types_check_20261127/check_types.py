"""THROWAWAY feasibility check, 2026-11-27 (attack types for a possible AlgoGuard 0.7).

Question: can the 16 flow features name UNSW-NB15's nine attack types well enough?

Data: the attack rows of research/dataset/processed/run11/training.csv (the attack rows run 13
trained on), with their types from training_categories.csv. Never reads final_test.csv, the
hold-out or any recording. Out-of-fold only: 5-fold StratifiedGroupKFold (groups = run 13's
13-feature key, strata = attack type, seed 13). The model is run 13's own Gradient Boosting member
(services/model_registry.py), with and without its balanced class weighting.

Rules being probed (from the design discussion):
- a single "unclear" line chosen so that named types are right at least 85% of the time;
- a type that is right less than 80% of the time when named is never named;
- at least half of the attacks must get a named type.

Not evidence for any model; the real protocol and the one-time test come later.
"""
import ctypes
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import joblib  # noqa: E402
from sklearn.base import clone  # noqa: E402
from sklearn.metrics import confusion_matrix, f1_score  # noqa: E402
from sklearn.model_selection import StratifiedGroupKFold  # noqa: E402
from sklearn.pipeline import Pipeline  # noqa: E402

from services.flow_tracker_service import (  # noqa: E402
    CONNECTION_COUNT_COLUMNS,
    FLOW_FEATURE_COLUMNS,
)
from services.model_registry import build_individual_estimators  # noqa: E402
from services.preprocessing_service import build_feature_preprocessor  # noqa: E402

OUT = Path(__file__).resolve().parent
RUN11 = ROOT / "research" / "dataset" / "processed" / "run11"
COLUMNS = list(FLOW_FEATURE_COLUMNS)
KEY = [c for c in COLUMNS if c not in CONNECTION_COUNT_COLUMNS]
SEED, FOLDS = 13, 5
TARGET_OVERALL, TARGET_PER_TYPE, MIN_NAMED = 0.85, 0.80, 0.50
LINES = np.round(np.arange(0.30, 0.9901, 0.01), 2)
SEVERE = {"Backdoor", "Worms"}


def log(message):
    print(message, flush=True)


def key_groups(frame):
    """Copied from test-results/model_run13/run13_common.py: one id per 13-feature key."""
    norm = pd.DataFrame(index=frame.index)
    for column in KEY:
        values = frame[column]
        if pd.api.types.is_numeric_dtype(values):
            norm[column] = values.astype(float).round(9)
        else:
            norm[column] = values.astype(str).str.strip()
    return pd.util.hash_pandas_object(norm, index=False).to_numpy()


def type_pipeline(frame, weighted):
    numeric = frame[COLUMNS].select_dtypes(include=np.number).columns.tolist()
    categorical = [c for c in COLUMNS if c not in numeric]
    model = clone(build_individual_estimators()["gradient_boosting"])
    if not weighted:
        model.set_params(class_weight=None)
    return Pipeline([("preprocessor", build_feature_preprocessor(numeric, categorical)),
                     ("classifier", model)])


def naming(y, proba, classes, line):
    """Rows that get a type named at ``line`` after the per-type rule drops unreliable types."""
    top = proba.argmax(axis=1)
    over = proba.max(axis=1) >= line
    nameable, per_type = [], {}
    for index, name in enumerate(classes):
        named_as = over & (top == index)
        count = int(named_as.sum())
        right = int((named_as & (y == index)).sum())
        precision = right / count if count else None
        per_type[name] = {"named": count,
                          "precision": None if precision is None else round(precision, 4)}
        if count and precision >= TARGET_PER_TYPE:
            nameable.append(index)
    named = over & np.isin(top, nameable)
    right = named & (top == y)
    return {"line": float(line), "coverage": float(named.mean()),
            "precision": float(right.sum() / named.sum()) if named.any() else None,
            "nameable": [classes[i] for i in nameable], "per_type": per_type,
            "named_mask": named}


def summarize(y, proba, classes):
    top = proba.argmax(axis=1)
    matrix = confusion_matrix(y, top, labels=list(range(len(classes))))
    out = {
        "argmax_accuracy": round(float((top == y).mean()), 4),
        "macro_f1": round(float(f1_score(y, top, average="macro")), 4),
        "recall_by_type": {name: round(float((top[y == i] == i).mean()), 4)
                           for i, name in enumerate(classes)},
        "confusion": {classes[i]: {classes[j]: int(v) for j, v in enumerate(row) if v}
                      for i, row in enumerate(matrix)},
    }
    sweep, chosen = [], None
    for line in LINES:
        result = naming(y, proba, classes, line)
        over = proba.max(axis=1) >= line
        plain = float((top[over] == y[over]).mean()) if over.any() else None
        sweep.append({
            "line": float(line), "coverage": round(result["coverage"], 4),
            "precision": None if result["precision"] is None else round(result["precision"], 4),
            "plain_coverage": round(float(over.mean()), 4),
            "plain_precision": None if plain is None else round(plain, 4),
            "nameable": result["nameable"],
        })
        if chosen is None and result["precision"] is not None \
                and result["precision"] >= TARGET_OVERALL:
            chosen = result
    out["sweep"] = sweep
    if chosen is None:
        out["chosen"] = None
        return out
    named = chosen["named_mask"]
    unclear = ~named
    top2 = np.argsort(proba, axis=1)[:, -2:]
    in_top2 = (top2 == y[:, None]).any(axis=1)
    pairs = pd.Series([" / ".join(sorted((classes[a], classes[b]))) for a, b in top2[unclear]])
    severe_guess = np.array([bool({classes[a], classes[b]} & SEVERE) for a, b in top2])
    out["chosen"] = {
        "line": chosen["line"], "coverage": round(chosen["coverage"], 4),
        "precision": round(chosen["precision"], 4),
        "passes_half_named": chosen["coverage"] >= MIN_NAMED,
        "nameable": chosen["nameable"],
        "per_type_named_precision": chosen["per_type"],
        "by_true_type": {
            name: {"rows": int((y == i).sum()),
                   "named_right": round(float((named & (top == y))[y == i].mean()), 4),
                   "named_wrong": round(float((named & (top != y))[y == i].mean()), 4),
                   "unclear": round(float(unclear[y == i].mean()), 4)}
            for i, name in enumerate(classes)},
        "unclear_true_type_in_two_guesses":
            round(float(in_top2[unclear].mean()), 4) if unclear.any() else None,
        "unclear_top_pairs": {k: int(v) for k, v in pairs.value_counts().head(8).items()},
        "unclear_with_backdoor_or_worms_guess":
            round(float(severe_guess[unclear].mean()), 4) if unclear.any() else None,
        "severe_named": {
            name: {"named": int((named & (top == i)).sum()),
                   "right": int((named & (top == i) & (y == i)).sum())}
            for i, name in enumerate(classes) if name in SEVERE},
    }
    return out


def main():
    # Keep Windows awake while this runs (ES_CONTINUOUS | ES_SYSTEM_REQUIRED).
    ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | 0x00000001)
    started = time.time()
    training = pd.read_csv(RUN11 / "training.csv").replace([np.inf, -np.inf], np.nan)
    types = pd.read_csv(RUN11 / "training_categories.csv")["attack_cat"].astype(str).str.strip()
    if len(training) != len(types):
        raise SystemExit("training.csv and training_categories.csv differ in length")
    is_attack = training["label"].astype(int) == 1
    if types[is_attack].str.startswith("Normal").any() \
            or (~types[~is_attack].str.startswith("Normal")).any():
        raise SystemExit("labels and attack types disagree")
    frame = training.loc[is_attack, COLUMNS].reset_index(drop=True)
    names = types[is_attack].reset_index(drop=True)
    classes = sorted(names.unique())
    y = names.map({name: i for i, name in enumerate(classes)}).to_numpy()
    groups = key_groups(frame)
    log(f"{len(frame)} attack rows, {len(classes)} types, {len(np.unique(groups))} key groups")
    log(names.value_counts().to_string())
    splits = list(StratifiedGroupKFold(n_splits=FOLDS, shuffle=True, random_state=SEED)
                  .split(frame, y, groups))
    log(f"folds ready after {time.time() - started:.0f} s")

    report = {"rows": len(frame), "classes": classes, "key_groups": int(len(np.unique(groups))),
              "folds": FOLDS, "seed": SEED, "targets": {
                  "overall_when_named": TARGET_OVERALL, "per_type_when_named": TARGET_PER_TYPE,
                  "min_share_named": MIN_NAMED}, "settings": {}}
    for setting in ("balanced", "unweighted"):
        proba = np.zeros((len(frame), len(classes)))
        iterations = []
        for fold, (train_index, test_index) in enumerate(splits, start=1):
            pipeline = type_pipeline(frame, weighted=setting == "balanced")
            pipeline.fit(frame.iloc[train_index], y[train_index])
            if list(pipeline.classes_) != list(range(len(classes))):
                raise SystemExit("a fold is missing a type")
            proba[test_index] = pipeline.predict_proba(frame.iloc[test_index])
            iterations.append(int(pipeline.named_steps["classifier"].n_iter_))
            log(f"{setting} fold {fold}/{FOLDS} done after {time.time() - started:.0f} s "
                f"({iterations[-1]} iterations)")
        summary = summarize(y, proba, classes)
        summary["iterations_per_fold"] = iterations
        report["settings"][setting] = summary

    def coverage(setting):
        chosen = report["settings"][setting]["chosen"]
        return chosen["coverage"] if chosen else -1.0

    best = max(report["settings"], key=coverage)
    report["better_setting"] = best
    pipeline = type_pipeline(frame, weighted=best == "balanced")
    fit_started = time.time()
    pipeline.fit(frame, y)
    fit_seconds = time.time() - fit_started
    path = OUT / "type_model_check.joblib"
    joblib.dump(pipeline, path, compress=3)
    size_mib = path.stat().st_size / 1024 ** 2
    timings = {}
    for count in (1, 10, 100):
        sample = frame.iloc[:count]
        runs = []
        for _ in range(30):
            begin = time.perf_counter()
            pipeline.predict_proba(sample)
            runs.append((time.perf_counter() - begin) * 1000)
        timings[str(count)] = round(float(np.median(runs)), 2)
    path.unlink()
    report["full_fit"] = {"setting": best, "seconds": round(fit_seconds, 1),
                          "iterations": int(pipeline.named_steps["classifier"].n_iter_),
                          "size_mib_compress3": round(size_mib, 2),
                          "median_ms_per_call_by_rows": timings}
    report["minutes"] = round((time.time() - started) / 60, 1)
    (OUT / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    for setting, summary in report["settings"].items():
        chosen = summary["chosen"]
        log(f"\n== {setting}: argmax accuracy {summary['argmax_accuracy']}, "
            f"macro F1 {summary['macro_f1']}")
        log("recall by type: " + json.dumps(summary["recall_by_type"]))
        if not chosen:
            log("no line reaches the 85% target")
            continue
        log(f"line {chosen['line']}: named {chosen['coverage']:.1%}, right when named "
            f"{chosen['precision']:.1%}, half named: {chosen['passes_half_named']}")
        log("nameable: " + ", ".join(chosen["nameable"]))
        for name, row in chosen["by_true_type"].items():
            log(f"  {name:15s} rows {row['rows']:6d}  named right {row['named_right']:.1%}  "
                f"named wrong {row['named_wrong']:.1%}  unclear {row['unclear']:.1%}")
        log(f"unclear rows with the true type in the two guesses: "
            f"{chosen['unclear_true_type_in_two_guesses']}")
        log("unclear pairs: " + json.dumps(chosen["unclear_top_pairs"]))
    log("\nfull fit: " + json.dumps(report["full_fit"]))
    log(f"done in {report['minutes']} min")


if __name__ == "__main__":
    main()
