"""THROWAWAY check (2026-11-27): would more UNSW-NB15 columns let AlgoGuard name more attack types?

Data: research/dataset/raw/UNSW_NB15_training-set.csv (file 1, which has every column) minus the
hold-out ids, i.e. exactly the file-1 rows run 13 trained on. File 2 is not read, so the final
test rows stay untouched. Attack rows only; 5-fold StratifiedGroupKFold, groups = run 13's
13-feature key, seed 13; run 13's Gradient Boosting member with balanced weighting.

Column groups are added one at a time, to see where any gain comes from.
"""
import json
import time

import numpy as np
import pandas as pd
from check_types import COLUMNS, OUT, ROOT, SEED, key_groups, log
from sklearn.base import clone
from sklearn.metrics import f1_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline

from services.model_registry import build_individual_estimators
from services.preprocessing_service import build_feature_preprocessor

RAW = ROOT / "research" / "dataset" / "raw" / "UNSW_NB15_training-set.csv"
HOLDOUT_IDS = ROOT / "research" / "dataset" / "holdout_ids.csv"
FOLDS = 5
LINES = np.round(np.arange(0.30, 0.9901, 0.01), 2)
MIN_NAMED, TARGET = 30, 0.85

HEADER_EXTRAS = ["sloss", "dloss", "sjit", "djit", "swin", "dwin", "smean", "dmean",
                 "is_sm_ips_ports"]
SOURCE_COUNTS = ["ct_srv_src", "ct_src_ltm", "ct_src_dport_ltm", "ct_dst_sport_ltm"]
PAYLOAD = ["trans_depth", "response_body_len", "ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd"]
HANDSHAKE_SEQ = ["tcprtt", "synack", "ackdat", "stcpb", "dtcpb"]
TTL = ["sttl", "dttl", "ct_state_ttl"]
SETS = [
    ("1 our 16", COLUMNS),
    ("2 + header extras", COLUMNS + HEADER_EXTRAS),
    ("3 + source counts", COLUMNS + HEADER_EXTRAS + SOURCE_COUNTS),
    ("4 + payload fields", COLUMNS + HEADER_EXTRAS + SOURCE_COUNTS + PAYLOAD),
    ("5 + handshake/seq", COLUMNS + HEADER_EXTRAS + SOURCE_COUNTS + PAYLOAD + HANDSHAKE_SEQ),
    ("6 + TTL = full row",
     COLUMNS + HEADER_EXTRAS + SOURCE_COUNTS + PAYLOAD + HANDSHAKE_SEQ + TTL),
]


def twins(frame, columns, names):
    norm = pd.DataFrame(index=frame.index)
    for column in columns:
        values = frame[column]
        if pd.api.types.is_numeric_dtype(values):
            norm[column] = values.astype(float).round(9).fillna(-1e18)
        else:
            norm[column] = values.astype(str).str.strip()
    keys = pd.Series(pd.util.hash_pandas_object(norm, index=False).to_numpy())
    distinct = names.groupby(keys.values).nunique()
    conflicted = keys.map(distinct).to_numpy() > 1
    majority = names.groupby(keys.values).agg(lambda s: s.value_counts().iloc[0]).sum()
    return float(conflicted.mean()), float(majority / len(names))


def pipeline_for(frame, columns):
    numeric = frame[columns].select_dtypes(include=np.number).columns.tolist()
    categorical = [c for c in columns if c not in numeric]
    return Pipeline([("preprocessor", build_feature_preprocessor(numeric, categorical)),
                     ("classifier", clone(build_individual_estimators()["gradient_boosting"]))])


def named_by_type(y, proba, classes):
    top, conf = proba.argmax(axis=1), proba.max(axis=1)
    lines = {}
    for index in range(len(classes)):
        for line in LINES:
            mask = (top == index) & (conf >= line)
            if mask.sum() >= MIN_NAMED and (y[mask] == index).mean() >= TARGET:
                lines[index] = float(line)
                break
    named = np.array([conf[k] >= lines.get(top[k], 2.0) for k in range(len(y))])
    right = named & (top == y)
    return {"coverage": round(float(named.mean()), 4),
            "precision": round(float(right.sum() / max(named.sum(), 1)), 4),
            "named_right_by_type": {classes[i]: round(float(right[y == i].mean()), 4)
                                    for i in range(len(classes))}}


def main():
    started = time.time()
    raw = pd.read_csv(RAW, encoding="utf-8-sig")
    holdout = set(pd.read_csv(HOLDOUT_IDS)["id"].astype(int))
    rows = raw[~raw["id"].astype(int).isin(holdout)]
    rows = rows[rows["label"].astype(int) == 1].reset_index(drop=True)
    rows = rows.replace([np.inf, -np.inf], np.nan)
    names = rows["attack_cat"].astype(str).str.strip().reset_index(drop=True)
    classes = sorted(names.unique())
    y = names.map({name: i for i, name in enumerate(classes)}).to_numpy()
    log(f"{len(rows)} file-1 attack rows outside the hold-out")
    log(names.value_counts().to_string())
    splits = list(StratifiedGroupKFold(n_splits=FOLDS, shuffle=True, random_state=SEED)
                  .split(rows, y, key_groups(rows)))
    report = {"rows": len(rows), "classes": classes, "sets": {}}
    for label, columns in SETS:
        proba = np.zeros((len(rows), len(classes)))
        for train_index, test_index in splits:
            pipeline = pipeline_for(rows, columns)
            pipeline.fit(rows.iloc[train_index][columns], y[train_index])
            proba[test_index] = pipeline.predict_proba(rows.iloc[test_index][columns])
        top = proba.argmax(axis=1)
        twin_share, ceiling = twins(rows, columns, names)
        result = {"columns": len(columns),
                  "rows_with_a_twin_of_another_type": round(twin_share, 4),
                  "best_possible_accuracy": round(ceiling, 4),
                  "argmax_accuracy": round(float((top == y).mean()), 4),
                  "macro_f1": round(float(f1_score(y, top, average="macro")), 4),
                  **named_by_type(y, proba, classes)}
        report["sets"][label] = result
        log(f"\n{label} ({len(columns)} columns) after {time.time() - started:.0f} s: "
            f"twins {twin_share:.1%}, ceiling {ceiling:.1%}, accuracy "
            f"{result['argmax_accuracy']:.1%}, macro F1 {result['macro_f1']:.3f}, "
            f"named {result['coverage']:.1%} (right {result['precision']:.1%})")
        log("  named right by type: " + ", ".join(
            f"{name} {value:.0%}" for name, value in result["named_right_by_type"].items()))
    (OUT / "full_row.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    log(f"\ndone in {(time.time() - started) / 60:.1f} min")


if __name__ == "__main__":
    main()
