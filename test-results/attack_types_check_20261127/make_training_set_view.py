"""Make datasets/training_set/: training run 13's training file, readable (2026-11-27).

Writes run13_training_set.csv (every row train.py read for run 13, in the original order, the 16
measurements and the label unchanged, with four columns added in front) and README.md.

Checks before writing:
- the source file's SHA-256 matches test-results/model_run13/run13_data_manifest.json;
- the PC A repeats at the end are exact copies of PC A's 2,460 flows;
- attack types agree with the labels;
- the training/check split is train.py's own (prepare_dataset, 25%, seed 42), confirmed by
  reproducing the Stacking Ensemble's comparison-table accuracy on the check rows.
"""
import ctypes
import hashlib
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from services.preprocessing_service import prepare_dataset  # noqa: E402

PROCESSED = ROOT / "research" / "dataset" / "processed"
TRAINING = PROCESSED / "run13" / "training.csv"
CATEGORIES = PROCESSED / "run11" / "training_categories.csv"
MANIFEST = ROOT / "test-results" / "model_run13" / "run13_data_manifest.json"
MODEL = ROOT / "saved_models" / "run_13" / "stacking.joblib"
RESULTS = ROOT / "reports" / "training_run_13_model_results.csv"
OUT = ROOT / "datasets" / "training_set"
FILE1, LOCAL, FILE2, WEIGHT = 66_393, 2_460, 76_089, 10
SOURCES = ("UNSW-NB15 repo file", "PC A browsing", "UNSW-NB15 official training file",
           "PC A browsing (repeat)")


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | 0x00000001)
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    digest = sha256(TRAINING)
    if digest != manifest["training"]["sha256"]:
        raise SystemExit("run 13's training file is not the one in its manifest")
    training = pd.read_csv(TRAINING)
    categories = pd.read_csv(CATEGORIES)["attack_cat"].astype(str).str.strip()
    base = FILE1 + LOCAL + FILE2
    if len(training) != base + LOCAL * (WEIGHT - 1) or len(categories) != base:
        raise SystemExit("unexpected row counts")
    local = training.iloc[FILE1:FILE1 + LOCAL].reset_index(drop=True)
    repeats = training.iloc[base:].reset_index(drop=True)
    if not repeats.equals(pd.concat([local] * (WEIGHT - 1), ignore_index=True)):
        raise SystemExit("the rows after 144,942 are not PC A's flows repeated")
    attack_cat = pd.concat(
        [categories, pd.Series(["Normal (local capture)"] * (LOCAL * (WEIGHT - 1)))],
        ignore_index=True)
    label = training["label"].astype(int)
    if (attack_cat[label == 1].str.startswith("Normal").any()
            or (~attack_cat[label == 0].str.startswith("Normal")).any()):
        raise SystemExit("attack types disagree with labels")
    source = ([SOURCES[0]] * FILE1 + [SOURCES[1]] * LOCAL + [SOURCES[2]] * FILE2
              + [SOURCES[3]] * (LOCAL * (WEIGHT - 1)))

    prepared = prepare_dataset(TRAINING)
    used_for = np.where(training.index.isin(prepared.X_train.index), "training", "check")
    trained, checked = int((used_for == "training").sum()), int((used_for == "check").sum())
    if (trained, checked) != (len(prepared.X_train), len(prepared.X_test)):
        raise SystemExit("split mismatch")

    # Confirm the split: the Stacking Ensemble's accuracy on the check rows must equal the
    # comparison table's figure for run 13.
    artifact = joblib.load(MODEL)
    pipeline, columns = artifact["pipeline"], artifact["feature_columns"]
    check = training.loc[used_for == "check"]
    predicted = pipeline.predict(check[columns].replace([np.inf, -np.inf], np.nan))
    accuracy = float((np.asarray(predicted).astype(int) == check["label"].astype(int)).mean())
    table = pd.read_csv(RESULTS)
    recorded = float(table.loc[table["model_name"] == "Stacking Ensemble", "accuracy"].iloc[0])
    print(f"check rows: Stacking accuracy {accuracy * 100:.6f}% (comparison table {recorded:.6f}%)")
    if abs(accuracy * 100 - recorded) > 1e-6:
        raise SystemExit("the reproduced split does not give the recorded accuracy")

    view = pd.concat([pd.DataFrame({"row": np.arange(1, len(training) + 1), "source": source,
                                    "attack_cat": attack_cat, "used_for": used_for}),
                      training], axis=1)
    OUT.mkdir(parents=True, exist_ok=True)
    csv_path = OUT / "run13_training_set.csv"
    view.to_csv(csv_path, index=False)

    by_source = view.groupby("source", sort=False).agg(
        rows=("row", "size"), normal=("label", lambda s: int((s == 0).sum())),
        attack=("label", lambda s: int((s == 1).sum())),
        training=("used_for", lambda s: int((s == "training").sum())),
        check=("used_for", lambda s: int((s == "check").sum())))
    types = view[view["label"] == 1].groupby("attack_cat").agg(
        rows=("row", "size"), training=("used_for", lambda s: int((s == "training").sum())),
        check=("used_for", lambda s: int((s == "check").sum()))).sort_values(
        "rows", ascending=False)
    source_rows = "\n".join(
        f"| {name} | {r.rows:,} | {r.normal:,} | {r.attack:,} | {r.training:,} | {r.check:,} |"
        for name, r in by_source.iterrows())
    type_rows = "\n".join(f"| {name} | {r.rows:,} | {r.training:,} | {r.check:,} |"
                          for name, r in types.iterrows())
    type_column = ("| `attack_cat` | UNSW-NB15's attack type. \"Normal (local capture)\" = a flow "
                   "recorded on PC A. The models never saw this column. |")
    split_column = ("| `used_for` | `training`: the six models learned from this row (75%). "
                    "`check`: kept back to measure the comparison table (25%). |")
    total_row = (f"| **Total** | **{len(view):,}** | **{int((label == 0).sum()):,}** | "
                 f"**{int((label == 1).sum()):,}** | **{trained:,}** | **{checked:,}** |")
    readme = f"""# Training set of training run 13 (the deployed model)

For looking at the data. Git ignores this folder (`.gitignore`), which also keeps it out of the
analyst package, and the Live Monitor does not list it.

`run13_training_set.csv` holds every row `train.py` read for training run 13 (release 0.6.1, the
model on the hosted pilot), in the original order. The 16 measurements and the label are exactly
as trained. Four columns are added in front to make it readable:

| Column | Meaning |
|---|---|
| `row` | The row's position in the original file (1 = first data row) |
| `source` | Where the row came from (table below) |
{type_column}
{split_column}
| `dur` ... `ct_srv_dst` | The 16 measurements |
| `label` | 1 = Attack, 0 = Normal |

## Rows by source

| Source | Rows | Normal | Attack | Training | Check |
|---|---|---|---|---|---|
{source_rows}
{total_row}

- **UNSW-NB15 repo file:** `research/dataset/raw/UNSW_NB15_training-set.csv` (82,332 rows; in fact
  the official testing partition) without its 15,939 hold-out rows.
- **UNSW-NB15 official training file:** 76,089 of its 175,341 rows. The others are the 32,610 rows
  of the one-time final test or repeat rows already taken from the repo file.
- **PC A browsing:** 2,460 normal flows recorded on PC A (DEF-19), counted 10 times on purpose
  (`test-results/model_run13/protocol_run13.md`): the original plus 9 repeats.
- Not in this file: the hold-out and the final-test rows, which no model trained on.

## Attack rows by type

| Type | Rows | Training | Check |
|---|---|---|---|
{type_rows}

The attack-type design for release 0.7 learns from these 79,616 attack rows.

## How it was made

Made on 2026-11-27 from `research/dataset/processed/run13/training.csv` (SHA-256
`{digest}`, as in `test-results/model_run13/run13_data_manifest.json`) by
`make_training_set_view.py` (kept with the attack-type checks). The `used_for` split is
`train.py`'s own (25% kept back, seed 42); reproducing it gives the Stacking Ensemble's recorded
accuracy on the check rows exactly ({accuracy * 100:.4f}%).

To train a model, use the original file: this one has extra columns.
"""
    (OUT / "README.md").write_text(readme, encoding="utf-8")
    print(f"wrote {csv_path} ({csv_path.stat().st_size / 1024 ** 2:.1f} MiB) and README.md")
    print(by_source.to_string())
    print(types.to_string())


if __name__ == "__main__":
    main()
