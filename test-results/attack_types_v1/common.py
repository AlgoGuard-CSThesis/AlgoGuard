"""Shared paths, rules and helpers for the attack-type model (protocol.md).

Never reads the final test; final_test.py does that, once. Running this file checks the naming
rules on made-up numbers:

    python test-results/attack_types_v1/common.py
"""
import ctypes
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test-results" / "model_run13"))

from run13_common import key_groups, recording_flows  # noqa: E402,F401  (used by the steps)

from services.flow_tracker_service import FLOW_FEATURE_COLUMNS  # noqa: E402
from services.model_registry import build_individual_estimators  # noqa: E402
from services.preprocessing_service import build_feature_preprocessor  # noqa: E402

PROCESSED = ROOT / "research" / "dataset" / "processed"
TRAINING = PROCESSED / "run13" / "training.csv"
CATEGORIES = PROCESSED / "run11" / "training_categories.csv"
FINAL_TEST = PROCESSED / "run11" / "final_test.csv"
FRESH = (PROCESSED / "run13" / "fresh_generator.pcap", PROCESSED / "run13" / "fresh_unseen.pcap")
RUN13_DIR = ROOT / "test-results" / "model_run13"
RUN13_MANIFEST = RUN13_DIR / "run13_data_manifest.json"
RUN11_MANIFEST = ROOT / "test-results" / "model_run11" / "run11_data_manifest.json"
RUN13_MODEL = ROOT / "saved_models" / "run_13" / "stacking.joblib"
TYPE_MODEL = ROOT / "saved_models" / "attack_types_v1" / "type_model.joblib"

COLUMNS = list(FLOW_FEATURE_COLUMNS)
VERSION = "attack-types-v1"
SEED, FOLDS = 13, 5
LINES = tuple(round(0.30 + 0.01 * step, 2) for step in range(70))  # 0.30, 0.31, ... 0.99
TYPE_TARGET, MIN_NAMED_ROWS, MIN_SHARE_NAMED = 0.85, 30, 0.50
SHIP_RIGHT, SHIP_NAMED = 0.80, 0.50
ATTACK_ROWS = 79_616
# Run 13's one-time test (test-results/model_run13/final_run_13/confusion_matrix.csv).
RUN13_CONFUSION = {"true_normal": 14_211, "false_alarms": 1_060, "missed": 1_245,
                   "caught": 16_094}
# Response levels (spec 6.8): 1 block the address, 2 block and check this PC, 3 isolate this PC.
LEVELS = {"Reconnaissance": 1, "Analysis": 1, "Fuzzers": 1, "DoS": 1, "Generic": 1,
          "Exploits": 2, "Shellcode": 2, "Backdoor": 3, "Worms": 3, "Unclear": 2}


def keep_awake():
    """Keep Windows awake while a step runs (ES_CONTINUOUS | ES_SYSTEM_REQUIRED)."""
    ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | 0x00000001)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_attack_rows():
    """Run 13's attack rows (16 features) and their UNSW-NB15 types, after checking the file."""
    manifest = json.loads(RUN13_MANIFEST.read_text(encoding="utf-8"))
    if sha256(TRAINING) != manifest["training"]["sha256"]:
        raise SystemExit("Run 13's training file differs from its manifest.")
    training = pd.read_csv(TRAINING).replace([np.inf, -np.inf], np.nan)
    types = pd.read_csv(CATEGORIES)["attack_cat"].astype(str).str.strip().to_numpy(dtype=str)
    attack = training["label"].astype(int).to_numpy() == 1
    # The rows after the typed ones are PC A's normal flows repeated (build_run13_data.py).
    if attack[len(types):].any():
        raise SystemExit("An untyped row is an attack.")
    attack = attack[:len(types)]
    normal_type = np.char.startswith(types, "Normal")
    if (attack & normal_type).any() or (~attack & ~normal_type).any():
        raise SystemExit("Attack types disagree with the labels.")
    frame = training.iloc[:len(types)].loc[attack, COLUMNS].reset_index(drop=True)
    names = pd.Series(types[attack], dtype=object)
    if len(frame) != ATTACK_ROWS:
        raise SystemExit(f"Expected {ATTACK_ROWS} attack rows, found {len(frame)}.")
    return frame, names


def type_pipeline(frame, weighted):
    """Run 13's Gradient Boosting member settings with the app's own preprocessing."""
    numeric = frame[COLUMNS].select_dtypes(include=np.number).columns.tolist()
    categorical = [column for column in COLUMNS if column not in numeric]
    model = clone(build_individual_estimators()["gradient_boosting"])
    if not weighted:
        model.set_params(class_weight=None)
    return Pipeline([("preprocessor", build_feature_preprocessor(numeric, categorical)),
                     ("classifier", model)])


def type_lines(truth, proba, classes):
    """Each type's lowest line at which it is right >= 85% with at least 30 rows named."""
    truth = np.asarray(truth, dtype=object)
    top, confidence = proba.argmax(axis=1), proba.max(axis=1)
    lines = {}
    for index, name in enumerate(classes):
        for line in LINES:
            named = (top == index) & (confidence >= line)
            if named.sum() >= MIN_NAMED_ROWS and (truth[named] == name).mean() >= TYPE_TARGET:
                lines[name] = line
                break
    return lines


def name_types(proba, classes, lines):
    """The type shown for each row (a name, or "Unclear") and its two most likely types."""
    order = np.argsort(-proba, axis=1)[:, :2]
    shown, guesses = [], []
    for row, (first, second) in zip(proba, order):
        top = classes[first]
        line = lines.get(top)
        shown.append(top if line is not None and row[first] >= line else "Unclear")
        guesses.append(((top, float(row[first])), (classes[second], float(row[second]))))
    return np.array(shown, dtype=object), guesses


def breakdown(shown, truth, classes):
    """Named right, named wrong and unclear for each true type, and the totals."""
    shown, truth = np.asarray(shown, dtype=object), np.asarray(truth, dtype=object)
    named = shown != "Unclear"
    right = named & (shown == truth)
    by_type = {}
    for name in classes:
        rows = truth == name
        if not rows.any():
            by_type[name] = {"rows": 0}
            continue
        by_type[name] = {"rows": int(rows.sum()),
                         "named_right": round(float(right[rows].mean()), 4),
                         "named_wrong": round(float((named & ~right)[rows].mean()), 4),
                         "unclear": round(float((~named)[rows].mean()), 4)}
    share = round(float(named.mean()), 4) if len(truth) else None
    right_share = round(float(right.sum() / named.sum()), 4) if named.any() else None
    return {"rows": int(len(truth)), "share_named": share, "right_when_named": right_share,
            "by_type": by_type}


def _check():
    classes = ["A", "B", "C"]
    proba = np.array([[0.9, 0.05, 0.05]] * 40 + [[0.5, 0.4, 0.1]] * 40)
    truth = np.array(["A"] * 40 + ["B"] * 40)
    lines = type_lines(truth, proba, classes)
    assert lines == {"A": 0.51}, lines
    shown, guesses = name_types(proba, classes, lines)
    assert list(shown[:40]) == ["A"] * 40 and list(shown[40:]) == ["Unclear"] * 40
    assert guesses[40] == (("A", 0.5), ("B", 0.4)), guesses[40]
    report = breakdown(shown, truth, classes)
    assert report["share_named"] == 0.5 and report["right_when_named"] == 1.0, report
    assert report["by_type"]["B"] == {"rows": 40, "named_right": 0.0, "named_wrong": 0.0,
                                      "unclear": 1.0}, report
    assert report["by_type"]["C"] == {"rows": 0}, report
    print("naming rules check: passed")


if __name__ == "__main__":
    _check()
