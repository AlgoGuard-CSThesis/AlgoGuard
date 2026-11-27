# Attack-Type Model (Plan A) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Train the attack-type model under a protocol committed in advance, test it once, and decide by the predeclared ship rule whether the app work of release 0.7 goes ahead.

**Architecture:** Evidence scripts in `test-results/attack_types_v1/` (no app code), run from the repository folder on main: `common.py` (paths, rules, naming helpers), `choose.py` (out-of-fold choices), `train.py` (one fit), `final_test.py` (the one-time test). The type model is saved to `saved_models/attack_types_v1/type_model.joblib` (git-ignored). Plan B (the app work, test cycle 3 with the Testing Kanban, defect fixes) is written only if the ship rule passes.

**Tech Stack:** Python 3.14.6 (`venv`), pandas, numpy, scikit-learn (locked in `requirements-model.lock`), joblib; ruff for lint.

**Spec:** `docs/superpowers/specs/2026-11-27-attack-types-design.md` (sections 4, 6.2, 6.3, 9).

## Global Constraints

- Lines: 0.30 to 0.99 in steps of 0.01; a type is named only at a line where it is right at least 85% of the time with at least 30 rows named; no such line means the type is never named.
- Out of fold: 5-fold StratifiedGroupKFold, groups = run 13's 13-feature key, strata = attack type, seed 13.
- Stop before the test if, out of fold, fewer than half of the attacks are named.
- Ship rule, on the attacks run 13 catches in the test: right when named at least 80% and at least half named.
- The test file is read once (by `final_test.py` without `--dry-run`); `final.json` blocks a second run.
- Run 13's recomputed verdicts on the test must reproduce 14,211 / 1,060 / 1,245 / 16,094 (true normal / false alarms / missed / caught).
- Nothing changes the app, the hosted pilot or what PC A's AlgoGuard runs. Commit on main locally; do not push. No AI attribution line in commit messages.
- Scripts pass `venv\Scripts\python.exe -m ruff check` (line length 100, rules E, F, W, I).
- Long steps keep Windows awake (`keep_awake()`).

## File Structure

| File | Responsibility |
|---|---|
| `test-results/attack_types_v1/protocol.md` | Every rule, committed before training |
| `test-results/attack_types_v1/common.py` | Paths, constants, data loading with hash checks, the pipeline, the naming rules (with a self-check) |
| `test-results/attack_types_v1/choose.py` | Step 1: weighting and per-type lines out of fold; writes `choice.json` |
| `test-results/attack_types_v1/train.py` | Step 2: one fit; writes the type model and `train.json` |
| `test-results/attack_types_v1/final_test.py` | Step 3: the one-time test (and `--dry-run` on a stand-in); writes `final.json`, `final_summary.md` |

Files are created from this plan's `**Create**` blocks exactly as written.

---

### Task 1: Protocol and shared helpers (before any training)

**Files:**
- Create: `test-results/attack_types_v1/protocol.md`
- Create: `test-results/attack_types_v1/common.py`
- Modify: `docs/superpowers/specs/2026-11-27-attack-types-design.md:3-4` (status: approved)

**Interfaces:**
- Produces (`common.py`): `ROOT`, `HERE`, `TRAINING`, `FINAL_TEST`, `FRESH`, `RUN13_DIR`, `RUN11_MANIFEST`, `RUN13_MODEL`, `TYPE_MODEL`, `COLUMNS`, `VERSION`, `SEED`, `FOLDS`, `LINES`, `MIN_SHARE_NAMED`, `SHIP_RIGHT`, `SHIP_NAMED`, `RUN13_CONFUSION`, `LEVELS`; `keep_awake()`; `sha256(path) -> str`; `load_attack_rows() -> (DataFrame[16 columns], Series[str])`; `type_pipeline(frame, weighted: bool) -> Pipeline`; `type_lines(truth, proba, classes) -> dict[str, float]`; `name_types(proba, classes, lines) -> (ndarray[object], list[((str, float), (str, float))])`; `breakdown(shown, truth, classes) -> dict`; re-exports `key_groups`, `recording_flows` from `test-results/model_run13/run13_common.py`.

- [ ] **Step 1: Create the protocol**

**Create** `test-results/attack_types_v1/protocol.md`:

````markdown
# Attack-type model v1: protocol (written before the type model is trained)

Written 2026-11-27 and committed before `choose.py` runs. Design:
`docs/superpowers/specs/2026-11-27-attack-types-design.md` (sections 6.2 and 6.3). Evidence for the
choices: `test-results/attack_types_check_20261127/summary.md`. The rules are of the same kind as
run 13's (`../model_run13/protocol_run13.md`):
- every choice below is fixed now;
- the test is scored once;
- results that miss a target are reported as they are.

## Why

A DICT respondent asked AlgoGuard to say what kind of attack it found. The type model names the
UNSW-NB15 attack type of flows that run 13 calls Attack, or says "Type unclear". Run 13 itself is
not changed.

## Data roles

| Role | Data |
|---|---|
| Training and choices | The 79,616 attack rows of `research/dataset/processed/run13/training.csv` (SHA-256 in `../model_run13/run13_data_manifest.json`), with their types from `research/dataset/processed/run11/training_categories.csv` |
| One-time test | The 17,339 attack rows of `research/dataset/processed/run11/final_test.csv` (SHA-256 in `../model_run11/run11_data_manifest.json`). No type model has read it. Run 13 scored it once for the detector on 2026-11-18; its verdicts are recomputed here and must reproduce 14,211 / 1,060 / 1,245 / 16,094 (true normal / false alarms / missed / caught). |
| False alarms | Run 13's false alarms on the test file (1,060) and on PC A's two fresh browsing recordings (`research/dataset/processed/run13/fresh_generator.pcap` and `fresh_unseen.pcap`: 4.36% of 482 and 4.12% of 655 flows, as `../model_run13/fresh_run13.json` records). Reported, not gated. |

## Steps

1. **Choices** (`choose.py`). 5-fold StratifiedGroupKFold over the 79,616 rows: groups = the
   13-feature key, strata = attack type, seed 13. For each class weighting, balanced (run 13's
   member setting) and none:
   - each type's line is the lowest of 0.30, 0.31, ... 0.99 at which, out of fold, at least 30
     rows are named with that type and at least 85% of them are that type. With no such line, the
     type is never named;
   - the share of attacks named and how often a named type is right, out of fold.

   The weighting that names the larger share is chosen (balanced on a tie). If it names fewer than
   50% of the attacks, the protocol stops: no type model is trained and the test stays unread.
2. **Type model** (`train.py`). Run 13's Gradient Boosting member settings
   (`services/model_registry.py`) with the chosen weighting and the app's preprocessing, fitted once
   on all 79,616 rows and saved to `saved_models/attack_types_v1/type_model.joblib`, with its
   SHA-256 in `train.json`. One candidate: no tuning and no second try. If the process is
   interrupted, the same command is run again unchanged.
3. **Test, once** (`final_test.py`). It refuses to run twice, checks both files' SHA-256 and
   reproduces run 13's recorded verdicts first. Reported:
   - for the attacks run 13 catches and for all attacks: named right, named wrong and unclear for
     each type, the share named and how often a named type is right;
   - the types, with their response levels, given to run 13's false alarms on the test file and on
     the two fresh recordings.
4. **Ship rule.** On the attacks run 13 catches: a named type is right at least 80% of the time and
   at least 50% are named. If met, the app work of the design follows (release 0.7). If not,
   nothing ships, the results are recorded as they are, and attack types go to Chapter 5 with these
   figures.

## Expected (stated in advance)

From the check's out-of-fold rates and the test file's mix (its manifest), about 60% of the caught
attacks named and about 90% right when named. The mix differs from the training rows: Generic is
1.3% of the test's attacks (231 rows) against 24% in training, and Exploits (7,926), Fuzzers
(4,319) and DoS (2,129) dominate. DoS, Analysis and Backdoor are expected to be mostly unclear, and
Shellcode and Worms never named.

## Limits stated in advance

- **Same-file test.** The test rows come from the official training partition (file 2), and the
  type model trains on other rows of that file.
- **Twins.** 22% of the attack rows have an identical twin of another type; no model names those
  correctly.
- **The test file was used once before**, for run 13's detector. The type model has never read it.
- **Live traffic.** Types on real attacks in live traffic are untested; the only live evidence is
  benign browsing (the false alarms).
- **Lines.** They are chosen out of fold and applied to a model fitted on all rows, which can be a
  little more confident than the fold models.
````

- [ ] **Step 2: Create the shared helpers**

**Create** `test-results/attack_types_v1/common.py`:

````python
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
````

- [ ] **Step 3: Run the self-check and lint**

Run: `venv\Scripts\python.exe test-results\attack_types_v1\common.py` then `venv\Scripts\python.exe -m ruff check test-results\attack_types_v1`
Expected: `naming rules check: passed` and `All checks passed!`

- [ ] **Step 4: Mark the spec approved**

In `docs/superpowers/specs/2026-11-27-attack-types-design.md`, replace the status line text `design agreed with Alec in discussion on 2026-11-27; written spec awaiting
Alec's review` with `approved by Alec on 2026-11-27`.

- [ ] **Step 5: Commit (before any training)**

```bash
git add test-results/attack_types_v1/protocol.md test-results/attack_types_v1/common.py docs/superpowers/specs/2026-11-27-attack-types-design.md docs/superpowers/plans/2026-11-27-attack-types-model.md
git commit -m "test: attack-type model protocol and helpers, committed before training"
```

### Task 2: Step 1, the choices out of fold

**Files:**
- Create: `test-results/attack_types_v1/choose.py`
- Output: `test-results/attack_types_v1/choice.json`, `choose.log`

**Interfaces:**
- Consumes: `common.py` (Task 1).
- Produces: `choice.json` with keys `classes` (list of 9 names, sorted), `settings` (`balanced`/`none` → `lines`, `never_named`, `share_named`, `right_when_named`, `rows`, `by_type`), `weighting` (`"balanced"` or `"none"`), `stop` (bool).

- [ ] **Step 1: Create the script**

**Create** `test-results/attack_types_v1/choose.py`:

````python
"""Attack-type model, step 1 (protocol.md): the class weighting and each type's line.

Out of fold on run 13's attack rows only (5-fold StratifiedGroupKFold, groups = the 13-feature
key, strata = attack type, seed 13). Never reads the final test. Writes choice.json.

    python test-results/attack_types_v1/choose.py
"""
import json
import time

import numpy as np
from common import (
    FOLDS,
    HERE,
    MIN_SHARE_NAMED,
    SEED,
    TRAINING,
    breakdown,
    keep_awake,
    key_groups,
    load_attack_rows,
    name_types,
    sha256,
    type_lines,
    type_pipeline,
)
from sklearn.model_selection import StratifiedGroupKFold


def out_of_fold(frame, names, splits, weighted, classes):
    proba = np.zeros((len(frame), len(classes)))
    for fold, (train_index, test_index) in enumerate(splits, start=1):
        pipeline = type_pipeline(frame, weighted)
        pipeline.fit(frame.iloc[train_index], names.iloc[train_index])
        if [str(name) for name in pipeline.classes_] != classes:
            raise SystemExit("A fold is missing an attack type.")
        proba[test_index] = pipeline.predict_proba(frame.iloc[test_index])
        print(f"  fold {fold}/{FOLDS} done", flush=True)
    return proba


def main():
    keep_awake()
    started = time.time()
    frame, names = load_attack_rows()
    classes = sorted(names.unique())
    splitter = StratifiedGroupKFold(n_splits=FOLDS, shuffle=True, random_state=SEED)
    splits = list(splitter.split(frame, names, key_groups(frame)))
    settings = {}
    for setting in ("balanced", "none"):
        print(f"{setting} weighting", flush=True)
        proba = out_of_fold(frame, names, splits, setting == "balanced", classes)
        lines = type_lines(names.to_numpy(), proba, classes)
        shown, _ = name_types(proba, classes, lines)
        settings[setting] = {"lines": lines,
                             "never_named": [name for name in classes if name not in lines],
                             **breakdown(shown, names.to_numpy(), classes)}
    unweighted, balanced = settings["none"]["share_named"], settings["balanced"]["share_named"]
    weighting = "none" if unweighted > balanced else "balanced"
    stop = settings[weighting]["share_named"] < MIN_SHARE_NAMED
    report = {"protocol": "test-results/attack_types_v1/protocol.md",
              "training_sha256": sha256(TRAINING), "rows": len(frame), "classes": classes,
              "folds": FOLDS, "seed": SEED, "settings": settings, "weighting": weighting,
              "stop": stop, "minutes": round((time.time() - started) / 60, 1)}
    (HERE / "choice.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for setting, result in settings.items():
        print(f"{setting}: named {result['share_named']:.1%}, right when named "
              f"{result['right_when_named']:.1%}, lines {result['lines']}, "
              f"never named {result['never_named']}")
    print(f"chosen weighting: {weighting}; stop: {stop}")


if __name__ == "__main__":
    main()
````

- [ ] **Step 2: Lint, then run it**

Run: `venv\Scripts\python.exe -m ruff check test-results\attack_types_v1`, then
`cmd /c "venv\Scripts\python.exe test-results\attack_types_v1\choose.py > test-results\attack_types_v1\choose.log 2>&1"`
Expected: about 2 minutes; the log ends with `chosen weighting: ...; stop: False` (the check predicts balanced, about 70% named, about 93% right). If `stop: True`, go to Task 6, branch "fail".

- [ ] **Step 3: Commit**

```bash
git add test-results/attack_types_v1/choose.py test-results/attack_types_v1/choice.json test-results/attack_types_v1/choose.log
git commit -m "test: attack-type model step 1, weighting and per-type lines out of fold"
```

### Task 3: Step 2, the type model (one fit)

**Files:**
- Create: `test-results/attack_types_v1/train.py`
- Output: `saved_models/attack_types_v1/type_model.joblib` (git-ignored), `test-results/attack_types_v1/train.json`, `train.log`

**Interfaces:**
- Consumes: `choice.json` (Task 2); `model_runtime.training_runtime()`.
- Produces: `type_model.joblib` = dict `{"version": "attack-types-v1", "pipeline": Pipeline, "classes": list[str], "lines": dict[str, float], "weighting": str, "training_runtime": dict, "out_of_fold": {"share_named": float, "right_when_named": float}}` (scikit-learn objects and plain values only); `train.json` with `sha256`, `bytes`, `classes`, `lines`.

- [ ] **Step 1: Create the script**

**Create** `test-results/attack_types_v1/train.py`:

````python
"""Attack-type model, step 2 (protocol.md): fit the chosen setting once on all of run 13's attack
rows and save the type part to saved_models/attack_types_v1/type_model.joblib. Writes train.json.

    python test-results/attack_types_v1/train.py
"""
import json
import time

import joblib
from common import (
    HERE,
    ROOT,
    TYPE_MODEL,
    VERSION,
    keep_awake,
    load_attack_rows,
    sha256,
    type_pipeline,
)

from model_runtime import training_runtime


def main():
    keep_awake()
    choice = json.loads((HERE / "choice.json").read_text(encoding="utf-8"))
    if choice["stop"]:
        raise SystemExit("Step 1 stopped the protocol: no type model is trained.")
    if TYPE_MODEL.exists():
        raise SystemExit("The type model already exists; it is fitted once.")
    frame, names = load_attack_rows()
    setting = choice["settings"][choice["weighting"]]
    pipeline = type_pipeline(frame, choice["weighting"] == "balanced")
    started = time.time()
    pipeline.fit(frame, names)
    seconds = time.time() - started
    classes = [str(name) for name in pipeline.classes_]
    if classes != choice["classes"]:
        raise SystemExit("The fitted classes differ from step 1's.")
    part = {"version": VERSION, "pipeline": pipeline, "classes": classes,
            "lines": {name: float(line) for name, line in setting["lines"].items()},
            "weighting": choice["weighting"], "training_runtime": training_runtime(),
            "out_of_fold": {"share_named": setting["share_named"],
                            "right_when_named": setting["right_when_named"]}}
    TYPE_MODEL.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(part, TYPE_MODEL, compress=3)
    report = {"protocol": "test-results/attack_types_v1/protocol.md",
              "file": TYPE_MODEL.relative_to(ROOT).as_posix(), "sha256": sha256(TYPE_MODEL),
              "bytes": TYPE_MODEL.stat().st_size, "seconds": round(seconds, 1),
              "iterations": int(pipeline.named_steps["classifier"].n_iter_),
              "weighting": choice["weighting"], "classes": classes, "lines": part["lines"]}
    (HERE / "train.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
````

- [ ] **Step 2: Lint, then run it**

Run: `venv\Scripts\python.exe -m ruff check test-results\attack_types_v1`, then
`cmd /c "venv\Scripts\python.exe test-results\attack_types_v1\train.py > test-results\attack_types_v1\train.log 2>&1"`
Expected: about 10 seconds; `train.json` shows about 1 MB and the 9 classes; `saved_models/attack_types_v1/type_model.joblib` exists.

- [ ] **Step 3: Commit**

```bash
git add test-results/attack_types_v1/train.py test-results/attack_types_v1/train.json test-results/attack_types_v1/train.log
git commit -m "test: attack-type model step 2, the type model fitted once"
```

### Task 4: Step 3 script and its dry run

**Files:**
- Create: `test-results/attack_types_v1/final_test.py`
- Scratch only: a stand-in CSV and dry-run output in the session scratchpad

**Interfaces:**
- Consumes: `train.json`, the type model (Task 3), `saved_models/run_13/stacking.joblib`, `../model_run13/fresh_run13.json`.
- Produces: `final.json` keys `dry_run`, `data`, `type_model_sha256`, `run13_confusion`, `run13_reproduced`, `all_attacks`, `caught_attacks` (each a `breakdown()`), `false_alarms` (`rows`, `types_given`), `fresh_recordings` (per file: `flows`, `flagged`, `share`, `matches_record`, `types_given`), `ship_rule`, `ship`; and `final_summary.md`.

- [ ] **Step 1: Create the script**

**Create** `test-results/attack_types_v1/final_test.py`:

````python
"""Attack-type model, step 3 (protocol.md): the one-time test.

Refuses to run if final.json exists. Checks the test file's SHA-256 and recomputes run 13's
verdicts, which must reproduce its recorded test exactly. Then names the types of the attack rows
and of run 13's false alarms, on the test file and on PC A's two fresh browsing recordings, and
applies the ship rule. Writes final.json and final_summary.md.

    python test-results/attack_types_v1/final_test.py
    python test-results/attack_types_v1/final_test.py --dry-run <stand-in csv> <output folder>

--dry-run checks the mechanics on a stand-in file and writes only to the given folder.
"""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from common import (
    COLUMNS,
    FINAL_TEST,
    FRESH,
    HERE,
    LEVELS,
    ROOT,
    RUN11_MANIFEST,
    RUN13_CONFUSION,
    RUN13_DIR,
    RUN13_MODEL,
    SHIP_NAMED,
    SHIP_RIGHT,
    TYPE_MODEL,
    breakdown,
    keep_awake,
    name_types,
    recording_flows,
    sha256,
)


def verdicts(artifact, frame):
    """Run 13's Normal (0) or Attack (1) verdicts, as the app gives them (line inside the model)."""
    return np.asarray(artifact["pipeline"].predict(frame[artifact["feature_columns"]])).astype(int)


def types_given(shown):
    counts = pd.Series(shown, dtype=object).value_counts()
    return {str(name): {"count": int(count), "level": LEVELS[str(name)]}
            for name, count in counts.items()}


def pct(value):
    return "-" if value is None else f"{value:.1%}"


def given(table):
    return ", ".join(f"{name} {item['count']}" for name, item in table.items()) or "none"


def summary_text(report):
    caught, every = report["caught_attacks"], report["all_attacks"]
    rows = [f"| {name} | {cell['rows']:,} | {pct(cell.get('named_right'))} | "
            f"{pct(cell.get('named_wrong'))} | {pct(cell.get('unclear'))} |"
            for name, cell in caught["by_type"].items()]
    fresh = [f"- {name} ({item['flagged']} of {item['flows']} flows flagged): "
             f"{given(item['types_given'])}" for name, item in report["fresh_recordings"].items()]
    verdict = "met: the app work follows" if report["ship"] else "not met: nothing ships"
    text = [
        "# Attack-type model: the one-time test", "",
        "Protocol: `protocol.md`." + (" **Dry run on a stand-in: not a result.**"
                                      if report["dry_run"] else ""), "",
        f"Run 13 reproduced its recorded test: {report['run13_reproduced']} "
        f"({report['run13_confusion']}).", "",
        "## Attacks run 13 catches", "",
        f"{caught['rows']:,} rows: {pct(caught['share_named'])} named, "
        f"{pct(caught['right_when_named'])} right when named.", "",
        "| Type | Rows | Named right | Named wrong | Unclear |", "|---|---|---|---|---|",
        *rows, "",
        f"All {every['rows']:,} attack rows: {pct(every['share_named'])} named, "
        f"{pct(every['right_when_named'])} right when named.", "",
        "## Types given to run 13's false alarms", "",
        f"- Test file ({report['false_alarms']['rows']:,} normal rows flagged): "
        f"{given(report['false_alarms']['types_given'])}",
        *fresh, "",
        "## Ship rule", "",
        f"On the attacks run 13 catches: right when named at least {SHIP_RIGHT:.0%} and at least "
        f"{SHIP_NAMED:.0%} named. **{verdict}**."]
    return "\n".join(text) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", nargs=2, metavar=("DATA", "OUT"))
    args = parser.parse_args()
    keep_awake()
    dry = args.dry_run is not None
    data_path = Path(args.dry_run[0]).resolve() if dry else FINAL_TEST
    out = Path(args.dry_run[1]) if dry else HERE
    if not dry:
        if (HERE / "final.json").exists():
            raise SystemExit("The one-time test has already run; it is not run again.")
        manifest = json.loads(RUN11_MANIFEST.read_text(encoding="utf-8"))
        if sha256(FINAL_TEST) != manifest["final_test"]["sha256"]:
            raise SystemExit("The test file differs from run 11's manifest.")
    trained = json.loads((HERE / "train.json").read_text(encoding="utf-8"))
    if sha256(TYPE_MODEL) != trained["sha256"]:
        raise SystemExit("The type model differs from train.json.")
    part = joblib.load(TYPE_MODEL)
    classes, lines, type_model = part["classes"], part["lines"], part["pipeline"]
    artifact = joblib.load(RUN13_MODEL)

    data = pd.read_csv(data_path).replace([np.inf, -np.inf], np.nan)
    label = data["label"].astype(int).to_numpy()
    verdict = verdicts(artifact, data)
    confusion = {"true_normal": int(((label == 0) & (verdict == 0)).sum()),
                 "false_alarms": int(((label == 0) & (verdict == 1)).sum()),
                 "missed": int(((label == 1) & (verdict == 0)).sum()),
                 "caught": int(((label == 1) & (verdict == 1)).sum())}
    if not dry and confusion != RUN13_CONFUSION:
        raise SystemExit(f"Run 13's verdicts do not reproduce its recorded test: {confusion}")
    shown, _ = name_types(np.asarray(type_model.predict_proba(data[COLUMNS])), classes, lines)
    truth = data["attack_cat"].astype(str).str.strip().to_numpy(dtype=object)
    attacks, caught = label == 1, (label == 1) & (verdict == 1)
    false_alarms = (label == 0) & (verdict == 1)
    on_caught = breakdown(shown[caught], truth[caught], classes)

    recorded = json.loads((RUN13_DIR / "fresh_run13.json").read_text(encoding="utf-8"))
    fresh = {}
    for path in FRESH:
        flows = recording_flows(path)
        flagged = verdicts(artifact, flows) == 1
        share = round(float(flagged.mean()), 4)
        matches = share == recorded["recordings"][path.name]["run_13"]
        if not dry and not matches:
            raise SystemExit(f"{path.name}: run 13 now flags {share}, unlike its record.")
        flagged_shown = np.array([], dtype=object)
        if flagged.any():
            flagged_proba = np.asarray(type_model.predict_proba(flows.loc[flagged, COLUMNS]))
            flagged_shown, _ = name_types(flagged_proba, classes, lines)
        fresh[path.name] = {"flows": int(len(flows)), "flagged": int(flagged.sum()),
                            "share": share, "matches_record": matches,
                            "types_given": types_given(flagged_shown)}

    ship = (on_caught["share_named"] is not None and on_caught["right_when_named"] is not None
            and on_caught["share_named"] >= SHIP_NAMED
            and on_caught["right_when_named"] >= SHIP_RIGHT)
    data_file = (data_path.relative_to(ROOT).as_posix()
                 if data_path.is_relative_to(ROOT) else str(data_path))
    report = {"protocol": "test-results/attack_types_v1/protocol.md", "dry_run": dry,
              "data": {"file": data_file, "sha256": sha256(data_path), "rows": int(len(data))},
              "type_model_sha256": trained["sha256"], "classes": classes, "lines": lines,
              "run13_confusion": confusion, "run13_reproduced": confusion == RUN13_CONFUSION,
              "all_attacks": breakdown(shown[attacks], truth[attacks], classes),
              "caught_attacks": on_caught,
              "false_alarms": {"rows": int(false_alarms.sum()),
                               "types_given": types_given(shown[false_alarms])},
              "fresh_recordings": fresh,
              "ship_rule": {"right_when_named_at_least": SHIP_RIGHT,
                            "share_named_at_least": SHIP_NAMED},
              "ship": ship}
    out.mkdir(parents=True, exist_ok=True)
    (out / "final.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out / "final_summary.md").write_text(summary_text(report), encoding="utf-8")
    print(summary_text(report))


if __name__ == "__main__":
    main()
````

- [ ] **Step 2: Lint**

Run: `venv\Scripts\python.exe -m ruff check test-results\attack_types_v1`
Expected: `All checks passed!`

- [ ] **Step 3: Build the stand-in (the hold-out rows; not reserved for the type model, results not reported)**

Run (with `<SCRATCH>` = the session scratchpad folder):
`venv\Scripts\python.exe -c "import pandas as pd; raw=pd.read_csv(r'research\dataset\raw\UNSW_NB15_training-set.csv', encoding='utf-8-sig'); ids=set(pd.read_csv(r'research\dataset\holdout_ids.csv')['id']); cols=['dur','proto','service','state','spkts','dpkts','sbytes','dbytes','rate','sload','dload','sinpkt','dinpkt','ct_dst_src_ltm','ct_dst_ltm','ct_srv_dst','attack_cat','label']; ho=raw[raw['id'].isin(ids)]; ho[cols].to_csv(r'<SCRATCH>\standin.csv', index=False); print(len(ho))"`
Expected: `15939`

- [ ] **Step 4: Dry run**

Run: `venv\Scripts\python.exe test-results\attack_types_v1\final_test.py --dry-run <SCRATCH>\standin.csv <SCRATCH>\dryrun`
Expected: the summary prints with "Dry run on a stand-in"; both fresh recordings show `"matches_record": true` in `<SCRATCH>\dryrun\final.json`; nothing is written under `test-results/attack_types_v1/` (check `git status`). If a recording does not match its record, stop and investigate before Task 5.

- [ ] **Step 5: Commit the script (before the real run)**

```bash
git add test-results/attack_types_v1/final_test.py
git commit -m "test: attack-type model step 3 script, dry-run on a stand-in before the one-time test"
```

### Task 5: The one-time test and the ship decision

**Files:**
- Output: `test-results/attack_types_v1/final.json`, `final_summary.md`, `final_test.log`

- [ ] **Step 1: Run the test once**

Run: `cmd /c "venv\Scripts\python.exe test-results\attack_types_v1\final_test.py > test-results\attack_types_v1\final_test.log 2>&1"`
Expected: exit 0; `final.json` with `"run13_reproduced": true` and a `ship` value. Never run it again: the script refuses while `final.json` exists.

- [ ] **Step 2: Commit the evidence**

```bash
git add test-results/attack_types_v1/final.json test-results/attack_types_v1/final_summary.md test-results/attack_types_v1/final_test.log
git commit -m "test: attack-type model one-time test and ship decision"
```

### Task 6: After the decision

- [ ] **If `ship` is true:** write Plan B with superpowers:writing-plans, `docs/superpowers/plans/2026-11-27-attack-types-app.md`, covering spec sections 6.4 to 6.9, 7, 8 and 10: the bundle tool and its local record; the type step in both scoring paths and the worker; the cloud migration and probe; the pages and the response guide; the docs and version; the release checks; test cycle 3 with the Testing Kanban board (cards per test case, DEF cards, fixes one by one); the switch-on steps, which wait for the last respondent. App work happens in a worktree on `feature/attack-types` outside the repository folder.
- [ ] **If `ship` is false (or step 1 stopped):** set the spec's status line to "not built: the type model did not meet its ship rule (see `test-results/attack_types_v1/`)"; append a "Result" paragraph to `test-results/attack_types_v1/protocol.md` saying attack types go to Chapter 5 with these figures; commit both. No app code is written.
- [ ] **Either way:** update the project memory (`attack-types-07-state.md`) with the result and commits.
