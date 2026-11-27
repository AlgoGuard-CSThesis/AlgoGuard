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
