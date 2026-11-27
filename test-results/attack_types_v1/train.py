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
