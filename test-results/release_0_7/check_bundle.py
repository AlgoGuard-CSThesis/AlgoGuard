"""Release 0.7 checks of the model bundle (spec 2026-11-27, section 8). Changes nothing.

    python test-results/release_0_7/check_bundle.py --data-root <repository folder> [--write <file>]

Builds the bundle in memory from saved_models/run_13/stacking.joblib and
saved_models/attack_types_v1/type_model.joblib (both git-ignored, so --data-root names the
folder that has them), then:
1. run 13 alone and the bundle, reloaded from its bytes, give identical predict_proba on the
   hold-out and the bundled samples;
2. the bundle, compressed as bundle_attack_types.py writes it, is at most 50 MiB;
3. the type step's time on batches of 1, 10 and 50 Attack rows (median and 95th percentile).
Writes bundle_checks.json next to this script; --write also saves the bundle for the 0.6.1
loading check.
"""
import argparse
import io
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
CODE_ROOT = HERE.parents[1]
sys.path.insert(0, str(CODE_ROOT))

from bundle_attack_types import MAX_BUNDLE_BYTES, build_bundle  # noqa: E402
from services.attack_types import load_type_part, name_attack_types  # noqa: E402


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-root", type=Path, default=CODE_ROOT)
    parser.add_argument("--write", type=Path)
    args = parser.parse_args()
    root = args.data_root
    detector = joblib.load(root / "saved_models" / "run_13" / "stacking.joblib")
    part = joblib.load(root / "saved_models" / "attack_types_v1" / "type_model.joblib")
    bundle = build_bundle(detector, part, {"ship": True, "check": "release_0_7"})
    buffer = io.BytesIO()
    joblib.dump(bundle, buffer, compress=3)
    content = buffer.getvalue()
    if args.write:
        args.write.write_bytes(content)
    loaded = joblib.load(io.BytesIO(content))
    columns = detector["feature_columns"]

    files = {"holdout_eval.csv": root / "research" / "dataset" / "processed" / "flow_window_v2"
             / "holdout_eval.csv"}
    files.update({path.name: path for path in sorted((CODE_ROOT / "datasets").glob("*.csv"))})
    identical = {}
    for name, path in files.items():
        frame = pd.read_csv(path).replace([np.inf, -np.inf], np.nan)
        before = detector["pipeline"].predict_proba(frame[columns])
        after = loaded["pipeline"].predict_proba(frame[columns])
        identical[name] = {"rows": int(len(frame)),
                           "identical": bool(np.array_equal(before, after))}

    found, problem = load_type_part(loaded)
    if found is None:
        raise SystemExit(f"The bundle's type part is not usable: {problem}")
    sample = pd.read_csv(CODE_ROOT / "datasets" / "algoguard_big.csv")
    rows = sample.loc[sample["label"] == "Attack", columns].to_dict("records")
    timings = {}
    for count in (1, 10, 50):
        runs = []
        for _ in range(50):
            start = time.perf_counter()
            name_attack_types(found, rows[:count], columns)
            runs.append((time.perf_counter() - start) * 1000)
        timings[str(count)] = {"median_ms": round(float(np.median(runs)), 2),
                               "p95_ms": round(float(np.percentile(runs, 95)), 2)}

    report = {
        "spec": "docs/superpowers/specs/2026-11-27-attack-types-design.md (section 8)",
        "identical_scores": identical,
        "all_identical": all(item["identical"] for item in identical.values()),
        "bundle_bytes": len(content), "bundle_mib": round(len(content) / 1024 ** 2, 2),
        "within_50_mib": len(content) <= MAX_BUNDLE_BYTES,
        "workflow_version": loaded["workflow_version"],
        "type_step_ms_by_rows": timings,
    }
    (HERE / "bundle_checks.json").write_text(json.dumps(report, indent=2) + "\n",
                                             encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
