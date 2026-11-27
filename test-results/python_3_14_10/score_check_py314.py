"""Model 72 (training run 13's artifact) scored on fixed rows, run once under Python 3.14.6 and
once under 3.14.10; compare_scores.py then checks that both runs gave identical probabilities.

Usage: python score_check_py314.py <AlgoGuard code folder> <output .npz>
"""
import hashlib
import json
import platform
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

code_root, out = Path(sys.argv[1]), Path(sys.argv[2])
sys.path.insert(0, str(code_root))
import model_runtime  # noqa: E402  (the fixed contract, from the code folder)

repo = Path(r"C:\Users\sanmi\AlgoGuard")
model_path = repo / "saved_models" / "run_13" / "stacking.joblib"
artifact = joblib.load(model_path)
model_runtime.verify_runtime()
model_runtime.verify_artifact_contract(artifact)
columns = artifact["feature_columns"]
summary = {
    "python": platform.python_version(),
    "model_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
    "model_made_with": artifact["training_runtime"]["python"],
}
arrays = {}
for name, path in [("algoguard_big", repo / "datasets" / "algoguard_big.csv"),
                   ("training_set", repo / "datasets" / "training_set" / "run13_training_set.csv")]:
    frame = pd.read_csv(path).replace([np.inf, -np.inf], np.nan)
    proba = artifact["pipeline"].predict_proba(frame[columns])
    arrays[name] = proba
    summary[name] = {"rows": len(frame), "attack": int((proba[:, 1] >= 0.5).sum())}
np.savez(out, **arrays)
print(json.dumps(summary))
