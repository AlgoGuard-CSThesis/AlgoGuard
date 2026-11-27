"""Switch-on preparation: check the real 0.7 bundle (local model 97) before it is published.

    venv\\Scripts\\python.exe test-results\\release_0_7\\check_real_bundle.py <repository folder>
        <tested bundle> <out json>

Local only, no cloud connection; changes nothing. <tested bundle> is the file that
check_bundle.py --write saved for the clean installs and the browser walks.
1. publish_model.py's own checks that run before any cloud write (quality gate, size, stacking
   artifact, runtime contract, workflow version against the training record);
2. run 13 alone and the bundle give identical predict_proba on the hold-out and the sample files;
3. the type part loads, and names the sample's Attack rows exactly as the tested bundle does.
"""
import hashlib
import io
import json
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve()
TESTED = Path(sys.argv[2])
OUT = Path(sys.argv[3])
sys.path.insert(0, str(ROOT))

import joblib  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from model_runtime import MAX_MODEL_BYTES, verify_artifact_contract  # noqa: E402
from publish_model import publication_metadata  # noqa: E402
from services.attack_types import load_type_part, name_attack_frame  # noqa: E402
from services.database_service import get_model_result  # noqa: E402
from services.deployment_service import (  # noqa: E402
    _validate_stacking_artifact,
    stacking_deployment_eligibility,
)

MODEL_ID = 97
report = {"local_model": MODEL_ID}
model = get_model_result(MODEL_ID)
path = Path(model["artifact_path"])
report["artifact_path"] = str(path.relative_to(ROOT))
report["record"] = {key: model.get(key) for key in
                    ("run_id", "model_name", "version", "f1_score", "accuracy", "roc_auc")}

eligible, reason = stacking_deployment_eligibility(model)
content = path.read_bytes()
artifact = joblib.load(io.BytesIO(content))
_validate_stacking_artifact(artifact)
verify_artifact_contract(artifact)
metadata = publication_metadata(artifact, model)
report["publish_prechecks"] = {
    "eligible": eligible, "reason": reason,
    "bytes": len(content), "within_limit": 0 < len(content) <= MAX_MODEL_BYTES,
    "sha256": hashlib.sha256(content).hexdigest(),
    "workflow_version": metadata["workflow_version"],
    "python_version": metadata["python_version"],
    "training_runtime": artifact.get("training_runtime", {}).get("python"),
}

detector = joblib.load(ROOT / "saved_models" / "run_13" / "stacking.joblib")
columns = detector["feature_columns"]
files = {"holdout_eval.csv": ROOT / "research" / "dataset" / "processed" / "flow_window_v2"
         / "holdout_eval.csv"}
files.update({p.name: p for p in sorted((ROOT / "datasets").glob("*.csv"))})
identical = {}
for name, csv in files.items():
    frame = pd.read_csv(csv).replace([np.inf, -np.inf], np.nan)
    before = detector["pipeline"].predict_proba(frame[columns])
    after = artifact["pipeline"].predict_proba(frame[columns])
    identical[name] = {"rows": int(len(frame)), "identical": bool(np.array_equal(before, after))}
report["identical_scores"] = identical
report["all_identical"] = all(item["identical"] for item in identical.values())

part, problem = load_type_part(artifact)
tested_part, tested_problem = load_type_part(joblib.load(TESTED))
sample = pd.read_csv(ROOT / "datasets" / "algoguard_big.csv").replace([np.inf, -np.inf], np.nan)
attacks = sample.loc[sample["label"] == "Attack", columns]
named = name_attack_frame(part, attacks)
named_tested = name_attack_frame(tested_part, attacks)
report["type_part"] = {
    "loads": part is not None, "problem": problem, "tested_loads": tested_part is not None,
    "attack_rows": int(len(attacks)), "same_types_as_tested_bundle": named == named_tested,
    "figures": artifact["attack_types"].get("figures", {}).get("test"),
}
counts = pd.Series([item["attack_type"] for item in named]).value_counts().to_dict()
report["type_part"]["types_given"] = {key: int(value) for key, value in counts.items()}

OUT.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
print(json.dumps(report, indent=2, default=str))
