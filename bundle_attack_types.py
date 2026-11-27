"""Build the release 0.7 model bundle: run 13's detector unchanged plus the attack-type part.

    venv\\Scripts\\python.exe bundle_attack_types.py --model-id 72

Checks the type model against test-results/attack_types_v1/train.json and final.json (the ship
rule must be met), adds the part to the detector's artifact, writes
saved_models/attack_types_v1/bundle_model_<id>.joblib (at most 50 MiB, the cloud's file limit)
and records it as a new local model with the detector's run, workflow version and metrics, so
that publish_model.py --model-id <new id> publishes it. Maintainer tool; never part of the
analyst package.
"""

import argparse
import hashlib
import json
from pathlib import Path
from uuid import uuid4

import joblib

from services.attack_types import load_type_part
from services.database_service import get_connection, get_model_result, utc_now

ROOT = Path(__file__).resolve().parent
EVIDENCE = ROOT / "test-results" / "attack_types_v1"
TYPE_MODEL = ROOT / "saved_models" / "attack_types_v1" / "type_model.joblib"
MAX_BUNDLE_BYTES = 50 * 1024 * 1024


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_evidence(evidence, type_model):
    """The one-time test's result, if it met the ship rule for exactly this type model."""
    trained = json.loads((Path(evidence) / "train.json").read_text(encoding="utf-8"))
    final = json.loads((Path(evidence) / "final.json").read_text(encoding="utf-8"))
    if not final.get("ship"):
        raise SystemExit("The type model's one-time test did not meet its ship rule.")
    if sha256(type_model) != trained["sha256"]:
        raise SystemExit("The type model file differs from the one that was tested.")
    return final


def build_bundle(detector, part, figures):
    """A copy of the detector's artifact with the attack-type part added (detector unchanged)."""
    bundle = dict(detector)
    bundle["attack_types"] = {**part, "figures": figures}
    found, problem = load_type_part(bundle)
    if found is None:
        raise SystemExit(problem or "The attack-type part is missing.")
    return bundle


def record_bundle(model_id, bundle_path):
    """A new local model row: the detector's record with the bundle's file. Returns its id."""
    with get_connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO detection_model (
                run_id, model_name, model_type, version, training_date,
                accuracy, precision_score, recall, f1_score, specificity,
                fpr, roc_auc, cpu_usage, ram_usage, training_time, model_size,
                evaluation_status, error_message, artifact_path, is_recommended, is_deployed
            )
            SELECT run_id, model_name, model_type, version, ?,
                   accuracy, precision_score, recall, f1_score, specificity,
                   fpr, roc_auc, cpu_usage, ram_usage, training_time, model_size,
                   evaluation_status, error_message, ?, 0, 0
            FROM detection_model WHERE model_id = ?
            """,
            (utc_now(), str(bundle_path), model_id),
        )
        if cursor.rowcount != 1:
            raise SystemExit(f"Model {model_id} is not in the local training store.")
        return cursor.lastrowid


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build and record the release 0.7 bundle.")
    parser.add_argument("--model-id", type=int, required=True,
                        help="the detector's local model (run 13's Stacking Ensemble is 72)")
    args = parser.parse_args(argv)
    model = get_model_result(args.model_id)
    if not model or not model.get("artifact_path"):
        raise SystemExit(f"Model {args.model_id} has no artifact in the local training store.")
    final = check_evidence(EVIDENCE, TYPE_MODEL)
    target = TYPE_MODEL.parent / f"bundle_model_{args.model_id}.joblib"
    if target.exists():
        raise SystemExit(f"{target} already exists; delete it to build the bundle again.")
    detector = joblib.load(model["artifact_path"])
    if "attack_types" in detector:
        raise SystemExit("This model already carries attack types.")
    part = joblib.load(TYPE_MODEL)
    figures = {"out_of_fold": part.get("out_of_fold"), "ship": True,
               "test": {key: final["caught_attacks"][key]
                        for key in ("share_named", "right_when_named")}}
    joblib.dump(build_bundle(detector, part, figures), target, compress=3)
    size = target.stat().st_size
    if size > MAX_BUNDLE_BYTES:
        target.unlink()
        raise SystemExit("The bundle is larger than 50 MiB, the cloud's file limit.")
    new_id = record_bundle(args.model_id, target)
    print(f"Bundle {target} ({size / 1024 ** 2:.1f} MiB) recorded as local model {new_id}.")
    print(f"Publish it with: python publish_model.py --model-id {new_id} "
          f"--publication-id {uuid4()} --yes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
