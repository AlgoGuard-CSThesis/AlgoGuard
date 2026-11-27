"""Release 0.7: the maintainer builds the bundle from run 13 and the tested type model."""

import io
import json

import joblib
import pytest

import bundle_attack_types as tool
from services.attack_types import load_type_part
from services.database_service import get_connection, get_model_result


@pytest.fixture
def parts(typed_artifact_bytes):
    artifact = joblib.load(io.BytesIO(typed_artifact_bytes))
    part = artifact.pop("attack_types")
    return artifact, part


def test_the_bundle_keeps_the_detector_and_adds_the_part(parts):
    detector, part = parts
    bundle = tool.build_bundle(detector, part, {"ship": True})
    assert bundle["pipeline"] is detector["pipeline"]
    assert bundle["workflow_version"] == detector["workflow_version"]
    found, problem = load_type_part(bundle)
    assert problem is None and found is not None and found["figures"] == {"ship": True}
    assert "attack_types" not in detector


def test_an_invalid_part_is_refused(parts):
    detector, part = parts
    with pytest.raises(SystemExit, match="lines"):
        tool.build_bundle(detector, {**part, "lines": {"Exploits": 2.0}}, {})


def test_the_evidence_must_say_ship_and_match_the_model(tmp_path, parts):
    _, part = parts
    model = tmp_path / "type_model.joblib"
    joblib.dump(part, model)
    (tmp_path / "train.json").write_text(json.dumps({"sha256": tool.sha256(model)}))
    (tmp_path / "final.json").write_text(json.dumps({"ship": False}))
    with pytest.raises(SystemExit, match="ship rule"):
        tool.check_evidence(tmp_path, model)
    (tmp_path / "final.json").write_text(json.dumps({"ship": True}))
    assert tool.check_evidence(tmp_path, model)["ship"] is True
    (tmp_path / "train.json").write_text(json.dumps({"sha256": "0" * 64}))
    with pytest.raises(SystemExit, match="differs"):
        tool.check_evidence(tmp_path, model)


def test_the_bundle_is_recorded_as_a_new_local_model(trained_bundle, tmp_path):
    with get_connection() as connection:
        model_id = connection.execute(
            "SELECT model_id FROM detection_model WHERE run_id = ? AND model_name = ?",
            (trained_bundle["run_id"], "Stacking Ensemble")).fetchone()[0]
    path = tmp_path / "bundle.joblib"
    new_id = tool.record_bundle(model_id, path)
    try:
        original, copy = get_model_result(model_id), get_model_result(new_id)
        assert original is not None and copy is not None
        assert new_id != model_id and copy["artifact_path"] == str(path)
        for key in ("run_id", "model_name", "version", "accuracy", "f1_score", "roc_auc",
                    "evaluation_status"):
            assert copy[key] == original[key], key
        assert copy["is_deployed"] == 0 and copy["is_recommended"] == 0
    finally:
        # The training records are shared by the session's tests (one run, six models).
        with get_connection() as connection:
            connection.execute("DELETE FROM detection_model WHERE model_id = ?", (new_id,))


def test_an_unknown_model_cannot_be_recorded(trained_bundle, tmp_path):
    with pytest.raises(SystemExit, match="not in the local training store"):
        tool.record_bundle(999_999, tmp_path / "bundle.joblib")


def test_an_oversized_bundle_is_refused_and_removed(tmp_path, parts, monkeypatch):
    """TC3-26: nothing over the cloud's file limit is written or recorded."""
    detector, part = parts
    detector_path, model_path = tmp_path / "detector.joblib", tmp_path / "type_model.joblib"
    joblib.dump(detector, detector_path)
    joblib.dump(part, model_path)
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "train.json").write_text(json.dumps({"sha256": tool.sha256(model_path)}))
    (evidence / "final.json").write_text(json.dumps({
        "ship": True, "caught_attacks": {"share_named": 0.677, "right_when_named": 0.877}}))
    monkeypatch.setattr(tool, "EVIDENCE", evidence)
    monkeypatch.setattr(tool, "TYPE_MODEL", model_path)
    monkeypatch.setattr(tool, "MAX_BUNDLE_BYTES", 1024)
    monkeypatch.setattr(tool, "get_model_result",
                        lambda model_id: {"artifact_path": str(detector_path)})
    recorded = []
    monkeypatch.setattr(tool, "record_bundle", lambda *args: recorded.append(args))
    with pytest.raises(SystemExit, match="larger than 50 MiB"):
        tool.main(["--model-id", "72"])
    assert not (tmp_path / "bundle_model_72.joblib").exists() and not recorded
