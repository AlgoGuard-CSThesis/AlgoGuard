"""Protected model compatibility contract, checked before deserialization."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import platform
import re
from pathlib import Path

WORKFLOW_VERSION = "stacking-five-v4"
# Workflow versions a published model may carry: v3 (model 60) and v4 (training run 13 onwards).
ACCEPTED_WORKFLOW_VERSIONS = ("stacking-five-v3", "stacking-five-v4")
FEATURE_SCHEMA_VERSION = "unsw-nb15-flow-window-v2"
# The Python release that published models record (manifests and the lock identifier). Models
# load on this release or any later release of the same series (3.14): an update within 3.14
# keeps the same packages and reads the same model files. launcher_core.py and find_python.cmd
# apply the same rule when they look for a Python.
PYTHON_VERSION = "3.14.6"
LOCK_PATH = Path(__file__).with_name("requirements-model.lock")
MAX_MODEL_BYTES = 512 * 1024 * 1024


class ModelDeliveryError(RuntimeError):
    """Safe user-facing failure; never attach signed URLs or credential text."""


def locked_dependencies():
    return dict(
        line.split("==", 1)
        for raw in LOCK_PATH.read_text(encoding="utf-8").splitlines()
        if (line := raw.strip()) and not line.startswith("#")
    )


def lock_identifier():
    content = json.dumps(locked_dependencies(), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((PYTHON_VERSION + "\n" + content).encode()).hexdigest()


def python_supported(version) -> bool:
    """Python PYTHON_VERSION or a later release of the same series (3.14)."""
    series, _, first = PYTHON_VERSION.rpartition(".")
    match = re.fullmatch(rf"{re.escape(series)}\.(\d+)", str(version))
    return match is not None and int(match.group(1)) >= int(first)


def verify_runtime():
    version = platform.python_version()
    if not python_supported(version):
        raise ModelDeliveryError(
            f"Models need Python {PYTHON_VERSION} or a later 3.14; this installation runs "
            f"Python {version}. Delete the venv folder, then double-click ALGOGUARD.cmd to "
            "set AlgoGuard up again."
        )
    try:
        matches = all(
            importlib.metadata.version(name) == version
            for name, version in locked_dependencies().items()
        )
    except importlib.metadata.PackageNotFoundError:
        matches = False
    if not matches:
        raise ModelDeliveryError(
            "This installation's Python packages differ from the model's "
            "(requirements-model.lock). Press Set up in the AlgoGuard window again "
            "(or run SETUP_ALGOGUARD.cmd)."
        )


def compatibility_metadata():
    verify_runtime()
    return {
        "workflow_version": WORKFLOW_VERSION,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "python_version": PYTHON_VERSION,
        "dependency_versions": json.dumps(locked_dependencies(), sort_keys=True),
        "dependency_lock": lock_identifier(),
    }


def training_runtime():
    """Record actual producer versions without changing legacy training defaults."""
    return {
        "python": platform.python_version(),
        "dependencies": {name: importlib.metadata.version(name) for name in locked_dependencies()},
    }


def verify_artifact_contract(artifact):
    from services.flow_tracker_service import FLOW_FEATURE_COLUMNS

    runtime = artifact.get("training_runtime")
    if not (
        isinstance(runtime, dict)
        and set(runtime) == {"python", "dependencies"}
        and python_supported(runtime["python"])
        and runtime["dependencies"] == locked_dependencies()
    ):
        raise ModelDeliveryError(
            "This model was trained with a different model runtime. The maintainer must "
            "retrain it with requirements-model.lock."
        )
    columns = artifact.get("feature_columns", [])
    if len(columns) != len(FLOW_FEATURE_COLUMNS) or set(columns) != set(FLOW_FEATURE_COLUMNS):
        raise ModelDeliveryError(
            "This model does not use the supported flow features. The maintainer must "
            "retrain it on the 16 flow features."
        )


def verify_manifest(manifest):
    verify_runtime()
    expected = compatibility_metadata()
    try:
        if any(
            manifest[key] != value
            for key, value in expected.items()
            if key not in ("dependency_versions", "workflow_version")
        ):
            raise ValueError
        if manifest["workflow_version"] not in ACCEPTED_WORKFLOW_VERSIONS:
            raise ValueError
        if json.loads(manifest["dependency_versions"]) != locked_dependencies():
            raise ValueError
        if manifest["status"] not in {"active", "published", "superseded"}:
            raise ValueError
        if not re.fullmatch(r"[0-9a-f]{64}", manifest["object_sha256"]):
            raise ValueError
        if type(manifest["object_bytes"]) is not int or not (
            0 < manifest["object_bytes"] <= MAX_MODEL_BYTES
        ):
            raise ValueError
        if not re.fullmatch(
            r"releases/[0-9a-f-]{36}/[0-9a-f]{64}\.joblib", manifest["object_path"]
        ):
            raise ValueError
        for key in ("manifest_id", "model_id", "deployment_id"):
            if type(manifest[key]) is not int or not 0 < manifest[key] < 2**63:
                raise ValueError
    except (KeyError, ValueError, TypeError):
        raise ModelDeliveryError(
            "The published model does not match this version of AlgoGuard. Ask your "
            "administrator for the current AlgoGuard package."
        ) from None
