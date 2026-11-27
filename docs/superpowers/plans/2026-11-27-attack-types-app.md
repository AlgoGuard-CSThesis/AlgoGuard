# Attack Types in the App (Plan B) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Release 0.7: show the attack type of each Attack flow and a response guide, store the type in the cloud, ship the type model inside the model bundle, then test the release in test cycle 3 with the Testing Kanban board and fix its defects one by one.

**Architecture:** `services/attack_types.py` validates the bundle's `attack_types` part and names types; `scoring_service.score_batch` adds the type step to both live scoring paths (in-process and the inference worker); `simulation_service.predict_with_artifact` adds it to Manual Prediction; `services/response_guide.py` turns a type and its endpoints into advice; a migration adds six nullable `prediction` columns, behind a client probe; `bundle_attack_types.py` (maintainer) builds and records the bundle. Run 13's detector is never changed.

**Tech Stack:** Python 3.14.6, Flask/Jinja, scikit-learn, pandas, PostgreSQL (Supabase migrations), pytest, ruff, pyright (`npm run typecheck`), node test runner.

**Spec:** `docs/superpowers/specs/2026-11-27-attack-types-design.md`. Plan A result: `test-results/attack_types_v1/final_summary.md` (ship rule met; commit 2158dc5).

## Global Constraints

- Types: `Analysis, Backdoor, DoS, Exploits, Fuzzers, Generic, Reconnaissance, Shellcode, Worms` (this order); shown value is one of them or `Unclear`; part version and policy `attack-types-v1`.
- Response levels: 1 Reconnaissance, Analysis, Fuzzers, DoS, Generic; 2 Exploits, Shellcode; 3 Backdoor, Worms. "Unclear" gives level 2, never 3.
- The type step never changes a verdict; a failure leaves the flow untyped and is logged once per monitoring session.
- `workflow_version` stays `stacking-five-v4`; `requirements-model.lock` unchanged; no new packages.
- Cloud fields: `attack_type`, `attack_type_guess_1`, `attack_type_p1`, `attack_type_guess_2`, `attack_type_p2`, `attack_type_policy`; sent only after the probe confirms them.
- AlgoGuard never runs a firewall or network command; it only shows one.
- Work in the worktree `C:\Users\sanmi\AlgoGuard-attack-types` on branch `feature/attack-types`. Never touch the hosted pilot, the repository folder's running app, PC B, or push, before Alec says so and the last respondent is done.
- Commit messages: no AI attribution line. Line length 100 (ruff E, F, W, I).
- Two refinements of spec 6.8 and 6.4, recorded in the spec by Task 1: the outside address is the flow's only public (global) IPv4 endpoint, else no command; "types unavailable" shows on the Live Monitor and Manual Prediction (which load the model), not the Dashboard.

## File Structure

| File | Responsibility |
|---|---|
| `services/attack_types.py` (new) | The part's constants, validation (`load_type_part`), naming (`name_attack_types`, `name_attack_frame`) |
| `services/scoring_service.py` | `score_batch`: detector verdicts plus type fields and the type error |
| `services/inference_worker.py` | Carries the type part to the child; replies with `score_batch` |
| `services/response_guide.py` (new) | Levels, steps, unclear rule, outside address, firewall command text, cloud addresses |
| `services/simulation_service.py` | Manual Prediction's type step |
| `cloud_monitor.py` | Probe, `flow_event` type fields, monitor loop wiring, feed fields |
| `cloud_repository.py` | `attack_types_supported()` probe |
| `cloud_app.py` | Manual Prediction, Alerts (type column, filter, guide), Dashboard, Reports |
| `templates/_attack_type.html` (new), `templates/_response_guide.html` (new) | Type label and guide macros |
| `templates/monitor.html`, `alerts.html`, `simulation.html`, `dashboard.html`, `report_detail.html` | Type column, guide |
| `static/legacy-ui.css` | Type badge and guide styles |
| `supabase/migrations/20261127010000_attack_types.sql` (new) | Columns, check, `normalize_flow`, `store_flow_batch`, `alert_detail` |
| `tests/fake_supabase.py`, `tests/cloud_support.py`, `tests/conftest.py` | Fake cloud knows the type fields; typed test artifact; `typed_cloud` fixture |
| `bundle_attack_types.py` (new, maintainer) | Builds the bundle, records it locally |
| `app_version.py`, `README.md`, `docs/*.md`, `ALGOGUARD_USER_MANUAL.txt` | 0.7.0 and docs |
| `tests/test_attack_types.py`, `tests/test_response_guide.py`, `tests/test_bundle_attack_types.py` (new) | Unit tests |

---

### Task 1: Worktree, baseline and spec refinements

**Files:**
- Create: worktree `C:\Users\sanmi\AlgoGuard-attack-types` (branch `feature/attack-types` from main)
- Modify: `docs/superpowers/specs/2026-11-27-attack-types-design.md` (sections 6.4, 6.8: the two refinements)

- [ ] **Step 1: Create the worktree with junctions to the shared venv and node_modules**

```powershell
git worktree add -b feature/attack-types C:\Users\sanmi\AlgoGuard-attack-types main
New-Item -ItemType Junction -Path C:\Users\sanmi\AlgoGuard-attack-types\venv -Target C:\Users\sanmi\AlgoGuard\venv
New-Item -ItemType Junction -Path C:\Users\sanmi\AlgoGuard-attack-types\node_modules -Target C:\Users\sanmi\AlgoGuard\node_modules
```
Do not copy `.env` (hosted pilot settings). Only `.env.supabase.local` is copied, later, for the integration lane (local stack).

- [ ] **Step 2: Baseline in the worktree**

Run (in the worktree): `venv\Scripts\python.exe -m pytest -q -x` then `venv\Scripts\python.exe -m ruff check .`
Expected: all pass (about 778 passed; a launcher Tk test may skip).

- [ ] **Step 3: Record the refinements in the spec**

In 6.4 replace "If the part is missing or invalid, the detector runs without types and the Dashboard says types are unavailable." with "If the part is missing or invalid, the detector runs without types, and the Live Monitor and Manual Prediction say that attack types are not available with this model." In 6.8 replace the "outside address" bullet with "**The outside address** is the flow's only public (global) IPv4 endpoint: behind a router this PC's own address is private, so the other one is outside. If neither or both endpoints are public, the guide shows both and offers no command." In section 7 replace "the Dashboard says types are unavailable" with "the Live Monitor and Manual Prediction say types are unavailable".

- [ ] **Step 4: Commit**

```bash
git add docs/superpowers/specs/2026-11-27-attack-types-design.md docs/superpowers/plans/2026-11-27-attack-types-app.md
git commit -m "docs: attack-type app plan and two refinements of the design"
```

### Task 2: The type part (`services/attack_types.py`)

**Files:**
- Create: `services/attack_types.py`
- Create: `tests/test_attack_types.py`
- Modify: `tests/cloud_support.py` (add `typed_artifact`)

**Interfaces:**
- Produces: `TYPE_PART_VERSION = "attack-types-v1"`, `TYPE_POLICY = "attack-types-v1"`, `ATTACK_TYPES` (tuple of 9), `UNCLEAR = "Unclear"`, `TYPE_FIELDS` (tuple of the 6 field names), `UNAVAILABLE` (message); `load_type_part(artifact) -> tuple[dict | None, str | None]`; `name_attack_frame(part, frame) -> list[dict]`; `name_attack_types(part, rows, feature_columns) -> list[dict]` (each dict has the 6 fields).
- Produces (tests): `typed_artifact(artifact_bytes, lines=None) -> bytes` in `tests/cloud_support.py`: the artifact plus a prior-only type part (Exploits 0.51, DoS 0.20, others 0.04); default lines `{"Exploits": 0.40, "Fuzzers": 0.30}`.

- [ ] **Step 1: Write the failing tests**

```python
"""Release 0.7: the bundle's attack-type part and how flows are named (spec 6.1, 6.4)."""

import numpy as np
import pandas as pd
import pytest
from sklearn.dummy import DummyClassifier
from sklearn.pipeline import Pipeline

from services.attack_types import (
    ATTACK_TYPES,
    TYPE_FIELDS,
    TYPE_PART_VERSION,
    UNCLEAR,
    load_type_part,
    name_attack_types,
)

COLUMNS = ["dur", "proto"]


def prior_part(counts, lines):
    labels = [name for name in ATTACK_TYPES for _ in range(counts.get(name, 4))]
    frame = pd.DataFrame({"dur": [0.0] * len(labels), "proto": ["tcp"] * len(labels)})
    pipeline = Pipeline([("classifier", DummyClassifier(strategy="prior"))]).fit(frame, labels)
    return {"version": TYPE_PART_VERSION, "pipeline": pipeline, "classes": list(ATTACK_TYPES),
            "lines": lines}


def test_a_bundle_without_a_part_has_no_types_and_no_problem():
    assert load_type_part({"pipeline": object()}) == (None, None)


def test_a_valid_part_is_returned():
    part = prior_part({"Exploits": 50, "DoS": 20}, {"Exploits": 0.4})
    assert load_type_part({"attack_types": part}) == (part, None)


@pytest.mark.parametrize("change", [
    {"version": "attack-types-v0"},
    {"classes": list(ATTACK_TYPES)[:8]},
    {"lines": {"Exploits": 1.5}},
    {"lines": {"Phishing": 0.5}},
    {"lines": {"Exploits": True}},
    {"pipeline": None},
])
def test_an_invalid_part_is_reported_not_used(change):
    part = {**prior_part({"Exploits": 50}, {"Exploits": 0.4}), **change}
    found, problem = load_type_part({"attack_types": part})
    assert found is None and problem


def test_the_most_likely_type_is_named_when_it_reaches_its_line():
    part = prior_part({"Exploits": 50, "DoS": 20}, {"Exploits": 0.4})
    named = name_attack_types(part, [[1.0, "tcp"], [2.0, "udp"]], COLUMNS)
    assert len(named) == 2 and set(named[0]) == set(TYPE_FIELDS)
    first = named[0]
    assert first["attack_type"] == "Exploits" == first["attack_type_guess_1"]
    assert first["attack_type_guess_2"] == "DoS"
    assert first["attack_type_p1"] == pytest.approx(50 / 98)
    assert first["attack_type_p2"] == pytest.approx(20 / 98)
    assert first["attack_type_policy"] == TYPE_PART_VERSION


def test_below_its_line_or_without_a_line_the_type_is_unclear():
    high_line = prior_part({"Exploits": 50, "DoS": 20}, {"Exploits": 0.9})
    no_line = prior_part({"Exploits": 50, "DoS": 20}, {"Fuzzers": 0.3})
    for part in (high_line, no_line):
        named = name_attack_types(part, [[1.0, "tcp"]], COLUMNS)[0]
        assert named["attack_type"] == UNCLEAR
        assert (named["attack_type_guess_1"], named["attack_type_guess_2"]) == ("Exploits", "DoS")


def test_no_rows_give_no_names():
    assert name_attack_types(prior_part({}, {}), [], COLUMNS) == []


def test_probabilities_are_plain_floats_in_order():
    named = name_attack_types(prior_part({"Exploits": 50, "DoS": 20}, {}), [[1.0, "tcp"]],
                              COLUMNS)[0]
    assert isinstance(named["attack_type_p1"], float) and not isinstance(
        named["attack_type_p1"], np.floating)
    assert named["attack_type_p1"] >= named["attack_type_p2"]
```

- [ ] **Step 2: Run them to see them fail**

Run: `venv\Scripts\python.exe -m pytest tests/test_attack_types.py -q`
Expected: FAIL (`No module named 'services.attack_types'`).

- [ ] **Step 3: Implement**

```python
"""Attack types (release 0.7, spec 2026-11-27 sections 6.1 and 6.4).

The model bundle may carry an ``attack_types`` part beside the detector: a scikit-learn pipeline
that gives the nine UNSW-NB15 attack types' probabilities, and a line per nameable type. A flow
the detector calls Attack is named with its most likely type when that probability reaches the
type's line, otherwise "Unclear". The part never changes a verdict, and a bundle without it (or
with an invalid one) runs without types. Kept free of database and web imports: the inference
process loads it.
"""

import math

import pandas as pd

TYPE_PART_VERSION = "attack-types-v1"
TYPE_POLICY = "attack-types-v1"
ATTACK_TYPES = ("Analysis", "Backdoor", "DoS", "Exploits", "Fuzzers", "Generic",
                "Reconnaissance", "Shellcode", "Worms")
UNCLEAR = "Unclear"
TYPE_FIELDS = ("attack_type", "attack_type_guess_1", "attack_type_p1", "attack_type_guess_2",
               "attack_type_p2", "attack_type_policy")
UNAVAILABLE = "Attack types are not available with this model."


def load_type_part(artifact):
    """``(part, None)`` if valid, ``(None, None)`` if absent, ``(None, reason)`` if invalid."""
    part = artifact.get("attack_types") if isinstance(artifact, dict) else None
    if part is None:
        return None, None
    reason = _problem(part)
    return (None, reason) if reason else (part, None)


def _problem(part):
    if not isinstance(part, dict):
        return "The attack-type part has an invalid format."
    if part.get("version") != TYPE_PART_VERSION:
        return "The attack-type part has an unknown version."
    if list(part.get("classes") or []) != list(ATTACK_TYPES):
        return "The attack-type part does not name the nine attack types."
    pipeline = part.get("pipeline")
    fitted = [str(name) for name in getattr(pipeline, "classes_", [])]
    if not hasattr(pipeline, "predict_proba") or fitted != list(ATTACK_TYPES):
        return "The attack-type model is missing or does not match its types."
    lines = part.get("lines")
    if not isinstance(lines, dict) or not all(
            name in ATTACK_TYPES and isinstance(line, (int, float))
            and not isinstance(line, bool) and math.isfinite(line) and 0 <= line <= 1
            for name, line in lines.items()):
        return "The attack-type lines are invalid."
    return None


def name_attack_frame(part, frame):
    """The six type fields for each row of ``frame`` (rows the detector called Attack)."""
    if len(frame) == 0:
        return []
    classes = list(part["classes"])
    named = []
    for row in part["pipeline"].predict_proba(frame):
        first, second = sorted(range(len(classes)), key=lambda index: -row[index])[:2]
        top, p1 = classes[first], float(row[first])
        line = part["lines"].get(top)
        named.append({
            "attack_type": top if line is not None and p1 >= line else UNCLEAR,
            "attack_type_guess_1": top, "attack_type_p1": p1,
            "attack_type_guess_2": classes[second], "attack_type_p2": float(row[second]),
            "attack_type_policy": TYPE_POLICY,
        })
    return named


def name_attack_types(part, rows, feature_columns):
    """``name_attack_frame`` for flow rows given as lists or dicts in ``feature_columns``."""
    if not rows:
        return []
    return name_attack_frame(part, pd.DataFrame(rows, columns=list(feature_columns)))
```

- [ ] **Step 4: Run them to see them pass**

Run: `venv\Scripts\python.exe -m pytest tests/test_attack_types.py -q`
Expected: PASS.

- [ ] **Step 5: Add the typed test artifact helper**

Append to `tests/cloud_support.py`:

```python
def typed_artifact(artifact_bytes, lines=None):
    """The test Stacking artifact plus a prior-only attack-type part (release 0.7).

    Every Attack flow gets Exploits 0.51 and DoS 0.20 as its two closest types, so a line of
    0.40 for Exploits names it and a line above 0.51 leaves it unclear.
    """
    import io

    import joblib
    from sklearn.dummy import DummyClassifier
    from sklearn.pipeline import Pipeline

    from services.attack_types import ATTACK_TYPES, TYPE_PART_VERSION

    artifact = joblib.load(io.BytesIO(artifact_bytes))
    counts = {"Exploits": 50, "DoS": 20}
    labels = [name for name in ATTACK_TYPES for _ in range(counts.get(name, 4))]
    frame = pd.DataFrame({column: [0] * len(labels) for column in artifact["feature_columns"]})
    pipeline = Pipeline([("classifier", DummyClassifier(strategy="prior"))]).fit(frame, labels)
    artifact["attack_types"] = {
        "version": TYPE_PART_VERSION, "pipeline": pipeline, "classes": list(ATTACK_TYPES),
        "lines": lines if lines is not None else {"Exploits": 0.40, "Fuzzers": 0.30},
    }
    buffer = io.BytesIO()
    joblib.dump(artifact, buffer)
    return buffer.getvalue()
```

And in `tests/conftest.py`, after the `cloud` fixture:

```python
@pytest.fixture(scope="session")
def typed_artifact_bytes(stacking_artifact_bytes):
    from tests.cloud_support import typed_artifact

    return typed_artifact(stacking_artifact_bytes)


@pytest.fixture
def typed_cloud(tmp_path, typed_artifact_bytes, fast_replay):
    from tests.cloud_support import make_cloud

    environment = make_cloud(tmp_path, typed_artifact_bytes)
    yield environment
    environment.services.close()
    environment.fake.stop()
```

- [ ] **Step 6: Lint and commit**

Run: `venv\Scripts\python.exe -m ruff check services tests` — Expected: `All checks passed!`

```bash
git add services/attack_types.py tests/test_attack_types.py tests/cloud_support.py tests/conftest.py
git commit -m "feat: the model bundle's attack-type part, its checks and how flows are named"
```

### Task 3: The type step in live scoring and the inference worker

**Files:**
- Modify: `services/scoring_service.py` (add `score_batch`)
- Modify: `services/inference_worker.py` (carry the part; reply with `score_batch`)
- Modify: `tests/test_inference_worker.py`
- Test: `tests/test_attack_types.py` (add `score_batch` tests)

**Interfaces:**
- Consumes: `name_attack_types` (Task 2).
- Produces: `score_batch(pipeline, rows, feature_columns, types=None) -> (verdicts, type_fields, elapsed_ms, type_error)`; `InferenceWorker(pipeline, feature_columns, types=None)`, `.score(rows)` returns the `score_batch` tuple; `LiveScorer(pipeline, feature_columns, score_here, types=None)` where `score_here(pipeline, rows, feature_columns, types)`.

- [ ] **Step 1: Write the failing tests** (append to `tests/test_attack_types.py`)

```python
def test_score_batch_types_attack_rows_only_and_keeps_the_verdicts(stacking_for_types):
    from services.scoring_service import score_batch, score_rows

    pipeline, columns, rows, part = stacking_for_types
    verdicts, type_fields, elapsed_ms, type_error = score_batch(pipeline, rows, columns, part)
    assert verdicts == score_rows(pipeline, rows, columns)[0]
    assert type_error is None and elapsed_ms >= 0
    for (predicted, _, _), fields in zip(verdicts, type_fields):
        assert (fields is not None) == (predicted == 1)
    assert any(fields for fields in type_fields)


def test_score_batch_without_a_part_types_nothing(stacking_for_types):
    from services.scoring_service import score_batch

    pipeline, columns, rows, _ = stacking_for_types
    _, type_fields, _, type_error = score_batch(pipeline, rows, columns, None)
    assert type_fields == [None] * len(rows) and type_error is None


def test_a_failing_type_step_leaves_flows_untyped_not_lost(stacking_for_types):
    from services.scoring_service import score_batch, score_rows

    pipeline, columns, rows, part = stacking_for_types
    broken = {**part, "pipeline": None}
    verdicts, type_fields, _, type_error = score_batch(pipeline, rows, columns, broken)
    assert verdicts == score_rows(pipeline, rows, columns)[0]
    assert type_fields == [None] * len(rows) and "AttributeError" in type_error
```

And the fixture, in `tests/conftest.py`:

```python
@pytest.fixture(scope="session")
def stacking_for_types(typed_artifact_bytes):
    import io

    import joblib

    from tests.cloud_support import attack_rows

    artifact = joblib.load(io.BytesIO(typed_artifact_bytes))
    columns = artifact["feature_columns"]
    rows = [[row[column] for column in columns] for row in attack_rows(30)]
    return artifact["pipeline"], columns, rows, artifact["attack_types"]
```

Update `tests/test_inference_worker.py`: in the first test use `verdicts, _, elapsed_ms, _ = worker.score(rows)`; build `LiveScorer(pipeline, columns, score_batch)` (import `score_batch`) in the two others; and add:

```python
def test_the_inference_process_names_attack_types(stacking_for_types):
    pipeline, columns, rows, part = stacking_for_types
    worker = InferenceWorker(pipeline, columns, part)
    try:
        assert worker.score(rows)[:2] == score_batch(pipeline, rows, columns, part)[:2]
    finally:
        worker.close()
```

- [ ] **Step 2: Run them to see them fail**

Run: `venv\Scripts\python.exe -m pytest tests/test_attack_types.py tests/test_inference_worker.py -q`
Expected: FAIL (`cannot import name 'score_batch'`).

- [ ] **Step 3: Implement `score_batch`** (append to `services/scoring_service.py`; add `from services.attack_types import name_attack_types` to its imports)

```python
def score_batch(pipeline, rows, feature_columns, types=None):
    """``score_rows`` plus the attack type of each Attack row (release 0.7).

    Returns ``(verdicts, type_fields, elapsed_ms, type_error)``. ``type_fields`` has one entry
    per row: the six type fields for an Attack row when ``types`` is a valid type part, else
    ``None``. A failing type step leaves every entry ``None`` and says why in ``type_error``;
    the verdicts are never touched. ``elapsed_ms`` covers both models.
    """
    verdicts, elapsed_ms = score_rows(pipeline, rows, feature_columns)
    type_fields, type_error = [None] * len(verdicts), None
    attacks = [index for index, verdict in enumerate(verdicts) if verdict[0] == 1]
    if types is not None and attacks:
        start = time.perf_counter()
        try:
            named = name_attack_types(types, [rows[index] for index in attacks], feature_columns)
            for index, fields in zip(attacks, named):
                type_fields[index] = fields
        except Exception as error:  # the type step never costs a verdict
            type_fields, type_error = [None] * len(verdicts), f"{type(error).__name__}: {error}"
        elapsed_ms += (time.perf_counter() - start) * 1000
    return verdicts, type_fields, elapsed_ms, type_error
```

- [ ] **Step 4: Carry the part in the worker** (`services/inference_worker.py`)

- `InferenceWorker.__init__(self, pipeline, feature_columns, types=None)`: send `(pipeline, list(feature_columns), types)`.
- `InferenceWorker.score` docstring: "Same result as ``scoring_service.score_batch``: verdicts, type fields, model milliseconds and the type error."
- `LiveScorer.__init__(self, pipeline, feature_columns, score_here, types=None)`: store `self.types = types`; create `InferenceWorker(pipeline, feature_columns, types)`; the fallback becomes `return self._score_here(self.pipeline, rows, self.feature_columns, self.types)`.
- `_serve`: `from services.scoring_service import score_batch`; `pipeline, feature_columns, types = _receive(requests)`; `reply = score_batch(pipeline, rows, feature_columns, types)`.

- [ ] **Step 5: Run them to see them pass**

Run: `venv\Scripts\python.exe -m pytest tests/test_attack_types.py tests/test_inference_worker.py -q`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add services/scoring_service.py services/inference_worker.py tests/test_attack_types.py tests/test_inference_worker.py tests/conftest.py
git commit -m "feat: live scoring names the attack type of each Attack flow, in and out of the inference process"
```

### Task 4: The response guide (`services/response_guide.py`)

**Files:**
- Create: `services/response_guide.py`
- Create: `tests/test_response_guide.py`

**Interfaces:**
- Produces: `GUIDE_VERSION = "response-guide-v1"`, `LEVEL_OF` (dict), `guide(attack_type, guess_1=None, guess_2=None, source_ip=None, destination_ip=None, cloud=frozenset()) -> dict` with keys `version, type, level, title, meaning, unclear_note, guesses, serious_note, false_alarm, steps, command (None or {address, block, unblock}), endpoints, after`; `outside_address(source_ip, destination_ip) -> str | None`; `firewall_commands(address) -> (block, unblock)`; `cloud_addresses(url) -> frozenset | None` (successes cached).

- [ ] **Step 1: Write the failing tests**

```python
"""Release 0.7: what to do about an attack (spec 6.8). Advice only; nothing is run."""

import socket

import pytest

from services import response_guide
from services.response_guide import (
    FALSE_ALARM,
    cloud_addresses,
    firewall_commands,
    guide,
    outside_address,
)

PUBLIC, PRIVATE = "203.0.113.9", "192.168.1.20"  # 203.0.113.0/24 is documentation-only
REAL_PUBLIC = "8.8.4.4"


@pytest.mark.parametrize("attack_type, level", [
    ("Reconnaissance", 1), ("Analysis", 1), ("Fuzzers", 1), ("DoS", 1), ("Generic", 1),
    ("Exploits", 2), ("Shellcode", 2), ("Backdoor", 3), ("Worms", 3),
])
def test_each_type_has_its_level(attack_type, level):
    advice = guide(attack_type)
    assert advice["level"] == level and advice["meaning"] and advice["steps"]
    assert advice["false_alarm"] == FALSE_ALARM


def test_unclear_gets_level_two_never_isolation():
    for guesses in (("DoS", "Exploits"), ("Backdoor", "DoS"), ("Worms", "Backdoor")):
        advice = guide("Unclear", *guesses)
        assert advice["level"] == 2 and advice["unclear_note"]
        assert advice["guesses"] == list(guesses)


def test_unclear_with_a_serious_guess_says_tell_the_administrator():
    assert "Backdoor" in guide("Unclear", "Backdoor", "DoS")["serious_note"]
    assert guide("Unclear", "DoS", "Exploits")["serious_note"] is None


def test_an_untyped_alert_gets_the_cautious_guide():
    advice = guide(None)
    assert advice["level"] == 2 and "no attack type" in advice["unclear_note"]


def test_the_outside_address_is_the_only_public_one():
    assert outside_address(PRIVATE, REAL_PUBLIC) == REAL_PUBLIC
    assert outside_address(REAL_PUBLIC, PRIVATE) == REAL_PUBLIC
    assert outside_address(PRIVATE, "10.0.0.1") is None
    assert outside_address(REAL_PUBLIC, "1.1.1.1") is None
    assert outside_address("manual", None) is None
    assert outside_address(PRIVATE, PUBLIC) is None  # documentation range is not global


def test_the_command_blocks_both_directions_and_can_be_removed():
    block, unblock = firewall_commands(REAL_PUBLIC)
    assert block.count("New-NetFirewallRule") == 2
    assert "-Direction Inbound" in block and "-Direction Outbound" in block
    assert f'-RemoteAddress {REAL_PUBLIC}' in block and "-Action Block" in block
    assert unblock == f'Remove-NetFirewallRule -DisplayName "AlgoGuard block {REAL_PUBLIC}"'


def test_a_command_only_for_levels_one_and_two_with_a_known_outside_address():
    assert guide("Reconnaissance", source_ip=REAL_PUBLIC, destination_ip=PRIVATE)["command"]
    assert guide("Exploits", source_ip=PRIVATE, destination_ip=REAL_PUBLIC)["command"]
    assert guide("Backdoor", source_ip=REAL_PUBLIC, destination_ip=PRIVATE)["command"] is None
    both = guide("Reconnaissance", source_ip=PRIVATE, destination_ip="10.0.0.1")
    assert both["command"] is None and both["endpoints"] == [PRIVATE, "10.0.0.1"]


def test_never_a_command_for_the_cloud_or_when_the_cloud_is_unknown():
    cloud = frozenset({REAL_PUBLIC})
    assert guide("DoS", source_ip=REAL_PUBLIC, destination_ip=PRIVATE, cloud=cloud)[
        "command"] is None
    assert guide("DoS", source_ip=REAL_PUBLIC, destination_ip=PRIVATE, cloud=None)[
        "command"] is None


def test_cloud_addresses_resolve_and_only_successes_are_cached(monkeypatch):
    calls = []

    def fake_getaddrinfo(host, port, family=0, *args, **kwargs):
        calls.append(host)
        if len(calls) == 1:
            raise OSError("offline")
        return [(socket.AF_INET, 1, 6, "", ("198.51.100.7", port))]

    monkeypatch.setattr(response_guide.socket, "getaddrinfo", fake_getaddrinfo)
    response_guide._CLOUD.clear()
    assert cloud_addresses("https://project.example.test") is None
    assert cloud_addresses("https://project.example.test") == frozenset({"198.51.100.7"})
    assert cloud_addresses("https://project.example.test") == frozenset({"198.51.100.7"})
    assert len(calls) == 2
    assert cloud_addresses("") is None
```

- [ ] **Step 2: Run them to see them fail**

Run: `venv\Scripts\python.exe -m pytest tests/test_response_guide.py -q`
Expected: FAIL (`No module named 'services.response_guide'`).

- [ ] **Step 3: Implement**

```python
"""What to do about an attack (release 0.7, spec 2026-11-27 section 6.8).

Advice only: AlgoGuard never runs a command. The levels follow the containment, eradication and
recovery order of NIST SP 800-61; the type meanings follow the UNSW-NB15 authors' descriptions
(Moustafa & Slay, 2015).
"""

import ipaddress
import socket
import threading
from urllib.parse import urlsplit

GUIDE_VERSION = "response-guide-v1"
LEVEL_OF = {"Reconnaissance": 1, "Analysis": 1, "Fuzzers": 1, "DoS": 1, "Generic": 1,
            "Exploits": 2, "Shellcode": 2, "Backdoor": 3, "Worms": 3}
SERIOUS = ("Backdoor", "Worms")
TITLES = {1: "Block the address", 2: "Block the address, then check this PC",
          3: "Isolate this PC"}
MEANINGS = {
    "Reconnaissance": "Someone is gathering information about this network, for example "
                      "scanning for open ports and services.",
    "Analysis": "Probing such as port scans, spam or attempts on web files.",
    "Fuzzers": "Junk or random data sent to a program to make it crash or hang.",
    "DoS": "A flood meant to make a service or computer unavailable.",
    "Generic": "An attack that works against a whole class of encryption, whatever its "
               "details.",
    "Exploits": "An attempt to use a known flaw in an operating system or program.",
    "Shellcode": "A small piece of attack code sent as part of a break-in attempt.",
    "Backdoor": "A hidden way into a computer or its data that gets around its security.",
    "Worms": "Malware that copies itself to spread to other computers.",
}
STEPS = {
    1: ["Block the outside address on your router or firewall, or on this PC with the command "
        "below.",
        "Watch the alerts for this address."],
    2: ["Block the outside address on your router or firewall, or on this PC with the command "
        "below.",
        "Install the latest updates for Windows and for the program that was targeted.",
        "Run a full antivirus scan of this PC.",
        "Look for programs, accounts or scheduled tasks you do not recognise."],
    3: ["Disconnect this PC from the network now: unplug the cable or turn off Wi-Fi.",
        "Tell your administrator.",
        "Run a full antivirus scan of this PC.",
        "Change your passwords from another device.",
        "Check the other PCs on the same network."],
}
TYPE_STEPS = {
    "Fuzzers": "Check that the targeted program is updated and still running.",
    "Generic": "Check that the targeted program is updated and still running.",
    "DoS": "If the traffic comes from many addresses, tell the network administrator.",
}
FALSE_ALARM = ("AlgoGuard can be wrong: about 4 in 100 normal browsing flows are flagged. If "
               "this address is a site you were using, mark the alert Resolved instead of "
               "blocking.")
UNCLEAR_NOTE = ("AlgoGuard cannot tell which kind of attack this is: it could be a flood, a "
                "scan or a hidden break-in.")
UNTYPED_NOTE = ("This alert has no attack type: it was recorded before types existed or by a "
                "model without them.")
SERIOUS_NOTE = "One of the closest guesses is {names}: tell your administrator."
AFTER = "Mark the alert Acknowledged while you work on it and Resolved when it is handled."

_CLOUD = {}
_CLOUD_LOCK = threading.Lock()


def outside_address(source_ip, destination_ip):
    """The flow's only public (global) IPv4 endpoint, or ``None``."""
    found = []
    for value in (source_ip, destination_ip):
        try:
            address = ipaddress.ip_address(str(value))
        except ValueError:
            continue
        if address.version == 4 and address.is_global:
            found.append(str(address))
    return found[0] if len(found) == 1 else None


def firewall_commands(address):
    """PowerShell commands that block ``address`` both ways on this PC, and remove the block."""
    name = f"AlgoGuard block {address}"
    block = "; ".join(
        f'New-NetFirewallRule -DisplayName "{name}" -Direction {direction} '
        f"-RemoteAddress {address} -Action Block" for direction in ("Inbound", "Outbound"))
    return block, f'Remove-NetFirewallRule -DisplayName "{name}"'


def cloud_addresses(url):
    """The IPv4 addresses of the cloud project's host, or ``None`` if they are unknown."""
    host = urlsplit(url or "").hostname
    if not host:
        return None
    with _CLOUD_LOCK:
        if host in _CLOUD:
            return _CLOUD[host]
    try:
        infos = socket.getaddrinfo(host, 443, family=socket.AF_INET)
    except OSError:
        return None
    found = frozenset(info[4][0] for info in infos)
    with _CLOUD_LOCK:
        _CLOUD[host] = found
    return found


def guide(attack_type, guess_1=None, guess_2=None, source_ip=None, destination_ip=None,
          cloud=frozenset()):
    """The response guide for one Attack. ``cloud`` is ``cloud_addresses(...)``; ``None``
    (unknown) means no command is offered."""
    typed = attack_type in LEVEL_OF
    level = LEVEL_OF[attack_type] if typed else 2
    steps = list(STEPS[level]) + ([TYPE_STEPS[attack_type]] if attack_type in TYPE_STEPS else [])
    guesses = [name for name in (guess_1, guess_2) if name] if not typed else []
    serious = [name for name in guesses if name in SERIOUS]
    address = outside_address(source_ip, destination_ip)
    command = None
    if level < 3 and address and cloud is not None and address not in cloud:
        block, unblock = firewall_commands(address)
        command = {"address": address, "block": block, "unblock": unblock}
    endpoints = [str(ip) for ip in (source_ip, destination_ip) if ip] if not address else []
    return {
        "version": GUIDE_VERSION, "type": attack_type, "level": level, "title": TITLES[level],
        "meaning": MEANINGS[attack_type] if typed else None,
        "unclear_note": None if typed else (UNCLEAR_NOTE if attack_type else UNTYPED_NOTE),
        "guesses": guesses,
        "serious_note": SERIOUS_NOTE.format(names=" or ".join(serious)) if serious else None,
        "false_alarm": FALSE_ALARM, "steps": steps, "command": command,
        "endpoints": endpoints, "after": AFTER,
    }
```

- [ ] **Step 4: Run them to see them pass**

Run: `venv\Scripts\python.exe -m pytest tests/test_response_guide.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add services/response_guide.py tests/test_response_guide.py
git commit -m "feat: the response guide: three levels, the unclear rule and a copyable firewall command"
```

### Task 5: Cloud storage: migration, probe, upload fields, fake cloud

**Files:**
- Create: `supabase/migrations/20261127010000_attack_types.sql`
- Modify: `cloud_repository.py` (add `attack_types_supported`), `cloud_monitor.py` (probe cache, `flow_event(..., include_types=False)`)
- Modify: `tests/fake_supabase.py` (type keys, `attack_types` switch, `_type_matches_policy`, `alert_detail` columns)
- Test: `tests/test_cloud_app.py` (unit), `tests/integration/test_atomic_flows.py` (local stack)

**Interfaces:**
- Consumes: `TYPE_FIELDS`, `ATTACK_TYPES`, `TYPE_POLICY` (Task 2).
- Produces: `CloudRepository.attack_types_supported() -> bool`; `cloud_monitor.attack_types_supported(repo) -> bool` (cached in `_TYPE_SUPPORT`, rechecked after `SCORE_SUPPORT_RECHECK_SECONDS`); `flow_event(deployment, result, flow_data, source_tag, capture_id, endpoints=None, include_scores=True, include_types=False)`; fake: `FakeSupabase.attack_types` (bool, default True), `TYPE_KEYS`, `_type_matches_policy(prediction) -> bool`.

- [ ] **Step 1: Write the migration** (`supabase/migrations/20261127010000_attack_types.sql`): start from `20261025010000_attack_score_bands.sql`'s `normalize_flow`, `store_flow_batch` and `alert_detail`, unchanged except:
  - `alter table public.prediction add column attack_type text, add column attack_type_guess_1 text, add column attack_type_p1 double precision, add column attack_type_guess_2 text, add column attack_type_p2 double precision, add column attack_type_policy text, add constraint prediction_attack_type_valid check (...)` where the check is: all six null, **or** all six `is not null` and `predicted_label='Attack'` and `attack_type_policy='attack-types-v1'` and both guesses `in ('Analysis','Backdoor','DoS','Exploits','Fuzzers','Generic','Reconnaissance','Shellcode','Worms')` and `attack_type_guess_1<>attack_type_guess_2` and `attack_type_p2>=0 and attack_type_p2<=attack_type_p1 and attack_type_p1<=1` and `(attack_type=attack_type_guess_1 or attack_type='Unclear')` (explicit `is not null` on every column, so no NULL comparison lets a partial type through);
  - `normalize_flow`: the prediction key list adds the six keys; the values check adds `(prediction->>'attack_type_p1')::double precision not between 0 and 1 or (prediction->>'attack_type_p2')::double precision not between 0 and 1`; the `prediction` object adds the six fields (`p1`, `p2` cast to double precision);
  - `store_flow_batch`: the `insert into public.prediction(...)` column and value lists add the six columns (`p.attack_type, ...`);
  - `alert_detail`: the same columns as before plus `p.attack_type, p.attack_type_guess_1, p.attack_type_p1, p.attack_type_guess_2, p.attack_type_p2, p.attack_type_policy` at the end;
  - a header comment: "0.7: the attack type of each Attack prediction (spec 2026-11-27, 6.7). Older clients send none of the six fields and keep working; their rows stay untyped."

- [ ] **Step 2: Fake cloud** (`tests/fake_supabase.py`)

```python
TYPE_KEYS = ("attack_type", "attack_type_guess_1", "attack_type_p1", "attack_type_guess_2",
             "attack_type_p2", "attack_type_policy")
TYPE_NAMES = {"Analysis", "Backdoor", "DoS", "Exploits", "Fuzzers", "Generic",
              "Reconnaissance", "Shellcode", "Worms"}
PREDICTION_KEYS = {"predicted_label", "confidence_score", "latency_ms", "model_name",
                   "input_payload", *SCORE_KEYS, *TYPE_KEYS}


def _type_matches_policy(prediction):
    """The database's check (20261127010000): no type, or a complete v1 type on an Attack."""
    values = [prediction.get(key) for key in TYPE_KEYS]
    if all(value is None for value in values):
        return True
    shown, guess_1, p1, guess_2, p2, policy = values
    numbers = all(isinstance(value, (int, float)) and not isinstance(value, bool)
                  for value in (p1, p2))
    return (None not in values and prediction.get("predicted_label") == "Attack"
            and policy == "attack-types-v1" and guess_1 in TYPE_NAMES and guess_2 in TYPE_NAMES
            and guess_1 != guess_2 and numbers and 0 <= p2 <= p1 <= 1
            and shown in (guess_1, "Unclear"))
```

  - `__init__`: `self.attack_types = True` beside `self.attack_scores`.
  - `_rpc_store_flow_batch`: `known` drops `SCORE_KEYS` when `not self.attack_scores` and `TYPE_KEYS` when `not self.attack_types`; after the score check add `if not _type_matches_policy(event["prediction"]): raise Refusal(400, "invalid flow reference or value")`.
  - `_select`: also refuse (400, "column does not exist") a `prediction` select naming `attack_type` when `not self.attack_types`.
  - `_visible("alert_detail")`: add `**{key: prediction.get(key) for key in TYPE_KEYS}`.

- [ ] **Step 3: Write the failing unit tests** (append to `tests/test_cloud_app.py`)

```python
def test_a_typed_event_carries_the_six_fields_only_when_asked(cloud):
    from services.attack_types import TYPE_FIELDS
    from tests.fake_supabase import _type_matches_policy

    deployment = {"model_id": 1, "deployment_id": 1, "model_name": "Stacking Ensemble"}
    fields = {"attack_type": "Exploits", "attack_type_guess_1": "Exploits",
              "attack_type_p1": 0.6, "attack_type_guess_2": "DoS", "attack_type_p2": 0.2,
              "attack_type_policy": "attack-types-v1"}
    result = {"prediction": "Attack", "confidence": 97.0, "latency_ms": 1.0, **fields}
    plain = flow_event(deployment, result, {"dur": 1.0}, "simulation", None)
    assert not set(TYPE_FIELDS) & set(plain["prediction"])
    typed = flow_event(deployment, result, {"dur": 1.0}, "simulation", None,
                       include_types=True)
    assert {key: typed["prediction"][key] for key in TYPE_FIELDS} == fields
    assert _type_matches_policy(typed["prediction"])
    assert not _type_matches_policy({**typed["prediction"], "attack_type": "DoS"})
    assert not _type_matches_policy({**typed["prediction"], "attack_type_p2": 0.9})
    assert not _type_matches_policy({**typed["prediction"], "predicted_label": "Normal"})
    assert not _type_matches_policy({**typed["prediction"], "attack_type_policy": None})


def test_a_cloud_without_type_columns_gets_untyped_uploads(typed_cloud, monkeypatch):
    cloud_monitor._TYPE_SUPPORT.clear()
    typed_cloud.fake.attack_types = False
    client = signed_in(typed_cloud.app)
    flow = next(row for row in attack_rows(40))
    result = post_json(client, "/predict", flow).get_json()
    assert result["prediction"] == "Attack" and result["attack_type"] == "Exploits"
    synced = wait_for(lambda: (lambda data: data if data.get("synced") else None)(
        client.get(f"/api/events/{result['event_uuid']}").get_json()))
    stored = next(row for row in typed_cloud.fake.rows("prediction")
                  if str(row["prediction_id"]) == str(synced["prediction_id"]))
    assert stored.get("attack_type") is None
```

Add `attack_rows` to the `tests.cloud_support` import in `tests/test_cloud_app.py`. (The second test passes after Task 7.)

- [ ] **Step 4: Probe and upload fields**

`cloud_repository.py`, beside `attack_scores_supported`:

```python
    def attack_types_supported(self) -> bool:
        """Whether the database stores attack types (the 0.7 migration is applied).

        A database without the columns refuses the select; it would also refuse an upload that
        carries types, permanently, so the client leaves them out instead.
        """
        try:
            self._request("GET", "/rest/v1/prediction",
                          params={"select": "attack_type", "limit": 0})
        except RepositoryError as error:
            if error.category == "validation":
                return False
            raise
        return True
```

`cloud_monitor.py`: add `_TYPE_SUPPORT = {}` beside `_SCORE_SUPPORT` and

```python
def attack_types_supported(repo):
    """Whether uploads may carry attack types (release 0.7), cached like the score probe."""
    known = _TYPE_SUPPORT.get(repo.base_url)
    now = time.monotonic()
    if known and (known[0] or now - known[1] < SCORE_SUPPORT_RECHECK_SECONDS):
        return known[0]
    try:
        supported = repo.attack_types_supported()
    except RepositoryError:
        return False
    _TYPE_SUPPORT[repo.base_url] = (supported, now)
    return supported
```

`flow_event`: add the parameter `include_types=False` and, after the scores:

```python
    if include_types and result.get("attack_type"):
        body["prediction"].update({key: result[key] for key in TYPE_FIELDS})
```

(import `TYPE_FIELDS` from `services.attack_types`).

- [ ] **Step 5: Integration tests** (append to `tests/integration/test_atomic_flows.py`; they run in Task 11's lane)

```python
TYPED = {"attack_type": "Exploits", "attack_type_guess_1": "Exploits", "attack_type_p1": 0.61,
         "attack_type_guess_2": "DoS", "attack_type_p2": 0.22,
         "attack_type_policy": "attack-types-v1"}


def typed_event(scope, **fields):
    payload = event(scope)
    payload["prediction"].update({**TYPED, **fields})
    return payload


def test_attack_types_are_stored_and_older_clients_stay_untyped(cloud, scope, local_stack):
    repo = repository(cloud, scope, local_stack)
    assert repo.attack_types_supported()
    typed = repo.store_flows([typed_event(scope)])[0]
    older = repo.store_flows([event(scope)])[0]
    rows = dict((row[0], row[1:]) for row in cloud["sql"](
        "select prediction_id,attack_type,attack_type_guess_2,attack_type_policy "
        "from public.prediction where prediction_id in (%s,%s)",
        (int(typed.prediction_id), int(older.prediction_id))))
    assert rows[int(typed.prediction_id)] == ("Exploits", "DoS", "attack-types-v1")
    assert rows[int(older.prediction_id)] == (None, None, None)
    alerts = repo.list_records("alert_detail", filters={"alert_id": [typed.alert_id]}).rows
    assert alerts[0]["attack_type"] == "Exploits" and alerts[0]["attack_type_p1"] == 0.61


@pytest.mark.parametrize("fields", [
    {"attack_type": "DoS"}, {"attack_type": "Phishing"}, {"attack_type_guess_2": "Exploits"},
    {"attack_type_p1": 1.5}, {"attack_type_p2": 0.9}, {"attack_type_policy": "attack-types-v0"},
    {"attack_type_policy": None}, {"attack_type_p1": None},
])
def test_a_type_that_breaks_the_rules_is_refused(cloud, scope, local_stack, fields):
    with pytest.raises(RepositoryError) as caught:
        repository(cloud, scope, local_stack).store_flows([typed_event(scope, **fields)])
    assert caught.value.category == "validation"
```

- [ ] **Step 6: Run the unit tests**

Run: `venv\Scripts\python.exe -m pytest tests/test_cloud_app.py -q -k "typed_event or score"`
Expected: PASS (the `typed_cloud` upload test waits for Task 7).

- [ ] **Step 7: Commit**

```bash
git add supabase/migrations/20261127010000_attack_types.sql cloud_repository.py cloud_monitor.py tests/fake_supabase.py tests/test_cloud_app.py tests/integration/test_atomic_flows.py
git commit -m "feat: the cloud stores each Attack's type; clients send it only where the columns exist"
```

### Task 6: The Live Monitor names types

**Files:**
- Modify: `cloud_monitor.py` (`_run`, `_loop`, `_record`, the status payload)
- Modify: `templates/monitor.html` (Type column)
- Test: `tests/test_cloud_app.py`

**Interfaces:**
- Consumes: `load_type_part`, `UNAVAILABLE`, `TYPE_FIELDS` (Task 2); `score_batch` (Task 3); `attack_types_supported`, `flow_event(..., include_types)` (Task 5).
- Produces: feed events carry `attack_type`, `attack_type_guess_1`, `attack_type_p1`, `attack_type_guess_2`, `attack_type_p2`; `/monitor/status` carries `types_note` (None when types are available).

- [ ] **Step 1: Write the failing test**

```python
def test_the_live_monitor_feed_names_attack_types(typed_cloud):
    client = signed_in(typed_cloud.app)
    post_json(client, "/monitor/start", {"source": "csv", "dataset": "algoguard_big.csv",
                                         "speed": "fast", "persist": "attacks"})
    status = monitor_until(client, lambda data: any(
        event.get("prediction") == "Attack" for event in data.get("events", [])))
    attacks = [event for event in status["events"] if event["prediction"] == "Attack"]
    normals = [event for event in status["events"] if event["prediction"] == "Normal"]
    assert all(event["attack_type"] == "Exploits" for event in attacks)
    assert all(event.get("attack_type") is None for event in normals)
    assert status.get("types_note") is None
    post_json(client, "/monitor/stop")


def test_without_a_type_part_the_monitor_says_types_are_unavailable(cloud):
    client = signed_in(cloud.app)
    post_json(client, "/monitor/start", {"source": "csv", "dataset": "algoguard_big.csv",
                                         "speed": "fast", "persist": "none"})
    status = monitor_until(client, lambda data: data.get("events"))
    assert status["types_note"] == "Attack types are not available with this model."
    post_json(client, "/monitor/stop")
```

Before writing it, read how the existing monitor tests in `tests/test_cloud_app.py` start a session and read `/monitor/status` (`grep -n "monitor/start" tests/test_cloud_app.py`), and use exactly that request body and status shape (the field holding the feed events, the persist value names).

- [ ] **Step 2: Run it to see it fail**

Run: `venv\Scripts\python.exe -m pytest tests/test_cloud_app.py -q -k "names_attack_types or types_are_unavailable"`
Expected: FAIL (`KeyError: 'attack_type'` or missing `types_note`).

- [ ] **Step 3: Wire the loop** (`cloud_monitor.py`)

- `_run`: after `pipeline = artifact.get("pipeline")`: `types, type_problem = load_type_part(artifact)`, `include_types = types is not None and attack_types_supported(repo)`, and under `self.lock` with the other session fields: `session["types_note"] = None if types else (type_problem or UNAVAILABLE)`.
- The live scorer: `LiveScorer(pipeline, feature_columns, score_batch, types)` (import `score_batch` from `services.scoring_service`; the lambda is no longer needed).
- `self._loop(...)`: pass `types=types, include_types=include_types`; `_loop` gains the parameters `types=None, include_types=False`.
- Scoring in `_loop`:

```python
                if scorer is not None:
                    verdicts, type_fields, latency_ms, type_error = scorer.score(flow_rows)
                else:
                    verdicts, type_fields, latency_ms, type_error = score_batch(
                        pipeline, flow_rows, feature_columns, types)
                if type_error and not session.get("type_error_logged"):
                    session["type_error_logged"] = True
                    audit(self.outbox, context, "Live Monitor", "attack_types_failed", "Failure",
                          f"Attack types were left out of this session: {type_error}",
                          deployment["model_name"])
                for event_data, flow_row, (predicted, confidence, attack_score), type_info in zip(
                        batch, flow_rows, verdicts, type_fields):
```

  and `result = {..., **attack_score_fields(attack_score), **(type_info or {})}`; `flow_event(..., include_scores, include_types)`.
- `_record`: add to the event dict `**{key: result.get(key) for key in TYPE_FIELDS[:5]}`.
- The status payload (find where `/monitor/status` builds its dictionary from the session: `grep -n "avg_detection_lag_ms" cloud_monitor.py cloud_app.py`): add `"types_note": session.get("types_note")`.

- [ ] **Step 4: The feed column** (`templates/monitor.html`)

- Header: `<th>Type</th>` after `<th>Attack score</th>`; the empty row's colspan becomes `{{ 10 if config.CLOUD_MODE else 9 }}` (and the same +1 for any other `colspan` in the feed, e.g. near line 550).
- In the row builder, after `row.appendChild(scoreCell);`:

```javascript
            // The attack type arrives with the event (release 0.7): a name, "Unclear" or none.
            const typeCell = document.createElement("td");
            if (event.attack_type === "Unclear") {
                typeCell.textContent = "Type unclear";
                if (event.attack_type_guess_1) {
                    typeCell.title = "Closest: " + event.attack_type_guess_1 + " or "
                        + event.attack_type_guess_2;
                }
            } else if (event.attack_type) {
                const typeProbability = Number(event.attack_type_p1);
                typeCell.textContent = event.attack_type + (Number.isFinite(typeProbability)
                    ? " · " + (typeProbability * 100).toFixed(0) + "%" : "");
            } else {
                typeCell.textContent = verdict === "Attack" ? "—" : "";
            }
            row.appendChild(typeCell);
```

- Where the page shows the session status (model, deployment), show `types_note` when it is set (find the status renderer: `grep -n "deployment_id" templates/monitor.html`), as plain text in the same style as the other status lines.

- [ ] **Step 5: Run the tests**

Run: `venv\Scripts\python.exe -m pytest tests/test_cloud_app.py tests/test_live_monitor.py -q` and `node --test tests/monitor_poll.test.cjs`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add cloud_monitor.py templates/monitor.html tests/test_cloud_app.py
git commit -m "feat: the Live Monitor shows each Attack's type and says when the model has no types"
```

### Task 7: Manual Prediction names the type and shows the guide

**Files:**
- Modify: `services/simulation_service.py` (`predict_with_artifact(artifact, payload, types=None)`)
- Modify: `cloud_app.py` (`manual_prediction`)
- Create: `templates/_attack_type.html`, `templates/_response_guide.html`
- Modify: `templates/simulation.html`, `static/legacy-ui.css`
- Test: `tests/test_cloud_app.py`

**Interfaces:**
- Consumes: Tasks 2, 4, 5.
- Produces: `predict_with_artifact(...)` result gains the six type fields (when Attack and typed) and `type_error`; the `/predict` JSON gains the six fields, `types_note` and `guide` (a `guide()` dict or None); Jinja macros `attack_type_label(item)` and `response_guide(g)`.

- [ ] **Step 1: Write the failing tests**

```python
def test_manual_prediction_names_the_type_and_gives_the_guide(typed_cloud):
    client = signed_in(typed_cloud.app)
    result = post_json(client, "/predict", next(row for row in attack_rows(40))).get_json()
    assert result["prediction"] == "Attack"
    assert (result["attack_type"], result["attack_type_guess_2"]) == ("Exploits", "DoS")
    assert result["guide"]["level"] == 2 and result["guide"]["command"] is None
    assert result["types_note"] is None
    synced = wait_for(lambda: (lambda data: data if data.get("synced") else None)(
        client.get(f"/api/events/{result['event_uuid']}").get_json()))
    stored = next(row for row in typed_cloud.fake.rows("prediction")
                  if str(row["prediction_id"]) == str(synced["prediction_id"]))
    assert stored["attack_type"] == "Exploits" and stored["attack_type_policy"] == "attack-types-v1"


def test_a_normal_manual_prediction_has_no_type(typed_cloud):
    client = signed_in(typed_cloud.app)
    result = post_json(client, "/predict", MANUAL_FLOW).get_json()
    if result["prediction"] == "Normal":
        assert result.get("attack_type") is None and result["guide"] is None


def test_the_prediction_page_shows_the_type_and_what_to_do(typed_cloud):
    client = signed_in(typed_cloud.app)
    flow = next(row for row in attack_rows(40))
    page = client.post("/simulation", data={**flow, "_csrf_token": client.csrf})
    text = page.get_data(as_text=True)
    assert "Exploits" in text and "What to do" in text and "AlgoGuard can be wrong" in text
```

Before writing the page test, read how the existing tests post the Prediction form (`grep -n "simulation" tests/test_cloud_app.py`) and use the same route and form fields.

- [ ] **Step 2: Run them to see them fail**

Run: `venv\Scripts\python.exe -m pytest tests/test_cloud_app.py -q -k "manual_prediction_names or normal_manual or prediction_page_shows or untyped_uploads"`
Expected: FAIL.

- [ ] **Step 3: Implement**

`services/simulation_service.py`: `predict_with_artifact(artifact, payload, types=None)`; inside the timed block, after the score:

```python
        type_fields, type_error = {}, None
        if types is not None and predicted_value == 1:
            try:
                type_fields = name_attack_frame(types, frame)[0]
            except Exception as error:  # a type never costs the verdict
                type_error = f"{type(error).__name__}: {error}"
```

  and return `**type_fields, "type_error": type_error` in the result (import `name_attack_frame` from `services.attack_types`).

`cloud_app.py` `manual_prediction`:

```python
    def manual_prediction(pinned, deployment, payload):
        types, type_problem = load_type_part(pinned.artifact)
        outcome = predict_with_artifact(pinned.artifact, payload, types=types)
        event = flow_event(deployment, outcome, outcome["flow_data"], "simulation", None,
                           include_scores=attack_scores_supported(g.repo),
                           include_types=types is not None and attack_types_supported(g.repo))
        if outcome.get("type_error"):
            audit(services.outbox, g.repo.context, "Prediction", "attack_types_failed",
                  "Failure", f"The attack type was left out: {outcome['type_error']}",
                  deployment["model_name"])
```

  and in the returned dict add `**{key: outcome.get(key) for key in TYPE_FIELDS}`, `"types_note": None if types else (type_problem or UNAVAILABLE)`, `"guide": guide(outcome.get("attack_type"), outcome.get("attack_type_guess_1"), outcome.get("attack_type_guess_2")) if outcome["prediction"] == "Attack" else None`. Import `attack_types_supported` from `cloud_monitor`, `load_type_part`, `TYPE_FIELDS`, `UNAVAILABLE` from `services.attack_types`, `guide`, `cloud_addresses` from `services.response_guide`. Check the `audit` helper's signature in `cloud_app.py` (`grep -n "def audit" cloud_app.py cloud_monitor.py`) and match it.

`templates/_attack_type.html`:

```html
{# Release 0.7: the attack type of an Attack, or why there is none. #}
{% macro attack_type_label(item) -%}
{%- if item.attack_type == 'Unclear' -%}
<span class="status-badge type-unclear" title="Closest: {{ item.attack_type_guess_1 }} or {{ item.attack_type_guess_2 }}">Type unclear</span>
{%- elif item.attack_type -%}
<span class="status-badge type-named">{{ item.attack_type }} &middot; {{ '%.0f'|format((item.attack_type_p1 or 0) * 100) }}%</span>
{%- else -%}
<span class="text-muted-soft">&mdash;</span>
{%- endif -%}
{%- endmacro %}
```

`templates/_response_guide.html`:

```html
{# Release 0.7: what to do about an attack. Advice only; AlgoGuard runs nothing. #}
{% macro response_guide(g, open=false) -%}
<details class="response-guide"{% if open %} open{% endif %}>
    <summary>What to do</summary>
    <p class="guide-warning">{{ g.false_alarm }}</p>
    <h3 class="guide-title">Level {{ g.level }}: {{ g.title }}{% if g.meaning %} &middot; {{ g.type }}{% endif %}</h3>
    {% if g.meaning %}<p>{{ g.meaning }}</p>{% endif %}
    {% if g.unclear_note %}<p>{{ g.unclear_note }}{% if g.guesses %} Closest: {{ g.guesses|join(' or ') }}.{% endif %}</p>{% endif %}
    {% if g.serious_note %}<p class="guide-serious">{{ g.serious_note }}</p>{% endif %}
    <ol>{% for step in g.steps %}<li>{{ step }}</li>{% endfor %}</ol>
    {% if g.command %}
    <p>To block {{ g.command.address }} on this PC, run this in PowerShell as administrator:</p>
    <pre class="guide-command"><code>{{ g.command.block }}</code></pre>
    <p>To remove the block later:</p>
    <pre class="guide-command"><code>{{ g.command.unblock }}</code></pre>
    {% elif g.endpoints %}
    <p>AlgoGuard cannot tell which of {{ g.endpoints|join(' and ') }} is outside your network, so it offers no command.</p>
    {% endif %}
    <p>{{ g.after }}</p>
</details>
{%- endmacro %}
```

`templates/simulation.html` (cloud branch): import both macros at the top; add `<div><dt>Type</dt><dd>{{ attack_type_label(result) if result.prediction == 'Attack' else 'None (Normal)' }}</dd></div>` after the Attack score row; after the `</dl>`: `{% if result.types_note %}<p class="monitor-hint">{{ result.types_note }}</p>{% endif %}{% if result.guide %}{{ response_guide(result.guide, open=true) }}{% endif %}`. Make sure the page route that renders `simulation.html` after a form post passes the `manual_prediction` dict as `result` (it does today; `grep -n "simulation.html" cloud_app.py`).

`static/legacy-ui.css` (append):

```css
/* Release 0.7: attack types and the response guide. */
.type-named { background: rgba(15, 158, 144, .18); color: var(--brand-teal, #0f9e90); }
.type-unclear { background: rgba(255, 255, 255, .08); color: inherit; }
.response-guide { margin-top: .5rem; }
.response-guide summary { cursor: pointer; font-weight: 600; }
.response-guide .guide-title { font-size: 1rem; margin: .5rem 0; }
.response-guide .guide-warning, .response-guide .guide-serious { font-weight: 600; }
.response-guide .guide-command { white-space: pre-wrap; word-break: break-all; font-size: .8rem; }
```

- [ ] **Step 4: Run them to see them pass**

Run: `venv\Scripts\python.exe -m pytest tests/test_cloud_app.py -q`
Expected: PASS (including Task 5's `typed_cloud` upload test).

- [ ] **Step 5: Commit**

```bash
git add services/simulation_service.py cloud_app.py templates/_attack_type.html templates/_response_guide.html templates/simulation.html static/legacy-ui.css tests/test_cloud_app.py
git commit -m "feat: Manual Prediction names the attack type and shows what to do"
```

### Task 8: Alerts, Dashboard and Reports

**Files:**
- Modify: `cloud_app.py` (`alert_history`, `update_alert`'s return link, `_list_view`, `report_detail`, the dashboard route)
- Modify: `templates/alerts.html`, `templates/dashboard.html`, `templates/report_detail.html`
- Test: `tests/test_cloud_app.py`

**Interfaces:**
- Consumes: Tasks 2, 4, 7 (macros).
- Produces: `/alerts?attack_type=<name|Unclear>` filter; each alert row has `guide`; report pages get `type_counts` (list of `(label, count)`) and `type_guides` (list of guide dicts, one per type in the report, without commands).

- [ ] **Step 1: Write the failing tests**

```python
def _typed_alert(typed_cloud):
    client = signed_in(typed_cloud.app)
    result = post_json(client, "/predict", next(row for row in attack_rows(40))).get_json()
    wait_for(lambda: (lambda data: data if data.get("alert_id") else None)(
        client.get(f"/api/events/{result['event_uuid']}").get_json()))
    return client


def test_alerts_show_the_type_filter_by_it_and_say_what_to_do(typed_cloud):
    client = _typed_alert(typed_cloud)
    text = client.get("/alerts").get_data(as_text=True)
    assert "Exploits" in text and "What to do" in text and 'name="attack_type"' in text
    assert "Exploits" in client.get("/alerts?attack_type=Exploits").get_data(as_text=True)
    other = client.get("/alerts?attack_type=Worms").get_data(as_text=True)
    assert "No alerts recorded" in other
    assert client.get("/alerts?attack_type=Phishing").status_code == 200


def test_a_report_counts_its_alerts_by_type_with_a_guide_per_type(typed_cloud):
    client = _typed_alert(typed_cloud)
    alert_id = typed_cloud.fake.rows("alert")[-1]["alert_id"]
    created = client.post("/reports", data={"alert_id": [alert_id], "_csrf_token": client.csrf,
                                            "request_id": str(uuid.uuid4())})
    page = client.get(created.headers["Location"]).get_data(as_text=True)
    assert "Exploits" in page and "Attacks by type" in page and "What to do" in page
```

Use the report-creation request the existing report tests use (`grep -n '"/reports"' tests/test_cloud_app.py`), including how they read the new report's address.

- [ ] **Step 2: Run them to see them fail**

Run: `venv\Scripts\python.exe -m pytest tests/test_cloud_app.py -q -k "alerts_show_the_type or counts_its_alerts_by_type"`
Expected: FAIL.

- [ ] **Step 3: Alerts**

`cloud_app.py` `alert_history`: read `attack_type = request.args.get("attack_type", "").strip()[:40]`, keep it only if it is in `ATTACK_TYPES + (UNCLEAR,)`; build `filters = {}` from `alert_status` and `attack_type` (each only when set) and pass `filters=filters or None`; compute `cloud = cloud_addresses(cfg.supabase_url)` once; add to each row `"guide": guide(row.get("attack_type"), row.get("attack_type_guess_1"), row.get("attack_type_guess_2"), row.get("source_ip"), row.get("destination_ip"), cloud=cloud)`; pass `attack_type=attack_type, attack_type_options=ATTACK_TYPES + (UNCLEAR,)` to the template. In `_list_view` (and the review form's hidden fields) carry `attack_type` like `alert_status` so a review returns to the same filtered page.

`templates/alerts.html`:
- imports: `{% from "_attack_type.html" import attack_type_label %}` and `{% from "_response_guide.html" import response_guide %}`;
- filter grid (cloud): `<div><label class="form-label" for="attack_type">Type</label><select class="form-select" id="attack_type" name="attack_type"><option value="">All types</option>{% for option in attack_type_options %}<option value="{{ option }}"{% if attack_type == option %} selected{% endif %}>{{ 'Type unclear' if option == 'Unclear' else option }}</option>{% endfor %}</select></div>`;
- header: `<th>Type</th>` after `<th>Attack score</th>`;
- row: `<td>{{ attack_type_label(alert) }}{% if alert.guide %}{{ response_guide(alert.guide) }}{% endif %}</td>` after the attack score cell;
- empty row colspan `{{ 12 if config.CLOUD_MODE else 10 }}`; pagination links and review form gain `attack_type`.

- [ ] **Step 4: Dashboard and Reports**

- Dashboard recent alerts (`templates/dashboard.html` near line 190): after the score text add ` &middot; {{ attack_type_label(alert) }}` (import the macro).
- `report_detail` in `cloud_app.py`: `type_counts` = counts of `attack_type` over the report's alerts (`None` counted as "No type"), most common first; `type_guides` = `[guide(name, cloud=None) for name in the distinct attack types present, in level order]` (no commands in a report; `Unclear` and untyped alerts give the cautious guide once).
- `templates/report_detail.html`: a Type column in the alert table (same macro), a section `<h2>Attacks by type</h2>` with a small table of `type_counts`, and a section `<h2>What to do</h2>` with `response_guide(g, open=true)` for each of `type_guides`. Read the template first and follow its table markup.

- [ ] **Step 5: Run the tests**

Run: `venv\Scripts\python.exe -m pytest tests/test_cloud_app.py tests/test_ui.py -q`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add cloud_app.py templates/alerts.html templates/dashboard.html templates/report_detail.html tests/test_cloud_app.py
git commit -m "feat: alerts and reports show the attack type, filter by it and say what to do"
```

### Task 9: The bundle tool (maintainer)

**Files:**
- Create: `bundle_attack_types.py`
- Create: `tests/test_bundle_attack_types.py`

**Interfaces:**
- Consumes: `load_type_part` (Task 2); `services.database_service` (`get_model_result`, the connection helper it uses); the evidence `test-results/attack_types_v1/train.json`, `final.json`.
- Produces: `build_bundle(detector, part, figures) -> dict` (pure); `check_evidence(evidence_dir, type_model_path) -> dict` (refuses unless `final.json["ship"]` is true and the SHA-256 matches `train.json`); `record_bundle(model_id, bundle_path) -> int` (new local `detection_model` row copying the record's run, name, type, version and metrics, `evaluation_status` 'completed', `is_deployed` 0); CLI `python bundle_attack_types.py --model-id 72` printing the new model id and the publish command.

- [ ] **Step 1: Read the local store's insert pattern**

Run: `grep -n "def get_model_result\|INSERT INTO detection_model\|def get_db_connection\|def _connect" services/database_service.py`, and model the insert on the existing one (same connection helper, same columns).

- [ ] **Step 2: Write the failing tests**

```python
"""Release 0.7: the maintainer builds the bundle from run 13 and the tested type model."""

import io
import json

import joblib
import pytest

import bundle_attack_types as tool
from services.attack_types import load_type_part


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
    assert problem is None and found["figures"] == {"ship": True}
    assert "attack_types" not in detector


def test_the_evidence_must_say_ship_and_match_the_model(tmp_path, parts):
    _, part = parts
    model = tmp_path / "type_model.joblib"
    joblib.dump(part, model)
    digest = tool.sha256(model)
    (tmp_path / "train.json").write_text(json.dumps({"sha256": digest}))
    (tmp_path / "final.json").write_text(json.dumps({"ship": False}))
    with pytest.raises(SystemExit, match="ship"):
        tool.check_evidence(tmp_path, model)
    (tmp_path / "final.json").write_text(json.dumps({"ship": True}))
    assert tool.check_evidence(tmp_path, model)["ship"] is True
    (tmp_path / "train.json").write_text(json.dumps({"sha256": "0" * 64}))
    with pytest.raises(SystemExit, match="differs"):
        tool.check_evidence(tmp_path, model)
```

Add a third test for `record_bundle` using the same temporary local store the training tests use (the `trained_bundle` fixture's model id: `trained_bundle["result"]` holds the stacking model id): the new row has a new id, the same `run_id`, `version` and `accuracy`, and the new `artifact_path`.

- [ ] **Step 3: Implement** `bundle_attack_types.py`:

```python
"""Build the release 0.7 model bundle: run 13's detector unchanged plus the attack-type part.

    venv\\Scripts\\python.exe bundle_attack_types.py --model-id 72

Checks the type model against test-results/attack_types_v1/train.json and final.json (the ship
rule must be met), adds the part to the detector's artifact, writes
saved_models/attack_types_v1/bundle_model_<id>.joblib (at most 50 MiB) and records it as a new
local model with the detector's run, workflow version and metrics, so that
publish_model.py --model-id <new id> publishes it. Maintainer tool; never part of the analyst
package.
"""
import argparse
import hashlib
import json
from pathlib import Path

import joblib

from services.attack_types import load_type_part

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
    trained = json.loads((Path(evidence) / "train.json").read_text(encoding="utf-8"))
    final = json.loads((Path(evidence) / "final.json").read_text(encoding="utf-8"))
    if not final.get("ship"):
        raise SystemExit("The type model's one-time test did not meet its ship rule.")
    if sha256(type_model) != trained["sha256"]:
        raise SystemExit("The type model file differs from the one that was tested.")
    return final


def build_bundle(detector, part, figures):
    bundle = dict(detector)
    bundle["attack_types"] = {**part, "figures": figures}
    found, problem = load_type_part(bundle)
    if found is None:
        raise SystemExit(problem or "The attack-type part is missing.")
    return bundle
```

  plus `record_bundle(model_id, bundle_path)` (from Step 1's pattern) and `main()` (parse `--model-id`, load the record with `get_model_result`, `check_evidence(EVIDENCE, TYPE_MODEL)`, load both, `build_bundle(..., {"out_of_fold": part["out_of_fold"], "test": {key: final["caught_attacks"][key] for key in ("share_named", "right_when_named")}, "ship": True})`, dump with `compress=3` to `saved_models/attack_types_v1/bundle_model_<id>.joblib`, refuse over `MAX_BUNDLE_BYTES` (delete the file), `record_bundle`, print the new id and `publish_model.py --model-id <new> --publication-id <new uuid> --yes`).

- [ ] **Step 4: Run them to see them pass**

Run: `venv\Scripts\python.exe -m pytest tests/test_bundle_attack_types.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add bundle_attack_types.py tests/test_bundle_attack_types.py
git commit -m "feat: maintainer tool that builds and records the 0.7 bundle from run 13 and the tested type model"
```

### Task 10: Version 0.7.0 and the docs

**Files:**
- Modify: `app_version.py` (`RELEASE = "0.7.0"`), `README.md`, `docs/ANALYST_GUIDE.md`, `docs/MAINTAINER_GUIDE.md`, `docs/MODEL_TRAINING.md`, `ALGOGUARD_USER_MANUAL.txt`

- [ ] **Step 1: Version** — set the release to 0.7.0; run the tests that pin it (`grep -rn "0.6.1" tests app_version.py`) and update the expectations.
- [ ] **Step 2: README** — in the opening paragraph and "Live Monitor": each Attack also shows its attack type (one of nine, or "Type unclear") from a second model that runs only on Attack flows, and alerts give a "What to do" guide (three levels; AlgoGuard never blocks). In "Accuracy, Scores and Their Limits": a bullet with the one-time test (caught attacks: 67.7% named, 87.7% right), the types it names well and badly, the twin limit (22%), and that types on live attacks are untested. In "Scope": AlgoGuard still never blocks traffic; the guide only advises.
- [ ] **Step 3: ANALYST_GUIDE** — a section "Attack types and what to do": reading the Type column, "Type unclear", the three levels, the firewall command (run as administrator; how to remove it; never offered for private, replay or cloud addresses), the false-alarm warning, Acknowledge and Resolve. Section 7: replace model 60's figures (76% recall, 2.3% FPR) with run 13's (accuracy 92.9%, F1 93.3%, recall 92.8%, FPR 6.9%; browsing 4.1-4.4%).
- [ ] **Step 4: MAINTAINER_GUIDE** — building the bundle (`bundle_attack_types.py --model-id 72`), publishing it, the order at switch-on (migration, publish, PCs) and the rollback (publish model 72 again).
- [ ] **Step 5: MODEL_TRAINING** — a section "Attack-type model (release 0.7)": data, protocol, out-of-fold choices, the one-time test results table from `test-results/attack_types_v1/final_summary.md`, the twin limit, the false-alarm types, and the reproduction commands.
- [ ] **Step 6: User manual** — the Type column and the guide, in the manual's style.
- [ ] **Step 7: Run the doc and UI tests, then commit**

Run: `venv\Scripts\python.exe -m pytest tests/test_ui.py tests/test_docs*.py -q` (whichever exist) — Expected: PASS.

```bash
git add app_version.py README.md docs/ANALYST_GUIDE.md docs/MAINTAINER_GUIDE.md docs/MODEL_TRAINING.md ALGOGUARD_USER_MANUAL.txt tests
git commit -m "docs: release 0.7.0, attack types and the response guide"
```

### Task 11: Release checks

**Files:**
- Create: `test-results/release_0_7/check_bundle.py` and its outputs

- [ ] **Step 1: Bundle checks** — `check_bundle.py` builds the bundle in memory from `saved_models/run_13/stacking.joblib` and the type model (repository folder's files, read-only), then: (a) run 13 alone and the bundle give identical `predict_proba` on the hold-out (`research/dataset/processed/flow_window_v2/holdout_eval.csv`) and the three bundled samples (`numpy.array_equal`); (b) the compressed bundle is at most 50 MiB; (c) the type step's median and 95th-percentile time on batches of 1, 10 and 50 Attack rows (well under 500 ms); writes `bundle_checks.json`.
- [ ] **Step 2: 0.6.1 loads the bundle** — `git worktree add <scratch>\old 498d7f0`, then run, with the shared venv and that folder as working directory: load the bundle with joblib, `_validate_stacking_artifact(bundle)`, `verify_artifact_contract(bundle)`, and `bundle["pipeline"].predict(...)` on 20 sample rows; record the output in `old_client_check.txt`; remove the worktree.
- [ ] **Step 3: Full offline checks** — `venv\Scripts\python.exe -m pytest -q`, `venv\Scripts\python.exe -m ruff check .`, `npm run typecheck`, `node --test tests/monitor_poll.test.cjs`; all pass.
- [ ] **Step 4: Integration lane** (local Supabase stack only; check every service is up first as the README says; copy `.env.supabase.local` from the repository folder into the worktree): apply the new migration to the local stack (`npx supabase migration up`, or the reset the maintainer guide section 9 names), then `venv\Scripts\python.exe -m pytest -m integration -q`; also the "unmigrated cloud" check: Task 5's unit test covers it offline.
- [ ] **Step 5: Clean install and browser walk** as in cycle 2's final lane (maintainer guide section 9), on the worktree's commit; the walk's new screens are the Type column, the filter and the guide.
- [ ] **Step 6: Commit the evidence**

```bash
git add test-results/release_0_7
git commit -m "test: release 0.7 checks: identical verdicts, 0.6.1 loads the bundle, size and timing"
```

### Task 12: Test cycle 3 with the Testing Kanban board, then defects one by one

**Files:**
- Create: `docs/testing/cycle-3/` records, following cycle 2's set and versioning (`docs/testing/cycle-2/`), scaled to release 0.7: master test plan addendum, test log, defects list, completion report.
- Board: the Testing Kanban in the README (`bry22191919-hash/projects/4`), updated after every step with the same scripts and logs cycle 2 used (read the memory notes `testing-kanban-board.md` and `always-update-kanban.md`, and the cycle 2 board scripts, before the first update).

- [ ] **Step 1: Plan the cycle** — test cases (one card each) for: type naming on the Live Monitor (sample replay and PCAP), Manual Prediction type and guide, Alerts type column, filter and guide, the firewall command rules, report counts and guides, the unmigrated-cloud behaviour, 0.6.1 with the new bundle, the bundle tool, regression of cycle 2's main cases, live capture browsing (types given to false alarms).
- [ ] **Step 2: Create the cards** on the board (To Do), with a board log, as cycle 2 did.
- [ ] **Step 3: Run each test case**, record it in the test log, move its card, and open a DEF card for each failure.
- [ ] **Step 4: Fix defects one by one** — for each DEF: a failing test first, the fix, the full checks, a commit naming the DEF, a re-test row, the card moved to Done.
- [ ] **Step 5: Close the cycle** — completion report, records versioned, board closed; Alec accepts it.

### Task 13: Switch-on (after the last respondent, with Alec)

Not run before Alec says the evaluation is over:
1. Merge `feature/attack-types` into main; push with Alec's OK.
2. Apply `20261127010000_attack_types.sql` to the hosted pilot (`cloud_migrate.py`).
3. `bundle_attack_types.py --model-id 72`, then `publish_model.py --model-id <new> --publication-id <uuid> --yes`.
4. Restart PC A from the repository folder; build the 0.7 analyst package and copy it over PC B's installation.
5. Quick check: replay with "Save every flow" shows types in the feed, Alerts and the cloud; a short browsing capture shows the types false alarms get.
6. Tag the release; update the board. Rollback: publish model 72 again.
