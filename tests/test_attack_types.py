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
    TYPE_SCORES,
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
    assert load_type_part(None) == (None, None)


def test_a_valid_part_is_returned():
    part = prior_part({"Exploits": 50, "DoS": 20}, {"Exploits": 0.4})
    assert load_type_part({"attack_types": part}) == (part, None)


@pytest.mark.parametrize("change", [
    {"version": "attack-types-v0"},
    {"classes": list(ATTACK_TYPES)[:8]},
    {"lines": {"Exploits": 1.5}},
    {"lines": {"Phishing": 0.5}},
    {"lines": {"Exploits": True}},
    {"lines": ["Exploits"]},
    {"pipeline": None},
])
def test_an_invalid_part_is_reported_not_used(change):
    part = {**prior_part({"Exploits": 50}, {"Exploits": 0.4}), **change}
    found, problem = load_type_part({"attack_types": part})
    assert found is None and problem


def test_a_part_that_is_not_a_dictionary_is_reported():
    assert load_type_part({"attack_types": "Exploits"}) == (
        None, "The attack-type part has an invalid format.")


def test_the_most_likely_type_is_named_when_it_reaches_its_line():
    part = prior_part({"Exploits": 50, "DoS": 20}, {"Exploits": 0.4})
    named = name_attack_types(part, [[1.0, "tcp"], [2.0, "udp"]], COLUMNS)
    assert len(named) == 2 and set(named[0]) == set(TYPE_FIELDS) | {TYPE_SCORES}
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


def test_every_type_has_its_estimate_most_likely_first():
    """Release 0.8.4: all nine estimates, not only the two closest, for this computer's pages."""
    named = name_attack_types(prior_part({"Exploits": 50, "DoS": 20}, {"Exploits": 0.4}),
                              [[1.0, "tcp"]], COLUMNS)[0]
    scores = named[TYPE_SCORES]
    rest = ["Analysis", "Backdoor", "Fuzzers", "Generic", "Reconnaissance", "Shellcode", "Worms"]
    assert [name for name, _ in scores] == ["Exploits", "DoS", *rest]
    assert [probability for _, probability in scores] == pytest.approx(
        [50 / 98, 20 / 98] + [4 / 98] * 7)
    assert scores[0] == [named["attack_type_guess_1"], named["attack_type_p1"]]
    assert scores[1] == [named["attack_type_guess_2"], named["attack_type_p2"]]
    assert all(isinstance(probability, float) and not isinstance(probability, np.floating)
               for _, probability in scores)


def test_no_rows_give_no_names():
    assert name_attack_types(prior_part({}, {}), [], COLUMNS) == []


def test_rows_may_be_dictionaries():
    part = prior_part({"Exploits": 50, "DoS": 20}, {"Exploits": 0.4})
    named = name_attack_types(part, [{"dur": 1.0, "proto": "tcp"}], COLUMNS)
    assert named[0]["attack_type"] == "Exploits"


def test_probabilities_are_plain_floats_in_order():
    named = name_attack_types(prior_part({"Exploits": 50, "DoS": 20}, {}), [[1.0, "tcp"]],
                              COLUMNS)[0]
    assert isinstance(named["attack_type_p1"], float) and not isinstance(
        named["attack_type_p1"], np.floating)
    assert named["attack_type_p1"] >= named["attack_type_p2"]


# -- Task 3: the type step in live scoring (score_batch) ------------------------------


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
    assert type_fields == [None] * len(rows)
    assert type_error is not None and "AttributeError" in type_error
