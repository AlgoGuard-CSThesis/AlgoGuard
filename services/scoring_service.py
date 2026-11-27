"""Batch scoring shared by the monitors and the live inference process.

Kept free of database and web imports so ``services.inference_worker`` can load it in a child
process without starting any of the application.
"""

import time

import numpy as np
import pandas as pd

from services.alert_policy import attack_probability
from services.attack_types import name_attack_types


def score_rows(pipeline, rows, feature_columns):
    """Classify flow rows with one ``predict_proba`` call.

    Returns ``(class, confidence, attack probability)`` per row and the model time in
    milliseconds. The class with the highest probability is what ``predict`` returns, so the
    model runs once, not twice; the attack probability is the Attack class's own column.
    """
    frame = pd.DataFrame(rows, columns=feature_columns)
    start = time.perf_counter()
    probabilities = np.asarray(pipeline.predict_proba(frame))
    elapsed_ms = (time.perf_counter() - start) * 1000
    classes = list(pipeline.classes_)
    verdicts = []
    for row in probabilities:
        index = int(np.argmax(row))
        verdicts.append((int(classes[index]), float(row[index]), attack_probability(row, classes)))
    return verdicts, elapsed_ms


def classify_rows(pipeline, rows, feature_columns):
    """``score_rows`` without the attack probability: ``(class, confidence)`` per row."""
    verdicts, elapsed_ms = score_rows(pipeline, rows, feature_columns)
    return [(predicted, confidence) for predicted, confidence, _ in verdicts], elapsed_ms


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
