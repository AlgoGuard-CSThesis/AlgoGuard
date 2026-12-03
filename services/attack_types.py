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
# Release 0.8.4: every type with its estimate, most likely first, for this computer's own pages
# (the Live Monitor and Manual Prediction). It is never uploaded: the cloud keeps the two above.
TYPE_SCORES = "attack_type_scores"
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
    """The six type fields for each row of ``frame`` (rows the detector called Attack), and
    ``TYPE_SCORES``: every type with its estimate, most likely first (release 0.8.4)."""
    if len(frame) == 0:
        return []
    classes = list(part["classes"])
    named = []
    for row in part["pipeline"].predict_proba(frame):
        order = sorted(range(len(classes)), key=lambda index: -row[index])
        first, second = order[:2]
        top, p1 = classes[first], float(row[first])
        line = part["lines"].get(top)
        named.append({
            "attack_type": top if line is not None and p1 >= line else UNCLEAR,
            "attack_type_guess_1": top, "attack_type_p1": p1,
            "attack_type_guess_2": classes[second], "attack_type_p2": float(row[second]),
            "attack_type_policy": TYPE_POLICY,
            TYPE_SCORES: [[classes[index], float(row[index])] for index in order],
        })
    return named


def percent_text(probability) -> str:
    """An estimate as a whole percentage ("41%"); under half a percent reads "<1%"."""
    if probability is None:
        return ""
    value = float(probability)
    return "<1%" if 0 < value < 0.005 else f"{value * 100:.0f}%"


def name_attack_types(part, rows, feature_columns):
    """``name_attack_frame`` for flow rows given as lists or dicts in ``feature_columns``."""
    if not rows:
        return []
    return name_attack_frame(part, pd.DataFrame(rows, columns=list(feature_columns)))
