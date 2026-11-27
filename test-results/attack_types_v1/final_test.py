"""Attack-type model, step 3 (protocol.md): the one-time test.

Refuses to run if final.json exists. Checks the test file's SHA-256 and recomputes run 13's
verdicts, which must reproduce its recorded test exactly. Then names the types of the attack rows
and of run 13's false alarms, on the test file and on PC A's two fresh browsing recordings, and
applies the ship rule. Writes final.json and final_summary.md.

    python test-results/attack_types_v1/final_test.py
    python test-results/attack_types_v1/final_test.py --dry-run <stand-in csv> <output folder>

--dry-run checks the mechanics on a stand-in file and writes only to the given folder.
"""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from common import (
    COLUMNS,
    FINAL_TEST,
    FRESH,
    HERE,
    LEVELS,
    ROOT,
    RUN11_MANIFEST,
    RUN13_CONFUSION,
    RUN13_DIR,
    RUN13_MODEL,
    SHIP_NAMED,
    SHIP_RIGHT,
    TYPE_MODEL,
    breakdown,
    keep_awake,
    name_types,
    recording_flows,
    sha256,
)


def verdicts(artifact, frame):
    """Run 13's Normal (0) or Attack (1) verdicts, as the app gives them (line inside the model)."""
    return np.asarray(artifact["pipeline"].predict(frame[artifact["feature_columns"]])).astype(int)


def types_given(shown):
    counts = pd.Series(shown, dtype=object).value_counts()
    return {str(name): {"count": int(count), "level": LEVELS[str(name)]}
            for name, count in counts.items()}


def pct(value):
    return "-" if value is None else f"{value:.1%}"


def given(table):
    return ", ".join(f"{name} {item['count']}" for name, item in table.items()) or "none"


def summary_text(report):
    caught, every = report["caught_attacks"], report["all_attacks"]
    rows = [f"| {name} | {cell['rows']:,} | {pct(cell.get('named_right'))} | "
            f"{pct(cell.get('named_wrong'))} | {pct(cell.get('unclear'))} |"
            for name, cell in caught["by_type"].items()]
    fresh = [f"- {name} ({item['flagged']} of {item['flows']} flows flagged): "
             f"{given(item['types_given'])}" for name, item in report["fresh_recordings"].items()]
    verdict = "met: the app work follows" if report["ship"] else "not met: nothing ships"
    text = [
        "# Attack-type model: the one-time test", "",
        "Protocol: `protocol.md`." + (" **Dry run on a stand-in: not a result.**"
                                      if report["dry_run"] else ""), "",
        f"Run 13 reproduced its recorded test: {report['run13_reproduced']} "
        f"({report['run13_confusion']}).", "",
        "## Attacks run 13 catches", "",
        f"{caught['rows']:,} rows: {pct(caught['share_named'])} named, "
        f"{pct(caught['right_when_named'])} right when named.", "",
        "| Type | Rows | Named right | Named wrong | Unclear |", "|---|---|---|---|---|",
        *rows, "",
        f"All {every['rows']:,} attack rows: {pct(every['share_named'])} named, "
        f"{pct(every['right_when_named'])} right when named.", "",
        "## Types given to run 13's false alarms", "",
        f"- Test file ({report['false_alarms']['rows']:,} normal rows flagged): "
        f"{given(report['false_alarms']['types_given'])}",
        *fresh, "",
        "## Ship rule", "",
        f"On the attacks run 13 catches: right when named at least {SHIP_RIGHT:.0%} and at least "
        f"{SHIP_NAMED:.0%} named. **{verdict}**."]
    return "\n".join(text) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", nargs=2, metavar=("DATA", "OUT"))
    args = parser.parse_args()
    keep_awake()
    dry = args.dry_run is not None
    data_path = Path(args.dry_run[0]).resolve() if dry else FINAL_TEST
    out = Path(args.dry_run[1]) if dry else HERE
    if not dry:
        if (HERE / "final.json").exists():
            raise SystemExit("The one-time test has already run; it is not run again.")
        manifest = json.loads(RUN11_MANIFEST.read_text(encoding="utf-8"))
        if sha256(FINAL_TEST) != manifest["final_test"]["sha256"]:
            raise SystemExit("The test file differs from run 11's manifest.")
    trained = json.loads((HERE / "train.json").read_text(encoding="utf-8"))
    if sha256(TYPE_MODEL) != trained["sha256"]:
        raise SystemExit("The type model differs from train.json.")
    part = joblib.load(TYPE_MODEL)
    classes, lines, type_model = part["classes"], part["lines"], part["pipeline"]
    artifact = joblib.load(RUN13_MODEL)

    data = pd.read_csv(data_path).replace([np.inf, -np.inf], np.nan)
    label = data["label"].astype(int).to_numpy()
    verdict = verdicts(artifact, data)
    confusion = {"true_normal": int(((label == 0) & (verdict == 0)).sum()),
                 "false_alarms": int(((label == 0) & (verdict == 1)).sum()),
                 "missed": int(((label == 1) & (verdict == 0)).sum()),
                 "caught": int(((label == 1) & (verdict == 1)).sum())}
    if not dry and confusion != RUN13_CONFUSION:
        raise SystemExit(f"Run 13's verdicts do not reproduce its recorded test: {confusion}")
    shown, _ = name_types(np.asarray(type_model.predict_proba(data[COLUMNS])), classes, lines)
    truth = data["attack_cat"].astype(str).str.strip().to_numpy(dtype=object)
    attacks, caught = label == 1, (label == 1) & (verdict == 1)
    false_alarms = (label == 0) & (verdict == 1)
    on_caught = breakdown(shown[caught], truth[caught], classes)

    recorded = json.loads((RUN13_DIR / "fresh_run13.json").read_text(encoding="utf-8"))
    fresh = {}
    for path in FRESH:
        flows = recording_flows(path)
        flagged = verdicts(artifact, flows) == 1
        share = round(float(flagged.mean()), 4)
        matches = share == recorded["recordings"][path.name]["run_13"]
        if not dry and not matches:
            raise SystemExit(f"{path.name}: run 13 now flags {share}, unlike its record.")
        flagged_shown = np.array([], dtype=object)
        if flagged.any():
            flagged_proba = np.asarray(type_model.predict_proba(flows.loc[flagged, COLUMNS]))
            flagged_shown, _ = name_types(flagged_proba, classes, lines)
        fresh[path.name] = {"flows": int(len(flows)), "flagged": int(flagged.sum()),
                            "share": share, "matches_record": matches,
                            "types_given": types_given(flagged_shown)}

    ship = (on_caught["share_named"] is not None and on_caught["right_when_named"] is not None
            and on_caught["share_named"] >= SHIP_NAMED
            and on_caught["right_when_named"] >= SHIP_RIGHT)
    data_file = (data_path.relative_to(ROOT).as_posix()
                 if data_path.is_relative_to(ROOT) else str(data_path))
    report = {"protocol": "test-results/attack_types_v1/protocol.md", "dry_run": dry,
              "data": {"file": data_file, "sha256": sha256(data_path), "rows": int(len(data))},
              "type_model_sha256": trained["sha256"], "classes": classes, "lines": lines,
              "run13_confusion": confusion, "run13_reproduced": confusion == RUN13_CONFUSION,
              "all_attacks": breakdown(shown[attacks], truth[attacks], classes),
              "caught_attacks": on_caught,
              "false_alarms": {"rows": int(false_alarms.sum()),
                               "types_given": types_given(shown[false_alarms])},
              "fresh_recordings": fresh,
              "ship_rule": {"right_when_named_at_least": SHIP_RIGHT,
                            "share_named_at_least": SHIP_NAMED},
              "ship": ship}
    out.mkdir(parents=True, exist_ok=True)
    (out / "final.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out / "final_summary.md").write_text(summary_text(report), encoding="utf-8")
    print(summary_text(report))


if __name__ == "__main__":
    main()
