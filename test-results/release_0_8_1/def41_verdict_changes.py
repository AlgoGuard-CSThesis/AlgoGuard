"""DEF-41's fix: which records change verdict, and how they compare with what the model learned.

For TC4-11's four recordings, scores every record as release 0.8.0 reads it and as this branch
reads it (deployment 5's bundle), and describes the records whose verdict changes: protocol,
state, end reason, whether the record turned round, and whether it holds packets from only one
side. It also counts, in run 13's training file (the active model's), the rows with no packet
from one side, and how many of PC A's benign training rows 0.8.0's tracker orients from the
answering side.

    venv\\Scripts\\python.exe test-results\\release_0_8_1\\def41_verdict_changes.py <DATA_FOLDER>

Read-only; writes def41_verdict_changes.json next to this file. Counts only, no addresses.
"""

import collections
import json
import sys
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import def41_fix_check as check  # noqa: E402  (loads 0.8.0's tracker and measure_directions)

base = check.base


def scored(artifact, types_part, flows):
    columns = list(artifact["feature_columns"])
    numeric = set(artifact.get("numeric_columns") or [])
    defaults = artifact.get("feature_defaults") or {}
    found = []
    for start in range(0, len(flows), base.BATCH):
        chunk = flows[start:start + base.BATCH]
        rows = [base._build_flow_row(flow["features"], columns, numeric, defaults)
                for flow in chunk]
        verdicts, _, _, _ = base.score_batch(artifact["pipeline"], rows, columns, types_part)
        found.extend((int(predicted), float(score)) for predicted, _confidence, score in verdicts)
    return found


def one_sided(features):
    return "no packet from the starter" if not features["spkts"] else (
        "no packet from the other side" if not features["dpkts"] else "both sides")


def describe(before, after, turned):
    features = after["features"]
    return {"proto": features["proto"], "state": features["state"],
            "end_reason": after["end_reason"], "turned_round": turned,
            "packets": one_sided(features)}


def training_counts(data):
    frame = pd.read_csv(data / "research" / "dataset" / "processed" / "run13" / "training.csv",
                        low_memory=False)
    label = frame["label"].astype(int)
    return {
        "rows": len(frame),
        "rows_with_no_source_packet": int((frame["spkts"] == 0).sum()),
        "rows_with_no_destination_packet": int((frame["dpkts"] == 0).sum()),
        "normal_rows": int((label == 0).sum()),
        "normal_rows_with_no_source_packet": int(((frame["spkts"] == 0) & (label == 0)).sum()),
    }


def main():
    artifact = base.joblib.load(base.BUNDLE)
    types_part, problem = base.load_type_part(artifact)
    if types_part is None:
        raise SystemExit(f"The bundle has no usable type part: {problem}")
    changes = collections.Counter()
    alerts_by_packets = {"0.8.0": collections.Counter(), "fixed": collections.Counter()}
    records_by_packets = {"0.8.0": collections.Counter(), "fixed": collections.Counter()}
    turned_alerts = collections.Counter()
    for name in base.RECORDINGS:
        path = base.PROCESSED / name
        old = check.records(path, check.OLD.FlowTracker(), check.OLD.packet_info_from_scapy)
        fixed = check.records(path, check.FlowTracker(), check.packet_info_from_scapy)
        assert len(old) == len(fixed)
        before, after = scored(artifact, types_part, old), scored(artifact, types_part, fixed)
        for flow_old, flow_new, (was, _), (now, _) in zip(old, fixed, before, after):
            turned = ((flow_old["source_ip"], flow_old["source_port"])
                      != (flow_new["source_ip"], flow_new["source_port"]))
            records_by_packets["0.8.0"][one_sided(flow_old["features"])] += 1
            records_by_packets["fixed"][one_sided(flow_new["features"])] += 1
            alerts_by_packets["0.8.0"][one_sided(flow_old["features"])] += was
            alerts_by_packets["fixed"][one_sided(flow_new["features"])] += now
            if turned:
                turned_alerts["0.8.0"] += was
                turned_alerts["fixed"] += now
            if was != now:
                item = describe(flow_old, flow_new, turned)
                changes[(("normal_to_attack" if now else "attack_to_normal"),
                         item["proto"], item["state"], item["end_reason"], item["turned_round"],
                         item["packets"])] += 1
    output = {
        "verdict_changes": [
            {"change": key[0], "proto": key[1], "state": key[2], "end_reason": key[3],
             "turned_round": key[4], "packets": key[5], "records": count}
            for key, count in sorted(changes.items(), key=lambda pair: -pair[1])],
        "alerts_among_turned_records": dict(turned_alerts),
        "records_by_packets": {key: dict(value) for key, value in records_by_packets.items()},
        "alerts_by_packets": {key: dict(value) for key, value in alerts_by_packets.items()},
        "run13_training_file": training_counts(base.DATA),
    }
    (HERE / "def41_verdict_changes.json").write_text(json.dumps(output, indent=2) + "\n",
                                                     encoding="utf-8")
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
