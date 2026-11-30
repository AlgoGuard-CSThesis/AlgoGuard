"""DEF-41: three ways to read PC A's recorded browsing, side by side (TC4-11's recordings,
deployment 5's bundle).

* 0.8.0: each record from its first packet's sender (release 0.8.0's tracker, commit 6b0b7d3).
* fix A (this branch): each record from the side that started its connection.
* fix B: as fix A, except a record in which the starter sent nothing (the other side's packets
  after a quiet spell) is read from the side that sent, as every record in UNSW-NB15 and in run
  13's training file has at least one packet from its source. Made here by turning such records
  round after the tracker and counting the connection features again.

* fix C: the model reads fix B's records (each with a packet from its source), while the
  direction and the addresses a person sees follow fix A (the side that started the connection).

For each: records, records without a packet from their source, incoming records, this PC's own
web connections counted as incoming, alerts, alerts on the Incoming tab, incidents.

    venv\\Scripts\\python.exe test-results\\release_0_8_1\\def41_variants.py <DATA_FOLDER>

Read-only; writes def41_variants.json next to this file. Counts only, no addresses.
"""

import collections
import copy
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import def41_fix_check as check  # noqa: E402

from services.flow_tracker_service import CONNECTION_WINDOW, SERVICE_PORTS  # noqa: E402
from services.network_side import direction, remote_address  # noqa: E402

base = check.base
SWAPS = check.SWAPS


def fix_b(flows):
    """Fix A's records, the ones without a packet from their starter turned to the sender, and
    the connection counts made again over the final sides, in the same order."""
    turned = []
    for flow in flows:
        flow = copy.deepcopy(flow)
        features = flow["features"]
        if features["spkts"] == 0 and features["dpkts"] > 0:
            flow["source_ip"], flow["destination_ip"] = flow["destination_ip"], flow["source_ip"]
            flow["source_port"], flow["destination_port"] = (flow["destination_port"],
                                                             flow["source_port"])
            for left, right in SWAPS:
                features[left], features[right] = features[right], features[left]
            features["service"] = (SERVICE_PORTS.get(flow["destination_port"])
                                   or SERVICE_PORTS.get(flow["source_port"]) or "-")
        turned.append(flow)
    recent = collections.deque(maxlen=CONNECTION_WINDOW)
    for flow in turned:
        features = flow["features"]
        src, dst, service = flow["source_ip"], flow["destination_ip"], features["service"]
        recent.append((src, dst, service))
        features["ct_dst_src_ltm"] = sum(1 for s, d, _ in recent if s == src and d == dst)
        features["ct_dst_ltm"] = sum(1 for _, d, _ in recent if d == dst)
        features["ct_srv_dst"] = sum(1 for _, d, sv in recent if d == dst and sv == service)
    return turned


def summary(artifact, types_part, flows, pc, read=None):
    """``read``: the records the model reads, when they differ from the ones a person sees."""
    local = frozenset({pc})
    columns = list(artifact["feature_columns"])
    numeric = set(artifact.get("numeric_columns") or [])
    defaults = artifact.get("feature_defaults") or {}
    read = flows if read is None else read
    ways, alerts = collections.Counter(), []
    own_incoming = 0
    for start in range(0, len(flows), base.BATCH):
        chunk = flows[start:start + base.BATCH]
        rows = [base._build_flow_row(flow["features"], columns, numeric, defaults)
                for flow in read[start:start + base.BATCH]]
        verdicts, _, _, _ = base.score_batch(artifact["pipeline"], rows, columns, types_part)
        for flow, (predicted, _confidence, _score) in zip(chunk, verdicts):
            way = direction(flow["source_ip"], flow["destination_ip"], local) or "unknown"
            ways[way] += 1
            own_incoming += way == "incoming" and check.own_seen_from_server(flow, pc)
            if predicted == 1:
                alerts.append({"direction": way, "time": flow["last_ts"],
                               "remote": remote_address(way, flow["source_ip"],
                                                        flow["destination_ip"])})
    incoming = [alert for alert in alerts if alert["direction"] == "incoming"]
    return {
        "records": len(flows),
        "records_the_model_reads_without_a_source_packet": sum(
            1 for flow in read if flow["features"]["spkts"] == 0),
        "incoming_records": ways.get("incoming", 0),
        "own_web_connections_counted_incoming": own_incoming,
        "alerts": len(alerts),
        "alerts_on_incoming_tab": len(incoming),
        "incidents_all": base.incidents(alerts),
        "incidents_on_incoming_tab": base.incidents(incoming),
    }


def main():
    artifact = base.joblib.load(base.BUNDLE)
    types_part, problem = base.load_type_part(artifact)
    if types_part is None:
        raise SystemExit(f"The bundle has no usable type part: {problem}")
    report = {}
    totals = {name: collections.Counter()
              for name in ("release_0_8_0", "fix_a", "fix_b", "fix_c")}
    for name in base.RECORDINGS:
        path = base.PROCESSED / name
        old = check.records(path, check.OLD.FlowTracker(), check.OLD.packet_info_from_scapy)
        fixed = check.records(path, check.FlowTracker(), check.packet_info_from_scapy)
        pc = base.this_pc(fixed)
        read_b = fix_b(fixed)
        report[name] = {"release_0_8_0": summary(artifact, types_part, old, pc),
                        "fix_a": summary(artifact, types_part, fixed, pc),
                        "fix_b": summary(artifact, types_part, read_b, pc),
                        "fix_c": summary(artifact, types_part, fixed, pc, read=read_b)}
        for variant, counts in report[name].items():
            totals[variant].update(counts)
    output = {"bundle": str(base.BUNDLE.relative_to(base.DATA)), "recordings": report,
              "total": {variant: dict(counts) for variant, counts in totals.items()}}
    (HERE / "def41_variants.json").write_text(json.dumps(output, indent=2) + "\n",
                                              encoding="utf-8")
    print(json.dumps(output["total"], indent=2))


if __name__ == "__main__":
    main()
