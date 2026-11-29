"""Release 0.8 measurement (spec 2026-11-30 section 10): what the Incoming tab and grouping change
for a person, on PC A's own recorded browsing.

Each recording is read by the app's own flow tracker and scored by the active model's bundle
(local model 97: model 72's detector and its attack-type part), the way the Live Monitor scores a
capture. Every flow is then seen from PC A (the address in the most flows of the recording), and
the script counts the alerts in total, the alerts on the default Incoming tab, and the incidents
they make (one per address and direction, split after ten quiet minutes, as alert_incidents).

    venv\\Scripts\\python.exe test-results\\release_0_8\\measure_directions.py [DATA_FOLDER]

The recordings and the bundle are not in git; DATA_FOLDER (default: this repository) is the
folder that holds research\\dataset\\processed and saved_models. Writes measure_directions.json
next to this file. Reads only; changes nothing.
"""

import collections
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
DATA = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT

import joblib  # noqa: E402
from scapy.layers import inet, l2  # noqa: E402,F401  (decoders, as the app loads them)
from scapy.utils import PcapReader  # noqa: E402

from services.attack_types import load_type_part  # noqa: E402
from services.flow_tracker_service import FlowTracker, packet_info_from_scapy  # noqa: E402
from services.live_monitor_service import _build_flow_row  # noqa: E402
from services.network_side import direction, place, remote_address  # noqa: E402
from services.scoring_service import score_batch  # noqa: E402

HERE = Path(__file__).resolve().parent
PROCESSED = DATA / "research" / "dataset" / "processed"
RECORDINGS = {
    "run13/fresh_generator.pcap": "PC A browsing, generator sites (training run 13 step 4)",
    "run13/fresh_unseen.pcap": "PC A browsing, sites the model never saw (run 13 step 4)",
    "def19/final_browser.pcap": "PC A browsing, DEF-19 final check",
    "def19/final_unseen.pcap": "PC A browsing, unseen sites, DEF-19 final check",
}
BUNDLE = DATA / "saved_models" / "attack_types_v1" / "bundle_model_72.joblib"
GAP_SECONDS = 600
BATCH = 256


def flows_of(path):
    tracker, flows = FlowTracker(), []
    with PcapReader(str(path)) as reader:
        for packet in reader:
            info = packet_info_from_scapy(packet)
            if info is not None:
                flows.extend(tracker.add_packet(info))
    flows.extend(tracker.flush())
    return flows


def this_pc(flows):
    """The address in the most flows: the recording PC is one end of nearly every flow."""
    counts = collections.Counter()
    for flow in flows:
        counts.update({flow["source_ip"], flow["destination_ip"]})
    return counts.most_common(1)[0][0]


def incidents(alerts):
    """Alerts per (remote address, direction), split after GAP_SECONDS of quiet."""
    streams = collections.defaultdict(list)
    for alert in alerts:
        streams[(alert["remote"], alert["direction"])].append(alert["time"])
    count = 0
    for times in streams.values():
        times.sort()
        count += 1 + sum(1 for before, after in zip(times, times[1:])
                         if after - before > GAP_SECONDS)
    return count


def measure(artifact, types, path):
    flows = flows_of(path)
    pc = this_pc(flows)
    local = frozenset({pc})
    columns = list(artifact["feature_columns"])
    numeric = set(artifact.get("numeric_columns") or [])
    defaults = artifact.get("feature_defaults") or {}
    alerts, ways = [], collections.Counter()
    for start in range(0, len(flows), BATCH):
        chunk = flows[start:start + BATCH]
        rows = [_build_flow_row(flow["features"], columns, numeric, defaults) for flow in chunk]
        verdicts, type_fields, _, _ = score_batch(artifact["pipeline"], rows, columns, types)
        for flow, (predicted, _confidence, _score), fields in zip(chunk, verdicts, type_fields):
            way = direction(flow["source_ip"], flow["destination_ip"], local) or "unknown"
            ways[way] += 1
            if predicted == 1:
                remote = remote_address(way, flow["source_ip"], flow["destination_ip"])
                alerts.append({"direction": way, "remote": remote, "place": place(remote),
                               "time": flow["last_ts"],
                               "type": (fields or {}).get("attack_type")})
    by_way = collections.Counter(alert["direction"] for alert in alerts)
    incoming = [alert for alert in alerts if alert["direction"] == "incoming"]
    span = (max(flow["last_ts"] for flow in flows) - min(flow["first_ts"] for flow in flows))
    return {
        "flows": len(flows), "seconds": round(span, 1), "this_pc": pc,
        "flows_by_direction": dict(ways),
        "alerts": len(alerts), "alerts_by_direction": dict(by_way),
        "alerts_on_incoming_tab": len(incoming),
        "incoming_alerts_from": dict(collections.Counter(alert["place"] for alert in incoming)),
        "incidents_all": incidents(alerts),
        "incidents_on_incoming_tab": incidents(incoming),
        "outgoing_alert_types": dict(collections.Counter(
            alert["type"] or "untyped" for alert in alerts if alert["direction"] == "outgoing")),
    }


def main():
    artifact = joblib.load(BUNDLE)
    types, problem = load_type_part(artifact)
    if types is None:
        raise SystemExit(f"The bundle has no usable type part: {problem}")
    results = {name: {"what": what, **measure(artifact, types, PROCESSED / name)}
               for name, what in RECORDINGS.items()}
    total = {key: sum(item[key] for item in results.values())
             for key in ("flows", "alerts", "alerts_on_incoming_tab", "incidents_all",
                         "incidents_on_incoming_tab")}
    total["seconds"] = round(sum(item["seconds"] for item in results.values()), 1)
    report = {"bundle": str(BUNDLE.relative_to(DATA)), "gap_seconds": GAP_SECONDS,
              "recordings": results, "total": total}
    (HERE / "measure_directions.json").write_text(json.dumps(report, indent=2) + "\n",
                                                  encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
