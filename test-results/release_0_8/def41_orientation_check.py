"""DEF-41: this PC's own connections counted as incoming, on PC A's recorded browsing.

Reads the four recordings of TC4-11 twice, with deployment 5's bundle:

* as release 0.8 reads them: a record's source is whoever sent its first packet, so a
  connection that went quiet for the idle timeout (15 s) and then went on with the server's
  packet, or that was already open when the recording began, becomes a record from the server;
* with the candidate fix: every record of a connection is oriented from the side that started
  it: the sender of its SYN, else the side on a temporary port (49152 and up, or 1024 and up
  against a well-known port below 1024), else the first sender.

For both it counts each direction, the incoming records that are this PC's own connections seen
from the server (a web port, 80 or 443, to a temporary port on this PC), the alerts by
direction, and how many records the fix turns round and whose verdict changes.

    venv\\Scripts\\python.exe test-results\\release_0_8\\def41_orientation_check.py [DATA_FOLDER]

Read-only; writes def41_orientation_check.json next to this file. Counts only.
"""

import collections
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import measure_directions as base  # noqa: E402

from services.flow_tracker_service import (  # noqa: E402
    SERVICE_PORTS,
    FlowTracker,
    packet_info_from_scapy,
)
from services.live_monitor_service import _build_flow_row  # noqa: E402
from services.network_side import direction  # noqa: E402
from services.scoring_service import score_batch  # noqa: E402

TEMPORARY = 49152
SWAPS = (("spkts", "dpkts"), ("sbytes", "dbytes"), ("sload", "dload"), ("sinpkt", "dinpkt"))


def connection(src_ip, src_port, dst_ip, dst_port, proto):
    return proto, frozenset({(src_ip, src_port), (dst_ip, dst_port)})


def starter(info):
    """Which side started a connection whose first packet this is."""
    flags = info.tcp_flags or ""
    if info.proto == "tcp" and "S" in flags and "A" not in flags:
        return info.src_ip, info.src_port
    if (info.src_port < 1024 <= info.dst_port) or (info.src_port < TEMPORARY <= info.dst_port):
        return info.dst_ip, info.dst_port
    return info.src_ip, info.src_port


class InitiatorTracker(FlowTracker):
    """The candidate fix: records leave the tracker oriented from the connection's starter."""

    def __init__(self):
        super().__init__()
        self.starters = {}
        self.turned = 0

    def add_packet(self, info):
        if info.proto in ("tcp", "udp"):
            key = connection(info.src_ip, info.src_port, info.dst_ip, info.dst_port, info.proto)
            flags = info.tcp_flags or ""
            if key not in self.starters or (info.proto == "tcp" and "S" in flags
                                            and "A" not in flags):
                self.starters[key] = starter(info)
        return super().add_packet(info)

    def _count(self, events):
        for event in events:
            key = connection(event["source_ip"], event["source_port"], event["destination_ip"],
                             event["destination_port"], event["protocol"])
            first = self.starters.get(key)
            if first and (event["source_ip"], event["source_port"]) != first:
                event["source_ip"], event["destination_ip"] = (event["destination_ip"],
                                                               event["source_ip"])
                event["source_port"], event["destination_port"] = (event["destination_port"],
                                                                   event["source_port"])
                features = event["features"]
                for left, right in SWAPS:
                    features[left], features[right] = features[right], features[left]
                features["service"] = (SERVICE_PORTS.get(event["destination_port"])
                                       or SERVICE_PORTS.get(event["source_port"]) or "-")
                self.turned += 1
        return super()._count(events)


def records(path, tracker):
    flows = []
    with base.PcapReader(str(path)) as reader:
        for packet in reader:
            info = packet_info_from_scapy(packet)
            if info is not None:
                flows.extend(tracker.add_packet(info))
    flows.extend(tracker.flush())
    return flows


def verdicts(artifact, types, flows):
    columns = list(artifact["feature_columns"])
    numeric = set(artifact.get("numeric_columns") or [])
    defaults = artifact.get("feature_defaults") or {}
    found = []
    for start in range(0, len(flows), base.BATCH):
        chunk = flows[start:start + base.BATCH]
        rows = [_build_flow_row(flow["features"], columns, numeric, defaults) for flow in chunk]
        scored, _, _, _ = score_batch(artifact["pipeline"], rows, columns, types)
        found.extend(int(predicted) for predicted, _confidence, _score in scored)
    return found


def own_seen_from_server(flow, pc):
    return (flow["destination_ip"] == pc and flow["source_port"] in (80, 443)
            and (flow["destination_port"] or 0) >= TEMPORARY)


def summary(flows, flagged, pc):
    local = frozenset({pc})
    ways = [direction(flow["source_ip"], flow["destination_ip"], local) or "unknown"
            for flow in flows]
    incoming = [flow for flow, way in zip(flows, ways) if way == "incoming"]
    return {
        "records": len(flows),
        "by_direction": dict(collections.Counter(ways)),
        "incoming_own_connections_seen_from_the_server": sum(
            1 for flow in incoming if own_seen_from_server(flow, pc)),
        "incoming_by_end_reason": dict(collections.Counter(flow["end_reason"]
                                                           for flow in incoming)),
        "alerts": sum(flagged),
        "alerts_by_direction": dict(collections.Counter(
            way for way, hit in zip(ways, flagged) if hit)),
        "incoming_alerts_own_connections_seen_from_the_server": sum(
            1 for flow, way, hit in zip(flows, ways, flagged)
            if hit and way == "incoming" and own_seen_from_server(flow, pc)),
    }


def main():
    artifact = base.joblib.load(base.BUNDLE)
    types, problem = base.load_type_part(artifact)
    if types is None:
        raise SystemExit(f"The bundle has no usable type part: {problem}")
    report, totals = {}, collections.Counter()
    for name in base.RECORDINGS:
        path = base.PROCESSED / name
        now = records(path, FlowTracker())
        candidate_tracker = InitiatorTracker()
        fixed = records(path, candidate_tracker)
        assert len(now) == len(fixed), "the fix must not change where records begin and end"
        pc = base.this_pc(now)
        before, after = verdicts(artifact, types, now), verdicts(artifact, types, fixed)
        report[name] = {
            "release_0_8": summary(now, before, pc),
            "candidate_fix": summary(fixed, after, pc),
            "records_turned_round": candidate_tracker.turned,
            "verdicts_changed": {
                "normal_to_attack": sum(1 for b, a in zip(before, after) if a > b),
                "attack_to_normal": sum(1 for b, a in zip(before, after) if a < b),
            },
        }
        item = report[name]
        totals.update({
            "records": item["release_0_8"]["records"],
            "turned_round": item["records_turned_round"],
            "incoming_0_8": item["release_0_8"]["by_direction"].get("incoming", 0),
            "incoming_fix": item["candidate_fix"]["by_direction"].get("incoming", 0),
            "incoming_own_seen_from_server_0_8":
                item["release_0_8"]["incoming_own_connections_seen_from_the_server"],
            "incoming_own_seen_from_server_fix":
                item["candidate_fix"]["incoming_own_connections_seen_from_the_server"],
            "alerts_0_8": item["release_0_8"]["alerts"],
            "alerts_fix": item["candidate_fix"]["alerts"],
            "incoming_alerts_0_8": item["release_0_8"]["alerts_by_direction"].get("incoming", 0),
            "incoming_alerts_fix": item["candidate_fix"]["alerts_by_direction"].get("incoming",
                                                                                     0),
            "normal_to_attack": item["verdicts_changed"]["normal_to_attack"],
            "attack_to_normal": item["verdicts_changed"]["attack_to_normal"],
        })
    output = {"bundle": str(base.BUNDLE.relative_to(base.DATA)), "recordings": report,
              "total": dict(totals)}
    (HERE / "def41_orientation_check.json").write_text(json.dumps(output, indent=2) + "\n",
                                                       encoding="utf-8")
    print(json.dumps(output["total"], indent=2))


if __name__ == "__main__":
    main()
