"""DEF-41's fix (release 0.8.1) on PC A's recorded browsing, against what was measured.

Reads TC4-11's four recordings, with deployment 5's bundle:

* release 0.8.0's flow tracker (from git, commit 6b0b7d3): each record from its first packet;
* fix A, the candidate measured for DEF-41 (test-results/release_0_8/def41_orientation_check.py):
  0.8.0's tracker, each record turned round afterwards to the side that started its connection.
  Commit 2651970 put fix A in the tracker and gave exactly these records (all 2,326);
* fix C, what this branch should give: fix A's records, except that the detector reads a record
  in which the starter sent nothing from the side that sent (fix B, see def41_variants.py), with
  the connection counts made over the sides the detector reads;
* this branch's flow tracker.

It checks that this branch gives exactly fix C's records (same boundaries, addresses, features
and connection counts), then measures what a person sees with it, as measure_directions.py does
for 0.8.0: alerts, the Incoming tab, incidents, and this PC's own connections still incoming.

    venv\\Scripts\\python.exe test-results\\release_0_8_1\\def41_fix_check.py <DATA_FOLDER>

DATA_FOLDER holds research\\dataset\\processed and saved_models (not in git). Read-only; writes
def41_fix_check.json next to this file. Counts only, no addresses.
"""

import collections
import copy
import json
import subprocess
import sys
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "test-results" / "release_0_8"))
sys.path.insert(0, str(ROOT))

import measure_directions as base  # noqa: E402  (reads DATA_FOLDER from the command line)

from services.flow_tracker_service import (  # noqa: E402
    CONNECTION_WINDOW,
    SERVICE_PORTS,
    FlowTracker,
    packet_info_from_scapy,
)
from services.network_side import direction  # noqa: E402

RELEASE_0_8_0 = "6b0b7d3"
TEMPORARY = 49152
SWAPS = (("spkts", "dpkts"), ("sbytes", "dbytes"), ("sload", "dload"), ("sinpkt", "dinpkt"))


def tracker_of_0_8_0():
    source = subprocess.run(["git", "show", f"{RELEASE_0_8_0}:services/flow_tracker_service.py"],
                            cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                            check=True).stdout
    module = types.ModuleType("flow_tracker_0_8_0")
    exec(compile(source, "flow_tracker_0_8_0.py", "exec"), module.__dict__)  # noqa: S102
    return module


OLD = tracker_of_0_8_0()


def connection(src_ip, src_port, dst_ip, dst_port, proto):
    return proto, frozenset({(src_ip, src_port), (dst_ip, dst_port)})


def starter(info):
    """The candidate's rule (def41_orientation_check.py)."""
    flags = info.tcp_flags or ""
    if info.proto == "tcp" and "S" in flags and "A" not in flags:
        return info.src_ip, info.src_port
    if (info.src_port < 1024 <= info.dst_port) or (info.src_port < TEMPORARY <= info.dst_port):
        return info.dst_ip, info.dst_port
    return info.src_ip, info.src_port


class CandidateTracker(OLD.FlowTracker):
    """Fix A as measured: 0.8.0's tracker with every record turned round to its connection's
    starter afterwards."""

    def __init__(self):
        super().__init__()
        self.starters = {}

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
                features["service"] = (OLD.SERVICE_PORTS.get(event["destination_port"])
                                       or OLD.SERVICE_PORTS.get(event["source_port"]) or "-")
        return super()._count(events)


def records(path, tracker, to_info):
    flows = []
    with base.PcapReader(str(path)) as reader:
        for packet in reader:
            info = to_info(packet)
            if info is not None:
                flows.extend(tracker.add_packet(info))
    flows.extend(tracker.flush())
    return flows


def fix_a(path):
    return records(path, CandidateTracker(), OLD.packet_info_from_scapy)


def fix_b(flows):
    """Fix A's records, the ones without a packet from their starter turned to the side that
    sent, and the connection counts made again over the final sides, in the same order."""
    turned = []
    for flow in flows:
        flow = copy.deepcopy(flow)
        features = flow["features"]
        flow["features_from_destination"] = features["spkts"] == 0 and features["dpkts"] > 0
        if flow["features_from_destination"]:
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


def fix_c(flows):
    """Fix A's addresses with fix B's features: what this branch's tracker should emit."""
    combined = []
    for flow, read in zip(flows, fix_b(flows)):
        flow = copy.deepcopy(flow)
        flow["features"] = read["features"]
        flow["features_from_destination"] = read["features_from_destination"]
        combined.append(flow)
    return combined


def comparable(flow):
    return (flow["source_ip"], flow["source_port"], flow["destination_ip"],
            flow["destination_port"], flow["protocol"], flow["first_ts"], flow["last_ts"],
            flow["end_reason"], bool(flow.get("features_from_destination")),
            tuple(sorted(flow["features"].items())))


def differences(mine, expected):
    """Records that differ, described without addresses."""
    found = []
    for index, (one, other) in enumerate(zip(mine, expected)):
        if comparable(one) != comparable(other):
            fields = [name for name in ("source_ip", "source_port", "destination_ip",
                                        "destination_port", "protocol", "first_ts", "last_ts",
                                        "end_reason", "features_from_destination")
                      if one.get(name) != other.get(name)]
            fields += [f"features.{name}" for name in one["features"]
                       if one["features"][name] != other["features"].get(name)]
            found.append({"record": index, "differs_in": fields,
                          "ports": [one["source_port"], one["destination_port"]],
                          "end_reason": one["end_reason"]})
    return found


def own_seen_from_server(flow, pc):
    return (flow["destination_ip"] == pc and flow["source_port"] in (80, 443)
            and (flow["destination_port"] or 0) >= TEMPORARY)


def main():
    artifact = base.joblib.load(base.BUNDLE)
    types_part, problem = base.load_type_part(artifact)
    if types_part is None:
        raise SystemExit(f"The bundle has no usable type part: {problem}")
    report, totals = {}, collections.Counter()
    for name, what in base.RECORDINGS.items():
        path = base.PROCESSED / name
        old = records(path, OLD.FlowTracker(), OLD.packet_info_from_scapy)
        expected = fix_c(fix_a(path))
        mine = records(path, FlowTracker(), packet_info_from_scapy)
        pc = base.this_pc(mine)
        local = frozenset({pc})
        turned = sum(1 for before, after in zip(old, mine)
                     if (before["source_ip"], before["source_port"])
                     != (after["source_ip"], after["source_port"]))
        diff = differences(mine, expected) if len(mine) == len(expected) else None
        measured = base.measure(artifact, types_part, path)  # this branch's tracker
        incoming = [flow for flow in mine
                    if direction(flow["source_ip"], flow["destination_ip"], local) == "incoming"]
        report[name] = {
            "what": what,
            "records": {"release_0_8_0": len(old), "fix_c": len(expected),
                        "this_branch": len(mine)},
            "same_as_fix_c": diff == [],
            "differences": diff if diff is None else diff[:5],
            "difference_count": None if diff is None else len(diff),
            "records_turned_round_from_0_8_0": turned,
            "records_the_detector_reads_from_the_destination": sum(
                1 for flow in mine if flow["features_from_destination"]),
            "incoming_own_connections_seen_from_the_server": sum(
                1 for flow in incoming if own_seen_from_server(flow, pc)),
            "measured": {key: value for key, value in measured.items() if key != "this_pc"},
        }
        item = report[name]
        totals.update({
            "records": len(mine),
            "records_differing_from_fix_c": item["difference_count"] or 0,
            "records_turned_round_from_0_8_0": turned,
            "records_the_detector_reads_from_the_destination":
                item["records_the_detector_reads_from_the_destination"],
            "incoming_records": measured["flows_by_direction"].get("incoming", 0),
            "incoming_own_connections_seen_from_the_server":
                item["incoming_own_connections_seen_from_the_server"],
            "alerts": measured["alerts"],
            "alerts_on_incoming_tab": measured["alerts_on_incoming_tab"],
            "incidents_all": measured["incidents_all"],
            "incidents_on_incoming_tab": measured["incidents_on_incoming_tab"],
        })
    output = {"bundle": str(base.BUNDLE.relative_to(base.DATA)),
              "release_0_8_0_commit": RELEASE_0_8_0,
              "all_same_as_fix_c": all(item["same_as_fix_c"] for item in report.values()),
              "recordings": report, "total": dict(totals)}
    (HERE / "def41_fix_check.json").write_text(json.dumps(output, indent=2) + "\n",
                                               encoding="utf-8")
    print(json.dumps({"all_same_as_fix_c": output["all_same_as_fix_c"],
                      "total": output["total"]}, indent=2))


if __name__ == "__main__":
    main()
