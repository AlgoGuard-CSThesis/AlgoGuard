"""Read-only: how many stored alerts of the hosted pilot's live sessions the release 0.10 chatter
rule marks (spec 2026-12-07 section 6). No secrets or names are printed or written.

    venv\\Scripts\\python.exe test-results\\release_0_10\\measure_chatter.py <folder with
        .env.maintainer> <out json> [first capture] [last capture]

The connection is opened read-only, so the database refuses any change. Each stored alert's flow is
asked the rule exactly as the monitors ask it (services/home_chatter.py), with this PC's networks
and broadcast addresses read now: the sessions were recorded on this PC (PC A). Alerts the port-scan
check raised (policy port-scan-v1) are never marked, as in the monitors.
"""
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import maintainer_env  # noqa: E402
from cloud_migrate import connect  # noqa: E402
from services.home_chatter import chatter_reason  # noqa: E402
from services.network_side import broadcast_addresses, parse, this_pc_networks  # noqa: E402

CREDENTIALS = Path(sys.argv[1]).resolve() / ".env.maintainer"
OUT = Path(sys.argv[2])
FIRST, LAST = (int(sys.argv[3]), int(sys.argv[4])) if len(sys.argv) > 4 else (98, 102)

maintainer_env.MAINTAINER_ENV_FILE = CREDENTIALS
maintainer_env.load_maintainer_env()
networks, broadcasts = this_pc_networks(), broadcast_addresses()
connection = connect(maintainer_env.require_database_url())
connection.set_session(readonly=True)
try:
    with connection.cursor() as cursor:
        cursor.execute(
            "select t.capture_id, t.direction, t.source_ip, t.destination_ip, t.protocol, "
            "t.destination_port, p.attack_type_policy, a.severity_level "
            "from public.alert a join public.prediction p on p.prediction_id=a.prediction_id "
            "join public.network_traffic t on t.traffic_id=p.traffic_id "
            "where t.capture_id between %s and %s order by t.capture_id, a.alert_id",
            (FIRST, LAST))
        rows = cursor.fetchall()
        cursor.execute("select capture_id, flows_emitted, status from public.capture_session "
                       "where capture_id between %s and %s order by capture_id", (FIRST, LAST))
        captures = {capture: {"flows_emitted": flows, "status": status}
                    for capture, flows, status in cursor.fetchall()}
finally:
    connection.close()

sessions = {}
for capture, direction, source, destination, protocol, port, policy, severity in rows:
    entry = sessions.setdefault(str(capture), {
        **captures.get(capture, {}), "stored_alerts": 0, "port_scan_alerts": 0,
        "chatter_alerts": 0, "by_reason": Counter(), "by_direction": Counter(),
        "group_or_broadcast_destinations": Counter(), "severity_before": Counter()})
    entry["stored_alerts"] += 1
    if policy == "port-scan-v1":
        entry["port_scan_alerts"] += 1
        continue
    reason = chatter_reason(source, destination, protocol, port, networks=networks,
                            broadcasts=broadcasts)
    if not reason:
        continue
    entry["chatter_alerts"] += 1
    entry["by_reason"][reason] += 1
    entry["by_direction"][direction or "(none)"] += 1
    entry["severity_before"][severity] += 1
    parsed = parse(destination)
    if parsed is not None and (parsed.is_multicast or str(parsed) in broadcasts
                               or str(parsed) == "255.255.255.255"):
        entry["group_or_broadcast_destinations"][f"{destination}:{port}"] += 1

total_alerts = sum(entry["stored_alerts"] for entry in sessions.values())
total_chatter = sum(entry["chatter_alerts"] for entry in sessions.values())
report = {
    "captures": [FIRST, LAST],
    "this_pc_networks": sorted(str(network) for network in networks),
    "this_pc_broadcasts": sorted(broadcasts),
    "sessions": {key: {name: dict(value) if isinstance(value, Counter) else value
                       for name, value in entry.items()} for key, entry in sessions.items()},
    "total": {"stored_alerts": total_alerts, "chatter_alerts": total_chatter,
              "other_alerts": total_alerts - total_chatter},
}
OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
print(json.dumps(report, indent=2))
