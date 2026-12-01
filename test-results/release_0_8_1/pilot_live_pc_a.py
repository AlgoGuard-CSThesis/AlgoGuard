"""Read-only: one computer's live capture on the hosted pilot since a Manila time (cycle 4, Test Log
v1.1 row 63: PC A's own installation with 0.8.1, the completion report's section 4 step 6). Counts
only: no addresses or names are written.

    venv\\Scripts\\python.exe pilot_live_pc_a.py <repository folder> <node id> <out json> [since]

<since> is an Asia/Manila time, by default 2026-12-01 02:40. The report of 2026-12-01 03:23 is
pilot_live_pc_a.json.
"""
import ipaddress
import json
import os
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve()
NODE = sys.argv[2]
OUT = Path(sys.argv[3]).resolve()
SINCE = sys.argv[4] if len(sys.argv) > 4 else "2026-12-01 02:40"
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

from cloud_migrate import connect  # noqa: E402
from maintainer_env import load_maintainer_env, require_database_url  # noqa: E402

WINDOW = "recorded_at >= (%s::timestamp at time zone 'Asia/Manila')"


def kind(text):
    try:
        address = ipaddress.ip_address(text)
    except (ValueError, TypeError):
        return "not an address"
    if address.is_multicast:
        return "group"
    if address.is_global:
        return "internet"
    return "local"


load_maintainer_env()
connection = connect(require_database_url())
connection.set_session(readonly=True)
report = {"since_manila": SINCE}
try:
    with connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "select app_version, deployment_id, capture_status, pending_events, "
                "dropped_events, rejected_events, to_char(received_at at time zone 'Asia/Manila', "
                "'YYYY-MM-DD HH24:MI:SS') from public.node_health where node_id = %s", (NODE,))
            row = cursor.fetchone()
            report["pc_a_health"] = dict(zip(
                ["app_version", "deployment_id", "capture_status", "pending", "dropped",
                 "rejected", "received_manila"], row)) if row else None
            cursor.execute("select app_version, deployment_id, count(*) from public.node_health "
                           "group by 1, 2 order by 1, 2")
            report["computers_by_version"] = [
                {"app_version": v, "deployment_id": d, "computers": n}
                for v, d, n in cursor.fetchall()]
            cursor.execute(
                "select count(*), to_char(min(recorded_at) at time zone 'Asia/Manila', "
                "'HH24:MI:SS'), to_char(max(recorded_at) at time zone 'Asia/Manila', 'HH24:MI:SS') "
                f"from public.network_traffic where node_id = %s and {WINDOW}", (NODE, SINCE))
            count, first, last = cursor.fetchone()
            report["pc_a_flows"] = {"count": count, "first_manila": first, "last_manila": last}
            cursor.execute(
                "select count(distinct node_id) from public.network_traffic "
                f"where {WINDOW}", (SINCE,))
            report["computers_uploading_in_window"] = cursor.fetchone()[0]
            cursor.execute(
                "select coalesce(direction, '(none)'), coalesce(dataset_source, '(none)'), "
                "source_ip, destination_ip from public.network_traffic "
                f"where node_id = %s and {WINDOW}", (NODE, SINCE))
            sides = Counter()
            sources = Counter()
            for direction, source, src, dst in cursor.fetchall():
                sources[source] += 1
                if direction == "incoming":
                    sides[f"incoming from {kind(src)}"] += 1
                elif direction == "outgoing":
                    sides[f"outgoing to {kind(dst)}"] += 1
                else:
                    sides[f"{direction} ({kind(src)} -> {kind(dst)})"] += 1
            report["pc_a_flows"]["by_direction_and_remote"] = dict(sorted(sides.items()))
            report["pc_a_flows"]["by_dataset_source"] = dict(sorted(sources.items()))
            join = ("from public.prediction p join public.network_traffic t "
                    "on t.traffic_id = p.traffic_id and t.node_id = p.node_id "
                    f"where t.node_id = %s and t.{WINDOW}")
            cursor.execute(f"select p.predicted_label, coalesce(p.attack_type, '(untyped)'), "
                           f"count(*) {join} group by 1, 2 order by 1, 3 desc", (NODE, SINCE))
            report["pc_a_predictions"] = [
                {"label": label, "type": kind_, "count": n}
                for label, kind_, n in cursor.fetchall()]
            cursor.execute(f"select p.deployment_id, count(*) {join} group by 1 order by 1",
                           (NODE, SINCE))
            report["pc_a_predictions_by_deployment"] = {
                str(d): n for d, n in cursor.fetchall()}
            cursor.execute(
                "select coalesce(t.direction, '(none)'), coalesce(p.attack_type, '(untyped)'), "
                "t.source_ip, t.destination_ip from public.alert a "
                "join public.prediction p on p.prediction_id = a.prediction_id "
                "and p.node_id = a.node_id "
                "join public.network_traffic t on t.traffic_id = p.traffic_id "
                f"and t.node_id = p.node_id where a.node_id = %s and t.{WINDOW}", (NODE, SINCE))
            alerts = Counter()
            types = Counter()
            rows = cursor.fetchall()
            for direction, attack_type, src, dst in rows:
                types[attack_type] += 1
                if direction == "incoming":
                    alerts[f"incoming from {kind(src)}"] += 1
                elif direction == "outgoing":
                    alerts[f"outgoing to {kind(dst)}"] += 1
                else:
                    alerts[f"{direction} ({kind(src)} -> {kind(dst)})"] += 1
            report["pc_a_alerts"] = {"count": len(rows),
                                     "by_direction_and_remote": dict(sorted(alerts.items())),
                                     "by_type": dict(types.most_common())}
finally:
    connection.close()

OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
print(json.dumps(report, indent=2))
