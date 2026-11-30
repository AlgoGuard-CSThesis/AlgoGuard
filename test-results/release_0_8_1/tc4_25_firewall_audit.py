"""Read-only: one computer's Firewall audit entries on the hosted pilot since a Manila time
(TC4-25, cycle 4 Test Log v1.1 row 65). Prints module, action, status and times only, plus whether
each message names the address given, so the output holds no address or account name. The output
of 2026-12-01 07:04 is tc4_25_firewall_audit.txt.

    venv\\Scripts\\python.exe tc4_25_firewall_audit.py <repository folder> <node id> <address> [since]
"""
import os
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve()
NODE, TARGET = sys.argv[2], sys.argv[3]
SINCE = sys.argv[4] if len(sys.argv) > 4 else "2026-12-01 06:55"
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

from cloud_migrate import connect  # noqa: E402
from maintainer_env import load_maintainer_env, require_database_url  # noqa: E402

load_maintainer_env()
connection = connect(require_database_url())
connection.set_session(readonly=True)
try:
    with connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "select module, action, status, \"timestamp\", "
                "to_char(created_at at time zone 'Asia/Manila', 'YYYY-MM-DD HH24:MI:SS'), "
                "position(%s in coalesce(message, '')) > 0 "
                "from public.system_log where node_id = %s and module = 'Firewall' "
                "and created_at >= (%s::timestamp at time zone 'Asia/Manila') "
                "order by created_at", (TARGET, NODE, SINCE))
            rows = cursor.fetchall()
            print(f"Firewall audit entries for PC A since {SINCE} Manila: {len(rows)}")
            for module, action, status, stamp, created, names_target in rows:
                print(f"  {module} | {action} | {status} | app time (UTC) {stamp} | "
                      f"reached the cloud (Manila) {created} | names the test address: "
                      f"{names_target}")
finally:
    connection.close()
