"""Read-only check of the hosted pilot before and after the 0.8 switch-on. No secrets or names.

    venv\\Scripts\\python.exe test-results\\release_0_8\\pilot_switchon_check.py <repository folder>
        <out json>

1. the 0.8 column on public.network_traffic and its check constraint;
2. the five new columns at the end of public.alert_detail;
3. the three new functions: present, run as the caller (security invoker), executable by signed-in
   users only, not by anonymous callers or PUBLIC; who may run the flow upload (unchanged);
4. counts only: flows, predictions and alerts, flows by direction, the active deployment, and
   computers' reports by app version and deployment.
"""
import json
import os
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve()
OUT = Path(sys.argv[2])
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

from cloud_migrate import connect  # noqa: E402
from maintainer_env import load_maintainer_env, require_database_url  # noqa: E402

FUNCTIONS = {
    "address_summary": "public.address_summary(uuid,text,text,text,integer,integer)",
    "alert_incidents": "public.alert_incidents(uuid,text,text,text,text,text,integer,integer)",
    "set_incident_status": "public.set_incident_status(uuid,text,text,text,text,text)",
}
UPLOAD = "public.store_flow_batch(uuid,bigint,jsonb)"
VIEW_COLUMNS = ["direction", "source_port", "destination_port", "protocol", "dataset_source"]
ROLES = ("anon", "authenticated", "service_role")


def privileges(cursor, signature):
    found = {}
    for role in ROLES:
        cursor.execute("select has_function_privilege(%s, %s, 'execute')", (role, signature))
        found[role] = cursor.fetchone()[0]
    cursor.execute(
        "select coalesce(bool_or(a.grantee = 0), false) from pg_proc p, "
        "aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a "
        "where p.oid = to_regprocedure(%s) and a.privilege_type = 'EXECUTE'", (signature,))
    found["PUBLIC"] = cursor.fetchone()[0]
    return found


load_maintainer_env()
connection = connect(require_database_url())
report = {}
try:
    with connection:
        with connection.cursor() as cursor:
            cursor.execute("select data_type from information_schema.columns where "
                           "table_schema='public' and table_name='network_traffic' "
                           "and column_name='direction'")
            row = cursor.fetchone()
            report["direction_column"] = row[0] if row else None
            cursor.execute("select pg_get_constraintdef(oid) from pg_constraint "
                           "where conname='network_traffic_direction_valid'")
            row = cursor.fetchone()
            report["direction_constraint"] = row[0] if row else None
            cursor.execute("select column_name from information_schema.columns where "
                           "table_schema='public' and table_name='alert_detail' "
                           "order by ordinal_position")
            view = [row[0] for row in cursor.fetchall()]
            report["alert_detail_columns"] = len(view)
            report["alert_detail_new_columns_last"] = view[-len(VIEW_COLUMNS):] == VIEW_COLUMNS
            functions = {}
            for name, signature in FUNCTIONS.items():
                cursor.execute("select to_regprocedure(%s) is not null", (signature,))
                entry = {"present": cursor.fetchone()[0]}
                if entry["present"]:
                    cursor.execute("select not prosecdef from pg_proc "
                                   "where oid = to_regprocedure(%s)", (signature,))
                    entry["security_invoker"] = cursor.fetchone()[0]
                    entry["execute"] = privileges(cursor, signature)
                functions[name] = entry
            report["functions"] = functions
            report["flow_upload_execute"] = privileges(cursor, UPLOAD)
            counts = {}
            for table in ("network_traffic", "prediction", "alert"):
                cursor.execute(f"select count(*) from public.{table}")
                counts[table] = cursor.fetchone()[0]
            report["rows"] = counts
            if report["direction_column"]:
                cursor.execute("select coalesce(direction, '(none)'), count(*) "
                               "from public.network_traffic group by 1 order by 1")
                report["flows_by_direction"] = dict(cursor.fetchall())
            cursor.execute("select deployment_id from public.model_deployment where is_active=1")
            report["active_deployments"] = [row[0] for row in cursor.fetchall()]
            cursor.execute("select app_version, deployment_id, count(*) from public.node_health "
                           "group by 1, 2 order by 1, 2")
            report["computers_by_version_and_deployment"] = [
                {"app_version": v, "deployment_id": d, "computers": n}
                for v, d, n in cursor.fetchall()]
finally:
    connection.close()

OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
print(json.dumps(report, indent=2))
