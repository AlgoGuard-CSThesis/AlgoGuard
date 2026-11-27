"""Read-only check of the hosted pilot after the 0.7 switch-on. Prints no secrets or names.

    venv\\Scripts\\python.exe test-results\\release_0_7\\pilot_switchon_check.py <repository folder>
        <out json>

1. the 0.7 client's own manifest check (model_runtime.verify_manifest) on the active manifest;
2. its compatibility fields against manifest 4 (run 13 alone, which 0.6.1 computers use today);
3. the six new columns on public.prediction and public.alert_detail, and the check constraint;
4. typed predictions so far, and computers' reports by app version and deployment (counts only).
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
from model_runtime import ModelDeliveryError, verify_manifest  # noqa: E402

FIELDS = ("manifest_id", "model_id", "deployment_id", "status", "object_path", "object_sha256",
          "object_bytes", "workflow_version", "feature_schema_version", "python_version",
          "dependency_versions", "dependency_lock")
COMPATIBILITY = ("workflow_version", "feature_schema_version", "python_version",
                 "dependency_versions", "dependency_lock")
TYPE_COLUMNS = ["attack_type", "attack_type_guess_1", "attack_type_p1", "attack_type_guess_2",
                "attack_type_p2", "attack_type_policy"]

load_maintainer_env()
connection = connect(require_database_url())
report = {}
try:
    with connection:
        with connection.cursor() as cursor:
            cursor.execute(f"select {','.join(FIELDS)} from public.model_manifest "
                           "where manifest_id in (4, 5) order by manifest_id")
            manifests = {row[0]: dict(zip(FIELDS, row)) for row in cursor.fetchall()}
            cursor.execute("select m.manifest_id from public.model_manifest m join "
                           "public.model_deployment d on d.deployment_id=m.deployment_id "
                           "where d.is_active=1")
            report["active_manifests"] = [row[0] for row in cursor.fetchall()]
            columns = {}
            for table in ("prediction", "alert_detail"):
                cursor.execute("select column_name, data_type from information_schema.columns "
                               "where table_schema='public' and table_name=%s "
                               "and column_name like 'attack_type%%'", (table,))
                columns[table] = dict(cursor.fetchall())
            cursor.execute("select count(*) from pg_constraint where conname="
                           "'prediction_attack_type_valid'")
            report["check_constraint"] = cursor.fetchone()[0] == 1
            cursor.execute("select count(*) filter (where attack_type is not null), count(*) "
                           "from public.prediction")
            typed, total = cursor.fetchone()
            report["predictions"] = {"typed": typed, "total": total}
            cursor.execute("select app_version, deployment_id, count(*) from public.node_health "
                           "group by 1, 2 order by 1, 2")
            report["computers_by_version_and_deployment"] = [
                {"app_version": v, "deployment_id": d, "computers": n}
                for v, d, n in cursor.fetchall()]
finally:
    connection.close()

active = manifests[5]
try:
    verify_manifest(dict(active))
    report["verify_manifest_0_7"] = "accepted"
except ModelDeliveryError as error:
    report["verify_manifest_0_7"] = f"refused: {error}"
report["manifest_5"] = {key: active[key] for key in
                        ("status", "object_bytes", "workflow_version", "python_version")}
report["manifest_5"]["sha256"] = active["object_sha256"]
report["same_compatibility_as_manifest_4"] = {
    key: manifests[4][key] == active[key] for key in COMPATIBILITY}
report["manifest_4_status"] = manifests[4]["status"]
report["type_columns"] = {table: sorted(found) == sorted(TYPE_COLUMNS)
                          for table, found in columns.items()}
report["type_column_types"] = columns["prediction"]
OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
print(json.dumps(report, indent=2))
