"""Read-only: the state of one publication on the hosted pilot. Prints no secrets.

    venv\\Scripts\\python.exe test-results\\release_0_7\\publication_state.py <repository folder>
        <publication id>

The manifest row (status, note, sizes), whether its object is in storage (HEAD), and the active
manifest. Changes nothing.
"""
import os
import sys
import time
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve()
PUBLICATION = sys.argv[2]
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

import requests  # noqa: E402

from cloud_migrate import connect  # noqa: E402
from maintainer_env import load_maintainer_env, require_database_url  # noqa: E402

load_maintainer_env()
connection = connect(require_database_url())
try:
    with connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "select manifest_id, deployment_id, model_id, status, note, object_path, "
                "object_bytes, left(object_sha256, 12) from public.model_manifest "
                "where publication_id=%s", (PUBLICATION,))
            row = cursor.fetchone()
            cursor.execute(
                "select m.manifest_id, m.deployment_id, m.model_id, m.status, m.object_bytes, "
                "left(m.object_sha256, 12), m.workflow_version from public.model_manifest m "
                "join public.model_deployment d on d.deployment_id=m.deployment_id "
                "where d.is_active=1")
            active = cursor.fetchall()
finally:
    connection.close()

print("this publication:", None if row is None else dict(zip(
    ("manifest_id", "deployment_id", "model_id", "status", "note", "object_path",
     "object_bytes", "sha256_prefix"), row)))
print("active:", [dict(zip(("manifest_id", "deployment_id", "model_id", "status", "object_bytes",
                            "sha256_prefix", "workflow_version"), item)) for item in active])
if row is not None:
    key = os.environ["SUPABASE_SECRET_KEY"]
    url = os.environ["SUPABASE_API_URL"].rstrip("/") + "/storage/v1/object/models/" + row[5]
    session = requests.Session()
    session.trust_env = False
    session.headers.update({"apikey": key, "Authorization": "Bearer " + key})
    start = time.perf_counter()
    head = session.head(url, timeout=30, allow_redirects=False)
    print("object HEAD:", head.status_code, "content-length:", head.headers.get("content-length"),
          f"({time.perf_counter() - start:.1f} s)")
