"""Retry one publication exactly as publish_model.py does, but report each storage call's timing
and, on failure, the underlying error that publish_model.py hides. Prints no secrets.

    venv\\Scripts\\python.exe test-results\\release_0_7\\publish_with_timings.py <repository folder>
        <model id> <publication id>

Same function, same arguments as `publish_model.py --model-id <id> --publication-id <id> --yes`.
Run on 2026-11-28 from a scratch folder for the switch-on's second attempt (switch_on_20261128.txt).
"""
import json
import os
import sys
import time
from pathlib import Path
from uuid import UUID

ROOT = Path(sys.argv[1]).resolve()
MODEL_ID = int(sys.argv[2])
PUBLICATION = UUID(sys.argv[3])
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

import requests  # noqa: E402

import publish_model  # noqa: E402
from cloud_migrate import connect  # noqa: E402
from maintainer_env import load_maintainer_env, require_database_url  # noqa: E402
from redaction import redact_for_logging  # noqa: E402
from services.database_service import get_model_result  # noqa: E402

calls = []
original = requests.Session.request


def timed(self, method, url, *args, **kwargs):
    start = time.perf_counter()
    try:
        response = original(self, method, url, *args, **kwargs)
    except Exception as exc:
        calls.append({"method": method, "result": type(exc).__name__,
                      "seconds": round(time.perf_counter() - start, 2)})
        raise
    calls.append({"method": method, "result": response.status_code,
                  "seconds": round(time.perf_counter() - start, 2)})
    return response


requests.Session.request = timed
load_maintainer_env()
connection = connect(require_database_url())
started = time.perf_counter()
try:
    model = get_model_result(MODEL_ID)
    try:
        result = publish_model.publish(connection, os.environ["SUPABASE_API_URL"],
                                       os.environ["SUPABASE_SECRET_KEY"], PUBLICATION, model,
                                       model["artifact_path"], None)
        print(json.dumps({key: result[key] for key in
                          ("publication_id", "manifest_id", "deployment_id", "status")}))
    except Exception as error:
        print("Publication failed:", redact_for_logging(error))
        context = error.__context__
        if context is not None:
            print("underlying:", type(context).__name__, redact_for_logging(context)[:300])
finally:
    connection.close()
print(f"total {time.perf_counter() - started:.1f} s; storage calls: {json.dumps(calls)}")
