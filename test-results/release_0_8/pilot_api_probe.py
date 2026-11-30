"""What the hosted pilot's API answers an anonymous caller about release 0.8. Read-only; prints
no keys or addresses.

    venv\\Scripts\\python.exe test-results\\release_0_8\\pilot_api_probe.py <repository folder>
        <out json>

Uses only the publishable key in the folder's .env, the key every analyst package has. Before
the switch-on the API does not know the column or the functions (400 / 404). After it, it knows
them and refuses an anonymous caller (401 or 403, "permission denied"), which is what the 0.8
client's probe and row-level security rely on.
"""
import json
import sys
from pathlib import Path

import requests
from dotenv import dotenv_values

ROOT = Path(sys.argv[1]).resolve()
OUT = Path(sys.argv[2])
settings = dotenv_values(ROOT / ".env")
base = settings["NEXT_PUBLIC_SUPABASE_URL"].rstrip("/")
key = settings["NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY"]
headers = {"apikey": key, "Accept": "application/json"}


def answer(response):
    try:
        body = response.json()
    except ValueError:
        body = {}
    if not isinstance(body, dict):
        body = {"rows": len(body)} if isinstance(body, list) else {}
    return {"status": response.status_code, "code": body.get("code"),
            "message": (body.get("message") or "")[:120], "rows": body.get("rows")}


report = {
    "select_direction": answer(requests.get(
        f"{base}/rest/v1/network_traffic", params={"select": "direction", "limit": 0},
        headers=headers, timeout=30)),
    "select_old_column": answer(requests.get(
        f"{base}/rest/v1/network_traffic", params={"select": "source_ip", "limit": 0},
        headers=headers, timeout=30)),
}
for name, body in (
    ("address_summary", {"p_node_id": None}),
    ("alert_incidents", {"p_node_id": None}),
    ("set_incident_status", {"p_node_id": None, "p_address": "192.0.2.1",
                             "p_direction": "incoming", "p_first": None, "p_last": None,
                             "p_status": "Resolved"}),
):
    report[f"rpc_{name}"] = answer(requests.post(
        f"{base}/rest/v1/rpc/{name}", json=body,
        headers={**headers, "Content-Type": "application/json"}, timeout=30))
OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
print(json.dumps(report, indent=2))
