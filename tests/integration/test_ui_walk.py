"""Stage 6D.4: every page and traffic source in a real browser, at 1366 px and 390 px.

Opt-in, because it needs Microsoft Edge and a Python environment with Playwright:

    set RUN_UI_WALK=1
    set UI_WALK_PYTHON=<python.exe of an environment with playwright installed>
    set UI_WALK_OUTPUT=test-results\\iter6_6d\\ui   (optional: report and screenshots)
    pytest -m integration tests\\integration\\test_ui_walk.py

A cloud app with an approved installation for an analyst and an administrator is served on
127.0.0.1 and walked by ui_walk_driver.py. The walk passes only with no console or page
errors, no failed or unexpected error responses, and no page wider than the screen; at 1366 px
also with every table cell laid out as a cell and the Live Monitor's feed without a sideways
scroll (release 0.8.3), with a success message that stays while pointed at and then fades
(release 0.8.2), and with Manual Prediction filled from a pasted CSV row (release 0.11).
"""

import json
import os
import subprocess
import threading
import uuid
from pathlib import Path

import pytest
from werkzeug.serving import make_server

import config
from tests.integration.app_fixtures import make_account, publish_fixture_model, start_app
from tests.test_traffic_sources import write_sample_pcap

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("RUN_UI_WALK") != "1" or not os.environ.get(
        "UI_WALK_PYTHON"), reason="set RUN_UI_WALK=1 and UI_WALK_PYTHON to walk the pages"),
]
PORT = 5078


def test_every_page_and_source_at_desktop_and_phone_widths(
        cloud, local_stack, local_http, tmp_path, stacking_artifact_bytes):
    analyst = make_account(cloud, local_stack, local_http, "ui_analyst")
    admin = make_account(cloud, local_stack, local_http, "ui_admin", role="administrator")
    model_path = os.environ.get("CLEAN_INSTALL_MODEL")
    artifact = Path(model_path).read_bytes() if model_path else stacking_artifact_bytes
    manifest = publish_fixture_model(cloud, local_stack, tmp_path, artifact)
    captures = config.get_config().capture_folder
    captures.mkdir(parents=True, exist_ok=True)
    write_sample_pcap(captures / "ui-walk.pcap", sessions=10)
    running = start_app(cloud, local_stack, tmp_path / "state", [analyst, admin])
    running.app.config["TESTING"] = False  # serve exactly as an installation does
    server = make_server("127.0.0.1", PORT, running.app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    output = Path(os.environ.get("UI_WALK_OUTPUT") or tmp_path / "ui")
    settings = {
        "base": f"http://127.0.0.1:{PORT}", "output": str(output), "pcap": "ui-walk.pcap",
        "analyst": {"email": analyst.email, "password": analyst.password},
        "admin": {"email": admin.email, "password": admin.password},
        "new_account": {"email": f"{cloud['prefix']}_ui_new@algoguard.invalid",
                        "username": f"{cloud['prefix']}_ui_new",
                        "password": "Walk!Aa1" + uuid.uuid4().hex},
    }
    sample = Path(config.__file__).resolve().parent / "datasets" / "algoguard_biggest.csv"
    with sample.open(encoding="utf-8") as rows:
        header, row = rows.readline().strip(), rows.readline().strip()
    settings["csv_paste"] = f"{header}\n{row}"
    settings_file = tmp_path / "walk.json"
    settings_file.write_text(json.dumps(settings), encoding="utf-8")
    try:
        walked = subprocess.run(
            [os.environ["UI_WALK_PYTHON"], str(Path(__file__).with_name("ui_walk_driver.py")),
             str(settings_file)], capture_output=True, text=True, timeout=1800)
        assert walked.returncode == 0, walked.stderr[-4000:]
        result = json.loads(walked.stdout.strip().splitlines()[-1])
    finally:
        server.shutdown()
        running.services.close()
        local_http.delete(local_stack["api_url"] + "/storage/v1/object/models/"
                          + manifest["object_path"], headers=cloud["maintenance"])
    # One pixel is sub-pixel rounding of fractional widths, not a scrollable page.
    overflowing = [item for item in result["pages"] if item["overflow_px"] > 1]
    summary = {
        "pages_visited": len(result["pages"]),
        "distinct_pages": sorted({(item["role"], item["page"]) for item in result["pages"]}),
        "problems": result["problems"], "overflowing": overflowing,
        "sessions": result["sessions"], "fades": result["fades"], "pastes": result["pastes"],
        "pages": result["pages"],
    }
    output.mkdir(parents=True, exist_ok=True)
    (output / "ui_walk.json").write_text(json.dumps(summary, indent=2, default=list) + "\n",
                                         encoding="utf-8")
    assert not result["problems"], result["problems"]
    assert not overflowing, overflowing
    # Release 0.8.3: at 1366 px every table cell is laid out as a cell (DEF-47) and the Live
    # Monitor's feed needs no sideways scroll (DEF-48).
    loose = [(item["page"], item["loose_cells"]) for item in result["pages"]
             if item["loose_cells"]]
    assert not loose, loose
    feeds = [(item["page"], item["feed_overflow_px"]) for item in result["pages"]
             if item["feed_overflow_px"] > 1]
    assert not feeds, feeds
    # Release 0.8.4: every typed attack in the feed has its closed list of all nine estimates;
    # with a model that names types (CLEAN_INSTALL_MODEL), the sample replay shows some.
    estimates = [(item["page"], item["type_estimates"]) for item in result["pages"]
                 if item["type_estimates"]]
    assert all(found["toggles"] == found["typed_rows"] and found["open"] == 0
               and (found["toggles"] == 0 or found["items"] == 9)
               for _, found in estimates), estimates
    if model_path:
        assert any(found["toggles"] for _, found in estimates), estimates
    # Release 0.8.2: at both widths a success message stayed while pointed at, then faded.
    assert len(result["fades"]) == 2 and all(
        item and item["held_while_pointed"] and item["gone_after_leaving"]
        for item in result["fades"]), result["fades"]
    # Release 0.11: at both widths the pasted row filled every field with its own value.
    pasted = dict(zip(header.split(","), row.split(",")))
    assert len(result["pastes"]) == 2, result["pastes"]
    for item in result["pastes"]:
        assert item["note"].startswith("Filled ") and "labels this row Attack" in item["note"]
        assert item["fields"] and all(pasted.get(name) == value
                                      for name, value in item["fields"]), item
    for item in result["sessions"]:
        assert "error" not in item["state"].lower() and item["state"] != "not started", item
        if item["source"] != "live":
            assert item["feed_rows"] > 0 and item["score_band_shown"], item
