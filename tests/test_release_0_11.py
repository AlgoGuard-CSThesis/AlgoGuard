"""Release 0.11: the CSV paste box on Manual Prediction (cloud and local mode), and patch updates
in the AlgoGuard window (launcher_update.py; see the tests further down)."""
import re

from tests.cloud_support import signed_in


def _check_paste_box(page):
    box = re.search(r'<textarea[^>]*id="csvPaste"[^>]*>', page)
    assert box and "name=" not in box[0]  # never sent with the form
    assert re.search(r'<button[^>]*id="csvPasteFill"[^>]*type="button"', page)
    before = page[:page.index("function csvPasteFill(")]
    opening = before.rindex("<script")
    # The script holding the paste code carries the page's nonce, so it runs under the CSP.
    assert before.startswith("<script nonce=", opening) and "</script>" not in before[opening:]


def test_cloud_manual_prediction_has_the_paste_box(cloud):
    page = signed_in(cloud.app).get("/simulation").get_data(as_text=True)
    _check_paste_box(page)


def test_local_manual_prediction_has_the_paste_box(authenticated_client, trained_bundle):
    from services import database_service as db
    from services.deployment_service import deploy_model

    with db.get_connection() as connection:
        model_id = connection.execute(
            "SELECT model_id FROM detection_model WHERE run_id = ? AND model_name = ?",
            (trained_bundle["run_id"], "Stacking Ensemble"),
        ).fetchone()["model_id"]
    deploy_model(model_id, 1)
    _check_paste_box(authenticated_client.get("/simulation").get_data(as_text=True))
