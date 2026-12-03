"""Release 0.8.4, DEF-49 and DEF-50: render the pages the browser walk does not show with an
Attack (Manual Prediction's Type estimates) or with a Type unclear alert (Alerts, an address's
page), as HTML files for a look in a real browser with shoot_pages_084.py. Against the offline
fake Supabase service of the unit tests. Copied to a scratch folder and run from there:

    cd <repository folder>
    venv\\Scripts\\python.exe -m pytest -q -p no:cacheprovider -p tests.conftest --rootdir .
        <scratch folder>\\test_render_pages_084.py

The HTML files are written beside this file (predict_attack.html, alerts_unclear.html,
address_unclear.html). Not part of the test suite (pytest collects tests/ only).
"""
from pathlib import Path

from tests.cloud_support import signed_in
from tests.test_cloud_app import _attack_result
from tests.test_release_0_8_4 import ADDRESS, _unclear_alert

OUT = Path(__file__).resolve().parent


def test_render_manual_prediction(typed_cloud):
    client = signed_in(typed_cloud.app)
    flow, _ = _attack_result(client)
    page = client.post("/simulation", data={**flow, "_csrf_token": client.csrf})
    (OUT / "predict_attack.html").write_text(page.get_data(as_text=True), encoding="utf-8")


def test_render_unclear_alert(cloud):
    _unclear_alert(cloud)
    client = signed_in(cloud.app)
    for name, url in (("alerts_unclear.html", "/alerts?view=list&direction=all"),
                      ("address_unclear.html", f"/addresses/{ADDRESS}")):
        page = client.get(url).get_data(as_text=True)
        (OUT / name).write_text(page, encoding="utf-8")
