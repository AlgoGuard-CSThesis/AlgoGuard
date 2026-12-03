"""Release 0.8.4: every attack type's estimate where this computer shows its results (the Live
Monitor and Manual Prediction), and the two closest guesses with their percentages wherever a
saved alert says "Type unclear". The nine estimates are never uploaded.

The feed's list itself is drawn by the page's script, run in tests/type_estimates.test.cjs.
Against the offline fake Supabase service, like tests/test_release_0_8.py.
"""

import json
import re
from pathlib import Path

import pytest

import cloud_monitor
from cloud_monitor import flow_event
from services.attack_types import ATTACK_TYPES, TYPE_FIELDS, TYPE_SCORES
from tests.cloud_support import ANALYST, monitor_until, post_json, signed_in
from tests.test_cloud_app import _attack_result

ROOT = Path(__file__).resolve().parents[1]
ADDRESS = "45.33.32.156"
UNCLEAR_FIELDS = {"attack_type": "Unclear", "attack_type_guess_1": "DoS", "attack_type_p1": 0.41,
                  "attack_type_guess_2": "Exploits", "attack_type_p2": 0.38,
                  "attack_type_policy": "attack-types-v1"}


@pytest.fixture(autouse=True)
def fresh_support_checks():
    cloud_monitor._DIRECTION_SUPPORT.clear()
    yield
    cloud_monitor._DIRECTION_SUPPORT.clear()


def _unclear_alert(cloud):
    """A live alert of this installation whose type is unclear (DoS 41% or Exploits 38%)."""
    profile = cloud.fake.users[ANALYST[0]]["profile_id"]
    stamp = "2026-12-01 10:00:00"
    traffic = cloud.fake.insert("network_traffic", {
        "node_id": cloud.node, "owner_profile_id": profile, "capture_id": None,
        "timestamp": stamp, "source_ip": ADDRESS, "destination_ip": "192.168.50.10",
        "source_port": 50000, "destination_port": 445, "protocol": "tcp",
        "dataset_source": "live_capture", "direction": "incoming", "feature_payload": "{}"})
    prediction = cloud.fake.insert("prediction", {
        "node_id": cloud.node, "owner_profile_id": profile, "traffic_id": traffic["traffic_id"],
        "model_id": 1, "deployment_id": 1, "model_name": "Stacking Ensemble",
        "predicted_label": "Attack", "confidence_score": 90.0, "latency_ms": 1.0,
        "prediction_timestamp": stamp, **UNCLEAR_FIELDS})
    cloud.fake.insert("alert", {
        "node_id": cloud.node, "owner_profile_id": profile,
        "prediction_id": prediction["prediction_id"], "severity_level": "High",
        "alert_status": "Open", "detected_at": stamp, "description": "fixture"})


def _check_estimates(scores, guess_1, p1, guess_2, p2):
    assert sorted(name for name, _ in scores) == sorted(ATTACK_TYPES)
    assert [probability for _, probability in scores] == sorted(
        (probability for _, probability in scores), reverse=True)
    assert sum(probability for _, probability in scores) == pytest.approx(1.0)
    assert scores[0] == [guess_1, pytest.approx(p1)] and scores[1] == [guess_2, pytest.approx(p2)]


def test_the_upload_never_carries_the_type_estimates():
    deployment = {"model_id": 1, "deployment_id": 1, "model_name": "Stacking Ensemble"}
    result = {"prediction": "Attack", "confidence": 97.0, "latency_ms": 1.0, **UNCLEAR_FIELDS,
              TYPE_SCORES: [["DoS", 0.41], ["Exploits", 0.38]]}
    event = flow_event(deployment, result, {"dur": 1.0}, "simulation", None, include_types=True)
    assert {key: event["prediction"][key] for key in TYPE_FIELDS} == UNCLEAR_FIELDS
    assert TYPE_SCORES not in json.dumps(event)


def test_the_live_feed_carries_every_type_estimate(typed_cloud):
    client = signed_in(typed_cloud.app)
    post_json(client, "/monitor/start", {"source_type": "csv", "speed": "fast", "persist": "all"})
    data = monitor_until(client, lambda data: any(
        event["prediction"] == "Attack" for event in data["events"]))
    post_json(client, "/monitor/stop")
    attacks = [event for event in data["events"] if event["prediction"] == "Attack"]
    for event in attacks:
        _check_estimates(event[TYPE_SCORES], event["attack_type_guess_1"],
                         event["attack_type_p1"], event["attack_type_guess_2"],
                         event["attack_type_p2"])
    assert all(event.get(TYPE_SCORES) is None for event in data["events"]
               if event["prediction"] == "Normal")


def test_manual_prediction_shows_every_type_estimate(typed_cloud):
    client = signed_in(typed_cloud.app)
    flow, result = _attack_result(client)
    _check_estimates(result[TYPE_SCORES], "Exploits", 50 / 98, "DoS", 20 / 98)
    page = client.post("/simulation", data={**flow, "_csrf_token": client.csrf}).get_data(
        as_text=True)
    assert "Type estimates" in page and "not a certainty" in page
    estimates = page[page.index("Type estimates"):]
    for name in ATTACK_TYPES:
        assert name in estimates, name
    assert "51%" in estimates and "20%" in estimates and "4%" in estimates


def test_the_type_estimates_heading_is_sized_like_the_guide_title():
    """DEF-49: the heading uses the guide's title class outside the guide, where nothing sized it,
    so browsers drew it at their default h3 size, larger than the panel's own title."""
    css = (ROOT / "static" / "css" / "style.css").read_text(encoding="utf-8")
    rules = {selector.strip(): body for selector, body in
             re.findall(r"([^{}]+)\{([^{}]*)\}", css)}
    guide = rules[".response-guide .guide-title"]
    panel = next(body for selector, body in rules.items()
                 if ".type-estimates-panel .guide-title" in selector.split(","))
    size = re.compile(r"font-size:\s*([^;]+);")
    panel_size, guide_size = size.search(panel), size.search(guide)
    assert panel_size and guide_size, (panel, guide)
    assert panel_size.group(1) == guide_size.group(1)


def _text(html):
    return re.sub(r"<[^>]+>", "", html)


def test_an_unclear_alert_shows_its_closest_guesses_with_their_percentages(cloud):
    _unclear_alert(cloud)
    client = signed_in(cloud.app)
    alerts = client.get("/alerts?view=list&direction=all").get_data(as_text=True)
    assert "Type unclear" in alerts and "DoS 41% or Exploits 38%" in _text(alerts)
    assert "Closest: DoS 41% or Exploits 38%." in alerts  # the guide
    address = client.get(f"/addresses/{ADDRESS}").get_data(as_text=True)
    assert "DoS 41% or Exploits 38%" in _text(address)


def test_a_guess_keeps_its_percentage_on_its_line(cloud):
    """DEF-50: in a narrow cell the guesses wrapped between a type and its estimate
    ("DoS 41% or Exploits" and "38%" on the next line); now they wrap only at "or"."""
    _unclear_alert(cloud)
    client = signed_in(cloud.app)
    alerts = client.get("/alerts?view=list&direction=all").get_data(as_text=True)
    assert ('<span class="type-guess">DoS 41%</span> or '
            '<span class="type-guess">Exploits 38%</span>') in alerts
    css = (ROOT / "static" / "css" / "style.css").read_text(encoding="utf-8")
    assert re.search(r"\.type-guess\s*\{[^}]*white-space:\s*nowrap", css)
