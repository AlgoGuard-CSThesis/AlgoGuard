"""Release 0.8 in the cloud application: directions, addresses, incidents and Block.

Against the offline fake Supabase service (tests/fake_supabase.py), like tests/test_cloud_app.py;
the integration lane checks the same contract against the real stack.
"""

import pytest

import cloud_monitor
from cloud_monitor import flow_event
from services.network_side import REPLAY_DEVICES, REPLAY_PC
from tests.cloud_support import (
    ANALYST,
    monitor_until,
    post_json,
    signed_in,
    wait_for,
)

DEPLOYMENT = {"model_id": 1, "deployment_id": 1, "model_name": "Stacking Ensemble"}
RESULT = {"prediction": "Normal", "confidence": 90.0, "latency_ms": 1.0}


@pytest.fixture(autouse=True)
def fresh_support_checks():
    cloud_monitor._DIRECTION_SUPPORT.clear()
    yield
    cloud_monitor._DIRECTION_SUPPORT.clear()


def _owned_traffic(cloud):
    profile = cloud.fake.users[ANALYST[0]]["profile_id"]
    return [row for row in cloud.fake.rows("network_traffic")
            if row["owner_profile_id"] == profile]


def _replay(cloud, flows=8):
    """A short sample replay; status polling slows a replay to about a flow a second here."""
    client = signed_in(cloud.app)
    post_json(client, "/monitor/start", {"source_type": "csv", "speed": "fast", "persist": "all"})
    data = monitor_until(client, lambda data: data["session"]["totals"]["flows"] >= flows)
    post_json(client, "/monitor/stop")
    queued = monitor_until(client, lambda data: data["session"]["state"] == "stopped")[
        "session"]["totals"]["queued"]
    wait_for(lambda: len(_owned_traffic(cloud)) >= queued)
    return client, data


# -- direction of each flow (spec 4.4) -----------------------------------------------------------


def test_an_event_carries_its_direction_only_when_the_cloud_takes_it():
    event = flow_event(DEPLOYMENT, RESULT, {"dur": 1}, "live_capture", 7,
                       flow_direction="incoming", include_directions=True)
    assert event["traffic"]["direction"] == "incoming"
    older = flow_event(DEPLOYMENT, RESULT, {"dur": 1}, "live_capture", 7,
                       flow_direction="incoming", include_directions=False)
    assert "direction" not in older["traffic"]
    unknown = flow_event(DEPLOYMENT, RESULT, {"dur": 1}, "simulation", None,
                         flow_direction=None, include_directions=True)
    assert "direction" not in unknown["traffic"]


def test_a_replay_uploads_incoming_flows_from_the_simulated_network(cloud):
    _, data = _replay(cloud)
    rows = _owned_traffic(cloud)
    assert rows and {row["direction"] for row in rows} == {"incoming"}
    assert {row["destination_ip"] for row in rows} == {REPLAY_PC}
    assert {row["source_ip"] for row in rows} <= set(REPLAY_DEVICES)
    event = data["events"][-1]
    assert event["direction"] == "incoming" and event["remote_ip"] in REPLAY_DEVICES
    assert event["place"] in ("network", "internet")


def test_a_cloud_without_the_0_8_update_still_takes_every_flow(cloud):
    cloud.fake.directions = False
    _replay(cloud)
    rows = _owned_traffic(cloud)
    assert rows and all("direction" not in row for row in rows)
    assert not [row for row in cloud.fake.rows("ingest_event") if row.get("rejected")]


def test_the_feed_names_an_address_from_the_address_book(cloud):
    for device in REPLAY_DEVICES:
        cloud.services.address_book.set(device, f"Device {device.rsplit('.', 1)[1]}", False)
    _, data = _replay(cloud, flows=5)
    named = [event for event in data["events"] if event["remote_name"]]
    assert named and named[-1]["remote_name"] == "Device " + named[-1]["remote_ip"].rsplit(
        ".", 1)[1]
