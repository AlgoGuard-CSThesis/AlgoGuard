"""Release 0.8 in the cloud application: directions, addresses, incidents and Block.

Against the offline fake Supabase service (tests/fake_supabase.py), like tests/test_cloud_app.py;
the integration lane checks the same contract against the real stack.
"""

import pytest

import cloud_monitor
from cloud_monitor import flow_event
from services.network_side import REPLAY_DEVICES, REPLAY_PC
from tests.cloud_support import (
    ADMIN,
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


def _live_flow(cloud, address, *, direction="incoming", port=445, attack=True, minutes=0):
    """A flow as live capture on this installation stores it (live capture needs a real
    adapter, so the fake cloud gets the row directly)."""
    profile = cloud.fake.users[ANALYST[0]]["profile_id"]
    stamp = f"2026-11-30 10:{minutes:02d}:00"
    local = "192.168.50.10"
    traffic = cloud.fake.insert("network_traffic", {
        "node_id": cloud.node, "owner_profile_id": profile, "capture_id": None,
        "timestamp": stamp, "source_ip": address if direction == "incoming" else local,
        "destination_ip": local if direction == "incoming" else address, "source_port": 50000,
        "destination_port": port, "protocol": "tcp", "dataset_source": "live_capture",
        "direction": direction, "feature_payload": "{}"})
    prediction = cloud.fake.insert("prediction", {
        "node_id": cloud.node, "owner_profile_id": profile, "traffic_id": traffic["traffic_id"],
        "model_id": 1, "deployment_id": 1, "model_name": "Stacking Ensemble",
        "predicted_label": "Attack" if attack else "Normal", "confidence_score": 90.0,
        "latency_ms": 1.0, "prediction_timestamp": stamp, "attack_type": "Reconnaissance"})
    if attack:
        cloud.fake.insert("alert", {
            "node_id": cloud.node, "owner_profile_id": profile,
            "prediction_id": prediction["prediction_id"], "severity_level": "High",
            "alert_status": "Open", "detected_at": stamp, "description": "fixture"})


# -- pages (spec sections 3, 4.6, 5.3, 6.2 and 7.3) -------------------------------------------


def test_the_menu_groups_the_pages_by_task(cloud):
    admin = signed_in(cloud.app, ADMIN).get("/").get_data(as_text=True)
    for group in ("Overview", "Watch", "Investigate", "Respond", "Cloud", "Admin"):
        assert f'<p class="nav-group-title">{group}</p>' in admin
    for path in ("/addresses", "/blocked", "/computers", "/retention", "/admins"):
        assert f'href="{path}"' in admin
    analyst = signed_in(cloud.app).get("/alerts").get_data(as_text=True)
    assert '<p class="nav-group-title">Admin</p>' not in analyst
    assert 'href="/computers"' not in analyst and 'href="/addresses"' in analyst
    assert 'href="/alerts" aria-current="page"' in analyst
    assert 'id="mainNav"' in analyst and "navbar-toggler" in analyst  # the phone menu


def test_alerts_open_on_incoming_alerts_grouped_by_address(cloud):
    _live_flow(cloud, "45.33.32.156", minutes=0)
    _live_flow(cloud, "45.33.32.156", minutes=2, port=22)
    _live_flow(cloud, "142.250.66.78", direction="outgoing", minutes=3)
    client = signed_in(cloud.app)
    page = client.get("/alerts").get_data(as_text=True)
    assert 'aria-current="true"><i class="bi bi-box-arrow-in-down-right"' in page
    assert "Grouped by address" in page and "incident-table" in page
    assert "45.33.32.156" in page and "142.250.66.78" not in page  # outgoing is one tab away
    assert "2 ports" in page and "Resolve all" in page and "Show alerts" in page
    outgoing = client.get("/alerts?direction=outgoing").get_data(as_text=True)
    assert "142.250.66.78" in outgoing and "45.33.32.156" not in outgoing
    assert "Most outgoing alerts are false alarms" in outgoing
    each = client.get("/alerts?view=list&direction=all").get_data(as_text=True)
    assert "alert-table" in each and each.count("way-in") >= 2 and "way-out" in each
    one = client.get("/alerts?view=list&direction=all&address=45.33.32.156").get_data(
        as_text=True)
    assert "Showing alerts for" in one and "142.250.66.78" not in one


def test_resolve_all_reviews_every_alert_of_an_incident(cloud):
    for minute in (0, 1, 4):
        _live_flow(cloud, "45.33.32.156", minutes=minute)
    client = signed_in(cloud.app)
    reviewed = client.post("/alerts/incident", data={
        "_csrf_token": client.csrf, "incident_address": "45.33.32.156",
        "incident_direction": "incoming", "first": "2026-11-30 10:00:00",
        "last": "2026-11-30 10:04:00", "alert_status": "Resolved", "view": "grouped",
        "direction": "incoming"})
    assert reviewed.status_code == 302 and "direction=incoming" in reviewed.headers["Location"]
    assert {row["alert_status"] for row in cloud.fake.rows("alert")} == {"Resolved"}
    page = client.get(reviewed.headers["Location"]).get_data(as_text=True)
    assert "3 alerts from 45.33.32.156 marked Resolved." in page
    audit = wait_for(lambda: [row for row in cloud.fake.rows("system_log")
                              if row.get("action") == "incident_status_changed"])
    assert "45.33.32.156" in audit[0]["message"]


def test_alerts_without_a_direction_are_announced_not_hidden(cloud):
    """Alerts from before 0.8 and manual predictions have no direction: the Incoming tab says
    they exist and links to them."""
    from tests.test_cloud_app import MANUAL_FLOW

    client = signed_in(cloud.app)
    _live_flow(cloud, "45.33.32.156")
    assert "alerts without a direction" not in client.get("/alerts").get_data(as_text=True)
    result = post_json(client, "/predict", {**MANUAL_FLOW, "sbytes": "990000"}).get_json()
    if result["prediction"] != "Attack":
        pytest.skip("the fixture model called this manual flow Normal")
    wait_for(lambda: client.get(f"/api/events/{result['event_uuid']}").get_json().get("synced"))
    page = client.get("/alerts").get_data(as_text=True)
    assert "alerts without a direction" in page and "45.33.32.156" in page
    assert "view=list&amp;direction=all" in page
    assert "alerts without a direction" not in client.get(
        "/alerts?direction=all").get_data(as_text=True)  # All shows them


def test_a_cloud_without_the_0_8_update_keeps_the_plain_alert_list(cloud):
    cloud.fake.directions = False
    client = signed_in(cloud.app)
    page = client.get("/alerts").get_data(as_text=True)
    assert "need the cloud's 0.8 update" in page and "alert-table" in page
    assert "Needs the cloud's 0.8 update" in client.get("/addresses").get_data(as_text=True)


def test_the_addresses_page_lists_what_each_address_did(cloud):
    _live_flow(cloud, "45.33.32.156", minutes=0, port=22)
    _live_flow(cloud, "45.33.32.156", minutes=1, port=23)
    _live_flow(cloud, "192.168.50.31", minutes=2, attack=False)
    cloud.services.address_book.set("192.168.50.31", "Printer", True)
    client = signed_in(cloud.app)
    page = client.get("/addresses?period=30").get_data(as_text=True)
    assert "45.33.32.156" in page and "192.168.50.31" in page
    assert "Printer" in page and "Trusted" in page and "Your network" in page
    assert page.index("45.33.32.156") < page.index("192.168.50.31")  # most attacks first
    recent = client.get("/addresses?period=30&order=recent").get_data(as_text=True)
    assert recent.index("192.168.50.31") < recent.index("45.33.32.156")


def test_an_address_can_be_named_and_marked_trusted(cloud):
    _live_flow(cloud, "192.168.50.31")
    client = signed_in(cloud.app)
    page = client.get("/addresses/192.168.50.31").get_data(as_text=True)
    assert "What it did" in page and "Name it" in page and "Block on this PC" in page
    saved = client.post("/addresses/192.168.50.31/name", data={
        "_csrf_token": client.csrf, "name": "Reception PC", "trusted": "on"})
    assert saved.status_code == 302
    assert cloud.services.address_book.get("192.168.50.31") == {"name": "Reception PC",
                                                                "trusted": True}
    shown = client.get("/addresses/192.168.50.31").get_data(as_text=True)
    assert "Reception PC" in shown and "trusted (Reception PC)" in shown
    refused = client.post("/addresses/192.168.50.31/name", data={
        "_csrf_token": client.csrf, "name": "x" * 41}, follow_redirects=True)
    assert "at most 40 characters" in refused.get_data(as_text=True)
    assert client.get("/addresses/not-an-address").status_code == 404


def test_block_and_unblock_an_address_seen_in_live_capture(cloud):
    from services.firewall import Firewall
    from tests.test_firewall import FakePowerShell

    powershell = FakePowerShell(protected={"gateways": ["192.168.50.1"], "dns": ["192.168.50.1"]})
    cloud.services.firewall = Firewall(run=powershell, is_admin=lambda: False, windows=True,
                                       local_addresses=lambda: frozenset({"192.168.50.10"}))
    _live_flow(cloud, "45.33.32.156")
    client = signed_in(cloud.app)
    page = client.get("/addresses/45.33.32.156").get_data(as_text=True)
    assert "Block 45.33.32.156" in page
    blocked = client.post("/blocked", data={"_csrf_token": client.csrf,
                                            "address": "45.33.32.156",
                                            "next": "/addresses/45.33.32.156"})
    assert blocked.status_code == 302 and blocked.headers["Location"].endswith(
        "/addresses/45.33.32.156")
    assert any("RunAs" in script for script in powershell.scripts)  # Windows asked first
    listing = client.get("/blocked").get_data(as_text=True)
    assert "45.33.32.156" in listing and "Inbound and Outbound" in listing
    assert "Blocked on this PC" in client.get("/addresses/45.33.32.156").get_data(as_text=True)
    removed = client.post("/blocked/remove", data={"_csrf_token": client.csrf,
                                                   "address": "45.33.32.156"})
    assert removed.status_code == 302
    assert "Nothing is blocked" in client.get("/blocked").get_data(as_text=True)
    wait_for(lambda: {"block_done", "unblock_done"} <= {
        row.get("action") for row in cloud.fake.rows("system_log")})


def test_block_refuses_replay_addresses_the_router_and_this_pc(cloud):
    from services.firewall import Firewall
    from tests.test_firewall import FakePowerShell

    powershell = FakePowerShell(protected={"gateways": ["192.168.50.1"], "dns": []})
    cloud.services.firewall = Firewall(run=powershell, is_admin=lambda: True, windows=True,
                                       local_addresses=lambda: frozenset({"192.168.50.10"}))
    _live_flow(cloud, "192.168.50.1")
    _replay(cloud)
    client = signed_in(cloud.app)
    for address, reason in (("192.168.50.20", "seen in live capture"),
                            ("192.168.50.1", "router"), ("192.168.50.10", "this PC")):
        answer = client.post("/blocked", data={"_csrf_token": client.csrf, "address": address},
                             follow_redirects=True).get_data(as_text=True)
        assert "AlgoGuard did not block" in answer and reason in answer, address
    assert not any("New-NetFirewallRule" in script for script in powershell.scripts)


def test_the_feed_names_an_address_from_the_address_book(cloud):
    for device in REPLAY_DEVICES:
        cloud.services.address_book.set(device, f"Device {device.rsplit('.', 1)[1]}", False)
    _, data = _replay(cloud, flows=5)
    named = [event for event in data["events"] if event["remote_name"]]
    assert named and named[-1]["remote_name"] == "Device " + named[-1]["remote_ip"].rsplit(
        ".", 1)[1]
