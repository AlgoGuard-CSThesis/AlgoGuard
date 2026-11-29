"""Release 0.8 against the real local stack (20261130010000_network_sides.sql).

Directions are stored and validated; address_summary and alert_incidents group what row-level
security lets the caller see; set_incident_status changes one incident on a writable node only.
"""

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from cloud_repository import CloudRepository, RepositoryError, UserNodeContext

pytestmark = pytest.mark.integration

START = datetime(2026, 11, 30, 10, 0, 0, tzinfo=timezone.utc)


def repository(cloud, scope, local_stack, user_index=1, node_index=0):
    actor = cloud["users"][user_index]
    return CloudRepository(
        local_stack["api_url"], local_stack["publishable_key"],
        UserNodeContext(uuid.UUID(actor["id"]), actor["profile"],
                        uuid.UUID(scope["nodes"][node_index]), actor["token"]))


def flow(scope, *, source, destination, direction=None, minutes=0, attack=True, port=443,
         origin="live_capture", attack_type=None):
    payload = {
        "event_uuid": str(uuid.uuid4()),
        "event_time": (START + timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z"),
        "model_id": scope["model"], "deployment_id": scope["deployment"],
        "traffic": {"source_ip": source, "destination_ip": destination, "source_port": 50000,
                    "destination_port": port, "packet_size": 100, "dataset_source": origin,
                    "feature_payload": "{}"},
        "prediction": {"predicted_label": "Attack" if attack else "Normal",
                       "confidence_score": 90.0, "latency_ms": 1.0},
    }
    if direction is not None:
        payload["traffic"]["direction"] = direction
    if attack:
        payload["alert"] = {"severity_level": "High", "description": "fixture alert"}
    if attack_type:
        payload["prediction"].update({
            "attack_type": attack_type, "attack_type_guess_1": attack_type,
            "attack_type_p1": 0.8, "attack_type_guess_2": "DoS" if attack_type != "DoS"
            else "Exploits", "attack_type_p2": 0.1, "attack_type_policy": "attack-types-v1"})
    return payload


def unique_address():
    return f"198.51.100.{uuid.uuid4().int % 250 + 1}"


def test_directions_are_stored_and_older_clients_stay_without_one(cloud, scope, local_stack):
    repo = repository(cloud, scope, local_stack)
    assert repo.directions_supported()
    receipts = repo.store_flows([
        flow(scope, source="192.0.2.10", destination="10.1.1.1", direction=way)
        for way in ("incoming", "outgoing", "passing")] + [
        flow(scope, source="192.0.2.10", destination="10.1.1.1")])
    stored = [row[0] for row in cloud["sql"](
        "select direction from public.network_traffic where traffic_id=any(%s) order by traffic_id",
        ([int(receipt.traffic_id) for receipt in receipts],))]
    assert stored == ["incoming", "outgoing", "passing", None]
    detail = repo.list_records("alert_detail", filters={"alert_id": [receipts[0].alert_id]}).rows[0]
    assert detail["direction"] == "incoming" and detail["destination_port"] == 443
    assert detail["source_port"] == 50000 and detail["dataset_source"] == "live_capture"


@pytest.mark.parametrize("value", ["sideways", "", 5, True, {"way": "in"}])
def test_an_invalid_direction_is_refused(cloud, scope, local_stack, value):
    payload = flow(scope, source="192.0.2.10", destination="10.1.1.1", direction="incoming")
    payload["traffic"]["direction"] = value
    with pytest.raises(RepositoryError) as caught:
        repository(cloud, scope, local_stack).store_flows([payload])
    assert caught.value.category == "validation"


def test_a_direct_insert_cannot_store_an_invalid_direction(cloud, scope):
    import psycopg2

    with pytest.raises(psycopg2.errors.CheckViolation):
        cloud["sql"]("update public.network_traffic set direction='sideways' "
                     "where traffic_id=(select min(traffic_id) from public.network_traffic)")


def test_address_summary_counts_what_each_address_did_per_computer(cloud, scope, local_stack):
    repo = repository(cloud, scope, local_stack)
    outside = unique_address()
    repo.store_flows([
        flow(scope, source=outside, destination="10.1.1.1", direction="incoming", port=22,
             attack_type="Reconnaissance"),
        flow(scope, source=outside, destination="10.1.1.1", direction="incoming", port=23,
             minutes=1, attack_type="Exploits"),
        flow(scope, source="10.1.1.1", destination=outside, direction="outgoing", attack=False,
             minutes=2, origin="live_monitor"),
    ])
    rows = [row for row in repo.address_summary(uuid.UUID(scope["nodes"][0]), address=outside)]
    assert len(rows) == 1
    row = rows[0]
    assert row["node_id"] == scope["nodes"][0] and row["address"] == outside
    assert (row["flows"], row["incoming"], row["outgoing"]) == (3, 2, 1)
    assert (row["attacks"], row["alerts"], row["open_alerts"]) == (2, 2, 2)
    assert row["ports"] == [22, 23] and row["port_count"] == 2 and row["live"] is True
    assert sorted(row["types"]) == ["Exploits", "Reconnaissance"]
    assert row["first_seen"] == "2026-11-30 10:00:00" and row["last_seen"] == "2026-11-30 10:02:00"
    # Another analyst's computer sees nothing of it; an administrator sees it.
    other = repository(cloud, scope, local_stack, user_index=2, node_index=1)
    assert other.address_summary(uuid.UUID(scope["nodes"][0]), address=outside) == []
    admin = repository(cloud, scope, local_stack, user_index=0)
    assert [row["address"] for row in admin.address_summary(None, address=outside)] == [outside]


def test_incidents_split_on_quiet_gaps_and_can_be_reviewed_at_once(cloud, scope, local_stack):
    repo = repository(cloud, scope, local_stack)
    scanner = unique_address()
    repo.store_flows([
        flow(scope, source=scanner, destination="10.1.1.1", direction="incoming", minutes=minute,
             port=1000 + minute) for minute in (0, 2, 5, 30, 31)])
    node = uuid.UUID(scope["nodes"][0])
    incidents = [row for row in repo.alert_incidents(node, direction="incoming", limit=100)
                 if row["address"] == scanner]
    assert [(row["first_at"], row["last_at"], row["alerts"]) for row in incidents] == [
        ("2026-11-30 10:30:00", "2026-11-30 10:31:00", 2),
        ("2026-11-30 10:00:00", "2026-11-30 10:05:00", 3)]
    assert incidents[1]["port_count"] == 3 and incidents[1]["open_alerts"] == 3
    # Another analyst cannot review this computer's incident.
    other = repository(cloud, scope, local_stack, user_index=2, node_index=1)
    other.context = UserNodeContext(other.context.user_id, other.context.profile_id, node,
                                    other.context.access_token)
    with pytest.raises(RepositoryError) as caught:
        other.set_incident_status(scanner, "incoming", "2026-11-30 10:00:00",
                                  "2026-11-30 10:05:00", "Resolved")
    assert caught.value.category == "permission"
    changed = repo.set_incident_status(scanner, "incoming", "2026-11-30 10:00:00",
                                       "2026-11-30 10:05:00", "Resolved")
    assert changed == 3
    after = {row["first_at"]: row for row in repo.alert_incidents(node, limit=100)
             if row["address"] == scanner}
    assert after["2026-11-30 10:00:00"]["open_alerts"] == 0
    assert after["2026-11-30 10:30:00"]["open_alerts"] == 2
    assert repo.set_incident_status(scanner, "incoming", "2026-11-30 10:00:00",
                                    "2026-11-30 10:05:00", "Resolved") == 0  # nothing left


@pytest.mark.parametrize(("name", "body"), [
    ("address_summary", {"p_node_id": None, "p_order": "flows"}),
    ("address_summary", {"p_node_id": None, "p_limit": 101}),
    ("address_summary", {"p_node_id": None, "p_since": "yesterday"}),
    ("alert_incidents", {"p_node_id": None, "p_direction": "passing"}),
    ("alert_incidents", {"p_node_id": None, "p_status": "Closed"}),
    ("set_incident_status", {"p_node_id": None, "p_address": "198.51.100.1",
                             "p_direction": "incoming", "p_first": "2026-11-30 10:05:00",
                             "p_last": "2026-11-30 10:00:00", "p_status": "Resolved"}),
])
def test_bad_queries_are_refused_by_the_database(cloud, name, body):
    response = cloud["rpc"](name, body, cloud["users"][1])
    assert response.status_code == 400, response.text


def test_anonymous_callers_cannot_use_the_new_functions(cloud):
    for name, body in (("address_summary", {"p_node_id": None}),
                       ("alert_incidents", {"p_node_id": None})):
        response = cloud["rpc"](name, body, None)
        assert response.status_code in (401, 403, 404), response.text
