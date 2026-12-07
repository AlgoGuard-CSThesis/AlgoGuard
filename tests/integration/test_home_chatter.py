"""Release 0.10 against the real local stack (20261207010000_home_network_chatter.sql).

alert_incidents and set_incident_status take p_chatter: null = every alert (a 0.9 client's call,
which still resolves), false = no chatter, true = chatter only, where a chatter alert is one stored
at Low with the chatter rule's description. home_chatter_supported answers signed-in users only.
"""

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from cloud_repository import CloudRepository, UserNodeContext
from services.home_chatter import BROADCAST, chatter_description

pytestmark = pytest.mark.integration

START = datetime(2026, 12, 7, 10, 0, 0, tzinfo=timezone.utc)
PC = "10.1.1.1"
NEW = ("uuid,text,text,text,text,text,integer,integer,boolean",
       "uuid,text,text,text,text,text,boolean")
OLD = ("uuid,text,text,text,text,text,integer,integer", "uuid,text,text,text,text,text")


def repository(cloud, scope, local_stack):
    actor = cloud["users"][1]
    return CloudRepository(
        local_stack["api_url"], local_stack["publishable_key"],
        UserNodeContext(uuid.UUID(actor["id"]), actor["profile"], uuid.UUID(scope["nodes"][0]),
                        actor["token"]))


def flow(scope, device, minutes, *, chatter=False, severity=None):
    """An incoming flow from ``device`` the model flagged; with ``chatter``, a broadcast stored
    as the chatter rule marks it."""
    destination, port = ("10.1.1.255", 137) if chatter else (PC, 445)
    description = (chatter_description(device, destination, port, BROADCAST) if chatter
                   else "Attack detected by Stacking Ensemble during live monitoring.")
    return {
        "event_uuid": str(uuid.uuid4()),
        "event_time": (START + timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z"),
        "model_id": scope["model"], "deployment_id": scope["deployment"],
        "traffic": {"source_ip": device, "destination_ip": destination, "source_port": 50000,
                    "destination_port": port, "protocol": "udp", "direction": "incoming",
                    "dataset_source": "live_capture", "feature_payload": "{}"},
        "prediction": {"predicted_label": "Attack", "confidence_score": 91.0, "latency_ms": 1.0},
        "alert": {"severity_level": severity or ("Low" if chatter else "High"),
                  "description": description},
    }


def unique_device():
    return f"10.1.{uuid.uuid4().int % 200 + 2}.{uuid.uuid4().int % 250 + 2}"


def test_the_cloud_says_it_can_split_chatter(cloud, scope, local_stack):
    assert repository(cloud, scope, local_stack).home_chatter_supported() is True


def test_an_anonymous_caller_cannot_use_the_new_functions(cloud, local_stack, local_http):
    response = local_http.post(
        f"{local_stack['api_url']}/rest/v1/rpc/home_chatter_supported", json={},
        headers={"apikey": local_stack["publishable_key"], "Content-Type": "application/json"},
        timeout=10)
    assert response.status_code in (401, 403, 404), response.text
    response = cloud["rpc"]("alert_incidents", {"p_node_id": None, "p_chatter": True}, None)
    assert response.status_code in (401, 403, 404), response.text


def test_the_old_signatures_are_gone_and_the_new_ones_granted_to_signed_in_users_only(cloud):
    for name, (new, old) in zip(("alert_incidents", "set_incident_status"), zip(NEW, OLD)):
        [(gone, present)] = cloud["sql"](
            "select to_regprocedure(%s) is null, to_regprocedure(%s) is not null",
            (f"public.{name}({old})", f"public.{name}({new})"))
        assert gone and present, name
    for signature in (f"public.alert_incidents({NEW[0]})",
                      f"public.set_incident_status({NEW[1]})",
                      "public.home_chatter_supported()"):
        [(signed_in, anonymous)] = cloud["sql"](
            "select has_function_privilege('authenticated',%s,'execute'),"
            "has_function_privilege('anon',%s,'execute')", (signature, signature))
        assert signed_in and not anonymous, signature


def test_incidents_leave_out_or_keep_only_chatter_and_a_0_9_call_gets_everything(
        cloud, scope, local_stack):
    repo = repository(cloud, scope, local_stack)
    device, outside = unique_device(), f"198.51.100.{uuid.uuid4().int % 250 + 1}"
    repo.store_flows([
        flow(scope, device, 0, chatter=True), flow(scope, device, 1),
        flow(scope, device, 2, chatter=True), flow(scope, outside, 3),
        # Low for another reason, or the description alone, is not chatter.
        flow(scope, outside, 4, severity="Low"), flow(scope, outside, 5, chatter=True,
                                                       severity="High"),
    ])
    node = uuid.UUID(scope["nodes"][0])

    def alerts(chatter):
        rows = repo.alert_incidents(node, direction="incoming", limit=100, chatter=chatter)
        return {row["address"]: row["alerts"] for row in rows
                if row["address"] in (device, outside)}

    assert alerts(None) == {device: 3, outside: 3}  # what a 0.9 client asks, unchanged
    assert alerts(False) == {device: 1, outside: 3}
    assert alerts(True) == {device: 2}


def test_a_review_changes_only_the_chosen_side(cloud, scope, local_stack):
    repo = repository(cloud, scope, local_stack)
    device = unique_device()
    repo.store_flows([flow(scope, device, 0, chatter=True), flow(scope, device, 1),
                      flow(scope, device, 2, chatter=True)])
    first, last = "2026-12-07 10:00:00", "2026-12-07 10:05:00"

    def states():
        return sorted(cloud["sql"](
            "select a.severity_level,a.alert_status from public.alert a "
            "join public.prediction p on p.prediction_id=a.prediction_id "
            "join public.network_traffic t on t.traffic_id=p.traffic_id "
            "where t.source_ip=%s and a.node_id=%s", (device, scope["nodes"][0])))

    assert repo.set_incident_status(device, "incoming", first, last, "Resolved",
                                    chatter=False) == 1
    assert states() == [("High", "Resolved"), ("Low", "Open"), ("Low", "Open")]
    assert repo.set_incident_status(device, "incoming", first, last, "Acknowledged",
                                    chatter=True) == 2
    assert states() == [("High", "Resolved"), ("Low", "Acknowledged"), ("Low", "Acknowledged")]
    assert repo.set_incident_status(device, "incoming", first, last, "Open") == 3  # 0.9's call
    assert states() == [("High", "Open"), ("Low", "Open"), ("Low", "Open")]


@pytest.mark.parametrize("value", ["sometimes", {"chatter": True}])
def test_a_filter_that_is_not_a_boolean_is_refused(cloud, value):
    response = cloud["rpc"]("alert_incidents", {"p_node_id": None, "p_chatter": value},
                            cloud["users"][1])
    assert response.status_code in (400, 404), response.text
