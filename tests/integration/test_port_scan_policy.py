"""Release 0.9 against the real local stack (20261206010000_port_scan_check.sql).

The database takes the port-scan check's type (Reconnaissance, policy port-scan-v1) on an
Attack, with the type model's two guesses complete or all empty; it still refuses every invalid
combination, and still takes what releases 0.7 and 0.8 upload.
"""

import uuid
from datetime import datetime, timezone

import pytest

from cloud_repository import CloudRepository, RepositoryError, UserNodeContext

pytestmark = pytest.mark.integration

START = datetime(2026, 12, 6, 14, 1, 45, tzinfo=timezone.utc)
EMPTY = {"attack_type_guess_1": None, "attack_type_p1": None, "attack_type_guess_2": None,
         "attack_type_p2": None}
GUESSES = {"attack_type_guess_1": "Exploits", "attack_type_p1": 0.44,
           "attack_type_guess_2": "DoS", "attack_type_p2": 0.31}


def repository(cloud, scope, local_stack):
    actor = cloud["users"][1]
    return CloudRepository(
        local_stack["api_url"], local_stack["publishable_key"],
        UserNodeContext(uuid.UUID(actor["id"]), actor["profile"], uuid.UUID(scope["nodes"][0]),
                        actor["token"]))


def flow(scope, label="Attack", **types):
    payload = {
        "event_uuid": str(uuid.uuid4()),
        "event_time": START.isoformat().replace("+00:00", "Z"),
        "model_id": scope["model"], "deployment_id": scope["deployment"],
        "traffic": {"source_ip": "192.168.1.206", "destination_ip": "192.168.1.217",
                    "source_port": 40019, "destination_port": 15, "protocol": "tcp",
                    "direction": "incoming", "dataset_source": "live_capture",
                    "feature_payload": "{}"},
        "prediction": {"predicted_label": label, "confidence_score": 100.0, "latency_ms": 1.0,
                       "attack_probability": 0.05, "attack_score_band": "Low",
                       "score_band_policy": "attack-score-bands-v1", **types},
    }
    if label == "Attack":
        payload["alert"] = {"severity_level": "Medium", "description": (
            "Port scan: 192.168.1.206 tried 20 ports of 192.168.1.217 within 60 s "
            "(AlgoGuard's port-scan check).")}
    return payload


def scan(**changes):
    return {"attack_type": "Reconnaissance", "attack_type_policy": "port-scan-v1", **EMPTY,
            **changes}


def test_the_cloud_says_it_takes_the_port_scan_type(cloud, scope, local_stack):
    assert repository(cloud, scope, local_stack).port_scan_policy_supported() is True


def test_an_anonymous_caller_cannot_ask(local_stack, local_http):
    response = local_http.post(
        f"{local_stack['api_url']}/rest/v1/rpc/port_scan_policy_supported", json={},
        headers={"apikey": local_stack["publishable_key"], "Content-Type": "application/json"},
        timeout=10)
    assert response.status_code in (401, 403, 404), response.text


@pytest.mark.parametrize("types", [scan(), scan(**GUESSES)], ids=["no guesses", "guesses"])
def test_a_port_scan_is_stored_with_its_alert(cloud, scope, local_stack, types):
    receipt = repository(cloud, scope, local_stack).store_flows([flow(scope, **types)])[0]
    assert receipt.alert_id is not None
    row = cloud["sql"](
        "select p.attack_type,p.attack_type_policy,p.attack_type_guess_1,p.attack_type_p1,"
        "p.attack_probability,a.severity_level,a.description from public.prediction p "
        "join public.alert a on a.prediction_id=p.prediction_id where a.alert_id=%s",
        (int(receipt.alert_id),))[0]
    assert row[:4] == ("Reconnaissance", "port-scan-v1", types["attack_type_guess_1"],
                       types["attack_type_p1"])
    assert row[4] == 0.05 and row[5] == "Medium"
    assert row[6].startswith("Port scan: 192.168.1.206 tried 20 ports")


@pytest.mark.parametrize("label,types", [
    ("Attack", scan(attack_type="DoS")),
    ("Normal", scan()),
    ("Attack", scan(attack_type_guess_1="Exploits")),
    ("Attack", scan(**{**GUESSES, "attack_type_guess_2": "Exploits"})),
    ("Attack", scan(**{**GUESSES, "attack_type_p1": 0.2})),
    ("Attack", scan(**{**GUESSES, "attack_type_guess_1": "Phishing"})),
    ("Attack", scan(attack_type_policy="port-scan-v2")),
    ("Attack", {"attack_type": "Reconnaissance", "attack_type_policy": "attack-types-v1",
                **EMPTY}),
], ids=["another type", "on a Normal", "a partial guess", "the same guess twice",
        "second above first", "an unknown guess", "an unknown policy", "v1 without guesses"])
def test_an_invalid_type_is_still_refused(cloud, scope, local_stack, label, types):
    with pytest.raises(RepositoryError) as caught:
        repository(cloud, scope, local_stack).store_flows([flow(scope, label, **types)])
    assert caught.value.category == "validation"


def test_older_uploads_are_still_taken(cloud, scope, local_stack):
    repo = repository(cloud, scope, local_stack)
    v1 = {"attack_type": "Unclear", "attack_type_policy": "attack-types-v1", **GUESSES}
    receipts = repo.store_flows([flow(scope, **v1), flow(scope), flow(scope, "Normal")])
    assert len(receipts) == 3
