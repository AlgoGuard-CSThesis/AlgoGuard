import io
import urllib.error
from email.message import Message
from typing import Any
from uuid import uuid4

import pytest

from cloud_repository import CloudRepository, RepositoryError, UserNodeContext


def repo():
    return CloudRepository(
        "https://example.supabase.co",
        "sb_publishable_test",
        UserNodeContext(uuid4(), 1, uuid4(), "private-token"),
    )


def test_context_redacts_token_and_rejects_privileged_credentials():
    client = repo()
    assert "private-token" not in repr(client.context)
    for url, key in (
        ("http://remote.example", "sb_publishable_x"),
        ("https://example.supabase.co", "sb_secret_x"),
        ("https://user:password@example.com", "sb_publishable_x"),
    ):
        with pytest.raises(RepositoryError):
            CloudRepository(url, key, client.context)


@pytest.mark.parametrize(
    "status,category",
    [
        (400, "validation"),
        (401, "authentication"),
        (403, "permission"),
        (404, "not_found"),
        (409, "conflict"),
        (429, "transient"),
        (503, "transient"),
    ],
)
def test_errors_are_stable_and_do_not_echo_server_details(status, category, monkeypatch):
    client = repo()

    class Opener:
        def open(self, request, timeout):
            assert timeout == 10
            raise urllib.error.HTTPError(
                request.full_url, status, "SECRET DETAILS", Message(), io.BytesIO(b'"HIDDEN ROW"')
            )

    monkeypatch.setattr(client, "_opener", Opener())
    with pytest.raises(RepositoryError) as caught:
        client.statistics()
    assert caught.value.category == category
    assert caught.value.retryable == (category == "transient")
    assert "SECRET" not in str(caught.value) and "HIDDEN" not in str(caught.value)


def test_input_limits_do_not_send_requests(monkeypatch):
    client = repo()

    def forbidden(*args, **kwargs):
        pytest.fail("invalid input reached network")

    monkeypatch.setattr(client, "_request", forbidden)
    for events in (
        [],
        [{}] * 51,
        [{"event_uuid": "invalid"}],
        [{"event_uuid": str(uuid4()), "value": float("nan")}],
    ):
        with pytest.raises(RepositoryError):
            client.store_flows(events)
    cases: tuple[tuple[str, dict[str, Any]], ...] = (
        ("private", {}),
        ("alert", {"page_size": 101}),
        ("alert", {"offset": -1}),
        ("alert", {"filters": {"or": "forged"}}),
    )
    for resource, options in cases:
        with pytest.raises(RepositoryError):
            client.list_records(resource, **options)


def _recorder(monkeypatch, client, answer):
    calls = []

    def request(method, path, *, params=None, body=None):
        calls.append({"method": method, "path": path, "params": params, "body": body})
        return answer

    monkeypatch.setattr(client, "_request", request)
    return calls


def test_the_address_filter_matches_either_end_and_quotes_ipv6(monkeypatch):
    client = repo()
    calls = _recorder(monkeypatch, client, [])
    client.list_records("alert_detail", address="FE80:0:0:0:0:0:0:1%3")
    client.list_records("alert_detail", address=" 192.168.1.40 ", filters={"direction": "incoming"})
    assert calls[0]["params"]["or"] == '(source_ip.eq."fe80::1",destination_ip.eq."fe80::1")'
    assert calls[1]["params"]["or"] == (
        '(source_ip.eq."192.168.1.40",destination_ip.eq."192.168.1.40")')
    assert calls[1]["params"]["direction"] == "eq.incoming"


@pytest.mark.parametrize("options", [
    {"resource": "alert", "address": "192.168.1.1"},          # alert_detail only
    {"resource": "alert_detail", "address": "192.168.1.1),or=(x"},  # not an address
    {"resource": "alert_detail", "address": ""},
    {"resource": "system_log", "address": "192.168.1.1", "search": "x"},
])
def test_a_bad_address_filter_never_reaches_the_network(monkeypatch, options):
    client = repo()
    monkeypatch.setattr(client, "_request", lambda *a, **k: pytest.fail("reached network"))
    resource = options.pop("resource")
    with pytest.raises(RepositoryError):
        client.list_records(resource, **options)


def test_the_direction_probe_reads_one_column_and_treats_a_refusal_as_unsupported(monkeypatch):
    client = repo()
    calls = _recorder(monkeypatch, client, [])
    assert client.directions_supported() is True
    assert calls[0]["path"] == "/rest/v1/network_traffic"
    assert calls[0]["params"] == {"select": "direction", "limit": 0}

    def refused(*args, **kwargs):
        raise RepositoryError("validation")

    monkeypatch.setattr(client, "_request", refused)
    assert client.directions_supported() is False

    def offline(*args, **kwargs):
        raise RepositoryError("transient")

    monkeypatch.setattr(client, "_request", offline)
    with pytest.raises(RepositoryError):
        client.directions_supported()


def test_address_summary_and_incidents_send_their_arguments(monkeypatch):
    client = repo()
    calls = _recorder(monkeypatch, client, [{"address": "8.8.8.8"}])
    node = uuid4()
    assert client.address_summary(node, "2026-11-29 00:00:00", "8.8.8.8", "recent", 20, 40) == [
        {"address": "8.8.8.8"}]
    assert calls[0]["path"] == "/rest/v1/rpc/address_summary"
    assert calls[0]["body"] == {"p_node_id": str(node), "p_since": "2026-11-29 00:00:00",
                                "p_address": "8.8.8.8", "p_order": "recent", "p_limit": 20,
                                "p_offset": 40}
    client.address_summary(None)
    assert calls[1]["body"]["p_node_id"] is None and calls[1]["body"]["p_order"] == "attacks"
    client.alert_incidents(node, "2026-11-01 00:00:00", "2026-11-30 23:59:59", "Open",
                           "Exploits", "incoming", 10, 0)
    assert calls[2]["path"] == "/rest/v1/rpc/alert_incidents"
    assert calls[2]["body"] == {"p_node_id": str(node), "p_from": "2026-11-01 00:00:00",
                                "p_to": "2026-11-30 23:59:59", "p_status": "Open",
                                "p_type": "Exploits", "p_direction": "incoming", "p_limit": 10,
                                "p_offset": 0}


@pytest.mark.parametrize(("method", "args", "kwargs"), [
    ("address_summary", ("not-a-uuid",), {}),
    ("address_summary", (None,), {"since": "yesterday"}),
    ("address_summary", (None,), {"address": "nonsense"}),
    ("address_summary", (None,), {"order": "flows"}),
    ("address_summary", (None,), {"limit": 101}),
    ("address_summary", (None,), {"offset": -1}),
    ("alert_incidents", (None,), {"date_from": "2026-11-01"}),
    ("alert_incidents", (None,), {"direction": "passing"}),
    ("alert_incidents", (None,), {"attack_type": "x" * 41}),
    ("alert_incidents", (None,), {"limit": 0}),
    ("set_incident_status", ("nonsense", "incoming", "2026-11-30 10:00:00",
                             "2026-11-30 10:05:00", "Resolved"), {}),
    ("set_incident_status", ("8.8.8.8", "passing", "2026-11-30 10:00:00",
                             "2026-11-30 10:05:00", "Resolved"), {}),
    ("set_incident_status", ("8.8.8.8", "incoming", "2026-11-30 10:05:00",
                             "2026-11-30 10:00:00", "Resolved"), {}),
])
def test_bad_0_8_arguments_never_reach_the_network(monkeypatch, method, args, kwargs):
    client = repo()
    monkeypatch.setattr(client, "_request", lambda *a, **k: pytest.fail("reached network"))
    with pytest.raises(RepositoryError):
        getattr(client, method)(*args, **kwargs)


def test_set_incident_status_acts_on_this_installation_and_checks_the_answer(monkeypatch):
    client = repo()
    calls = _recorder(monkeypatch, client, 3)
    assert client.set_incident_status("192.168.1.40", "incoming", "2026-11-30 10:00:00",
                                      "2026-11-30 10:05:00", "Resolved") == 3
    assert calls[0]["body"]["p_node_id"] == str(client.context.node_id)
    for answer in ("3", None, -1, True, [3]):
        _recorder(monkeypatch, client, answer)
        with pytest.raises(RepositoryError) as caught:
            client.set_incident_status("192.168.1.40", "incoming", "2026-11-30 10:00:00",
                                       "2026-11-30 10:05:00", "Resolved")
        assert caught.value.category == "protocol"


def test_summaries_that_are_not_lists_of_rows_are_refused(monkeypatch):
    client = repo()
    for answer in ({"address": "x"}, ["x"], None):
        _recorder(monkeypatch, client, answer)
        with pytest.raises(RepositoryError):
            client.address_summary(None)
        with pytest.raises(RepositoryError):
            client.alert_incidents(None)


def test_uncommitted_or_mismatched_acknowledgement_is_not_accepted(monkeypatch):
    client = repo()
    payload = {"event_uuid": str(uuid4())}
    monkeypatch.setattr(
        client,
        "_request",
        lambda *args, **kwargs: [{"event_uuid": str(uuid4()), "persistence": "queued"}],
    )
    with pytest.raises(RepositoryError) as caught:
        client.store_flows([payload])
    assert caught.value.category == "protocol"
