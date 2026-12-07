"""Release 0.10: home-network chatter in the cloud application (spec 2026-12-07, part 2 of the
better-detection design), and the folded chatter group on both Alerts pages. The rule itself is
tested in tests/test_home_chatter.py, the local monitor in tests/test_traffic_sources.py, the feed
line in tests/chatter_feed.test.cjs.

Against the offline fake Supabase service (tests/fake_supabase.py), like tests/test_release_0_9.py;
the integration lane checks the same contract against the real stack.
"""

import html
import ipaddress
import re
from functools import partial
from pathlib import Path
from uuid import uuid4

import pytest

import cloud_monitor
from cloud_monitor import chatter_supported
from cloud_repository import CloudRepository, RepositoryError, UserNodeContext
from config import get_config
from services.alert_policy import severity_for_confidence
from services.home_chatter import BROADCAST, GROUP, LOCAL_DNS, chatter_description
from tests.cloud_support import ANALYST, monitor_until, post_json, signed_in, wait_for

PC, ROUTER, PHONE = "192.168.1.217", "192.168.1.1", "192.168.1.206"
LAN = ipaddress.ip_network("192.168.1.0/24")
SUBNET_BROADCAST = "192.168.1.255"
# Each flow of the replay below: (source, destination) -> (destination port, the chatter reason).
FLOWS = {
    ("192.168.1.201", "224.0.0.251"): (5353, GROUP),         # mDNS
    (PC, "239.255.255.250"): (1900, GROUP),                  # SSDP
    ("192.168.1.200", "255.255.255.255"): (10008, BROADCAST),  # a device's discovery broadcast
    ("192.168.1.30", SUBNET_BROADCAST): (137, BROADCAST),    # NetBIOS name service
    (PC, ROUTER): (53, LOCAL_DNS),                           # a lookup at the home router
    (PC, "8.8.8.8"): (53, None),                             # a lookup, but not on this network
    ("192.168.1.30", "203.0.113.7"): (80, None),             # a web session
}
ATTACK_CONFIDENCE = 0.91


@pytest.fixture(autouse=True)
def fresh_support_checks():
    cloud_monitor._CHATTER_SUPPORT.clear()
    yield
    cloud_monitor._CHATTER_SUPPORT.clear()


def write_chatter_pcap(path, scan_router=False):
    """The flows of ``FLOWS`` as packets; with ``scan_router``, then a phone probing ports 34 to
    63 of the router (SYN, answered by RST), so its 20th port is the router's DNS port, 53."""
    scapy = pytest.importorskip("scapy.all")
    ether = partial(scapy.Ether, src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    packets, base = [], 1_765_090_000.0

    def add(at, payload):
        frame = ether() / payload
        frame.time = base + at
        packets.append(frame)

    def udp(at, src, dst, sport, dport, size):
        add(at, scapy.IP(src=src, dst=dst) / scapy.UDP(sport=sport, dport=dport) / (b"x" * size))

    udp(0.0, "192.168.1.201", "224.0.0.251", 5353, 5353, 40)
    udp(0.5, PC, "239.255.255.250", 50000, 1900, 90)
    udp(1.0, "192.168.1.200", "255.255.255.255", 10008, 10008, 30)
    udp(1.5, "192.168.1.30", SUBNET_BROADCAST, 137, 137, 50)
    udp(2.0, PC, ROUTER, 53001, 53, 30)
    udp(2.02, ROUTER, PC, 53, 53001, 60)
    udp(2.5, PC, "8.8.8.8", 53002, 53, 30)
    udp(2.53, "8.8.8.8", PC, 53, 53002, 60)
    client, server, sport = "192.168.1.30", "203.0.113.7", 51000
    for offset, src, dst, flags, size in (
            (0.00, client, server, "S", 0), (0.02, server, client, "SA", 0),
            (0.04, client, server, "A", 0), (0.06, client, server, "PA", 120),
            (0.10, server, client, "PA", 400), (0.14, client, server, "FA", 0),
            (0.16, server, client, "FA", 0), (0.18, client, server, "A", 0)):
        forward = src == client
        tcp = scapy.TCP(sport=sport if forward else 80, dport=80 if forward else sport,
                        flags=flags)
        add(3.0 + offset, scapy.IP(src=src, dst=dst) / tcp / (b"x" * size))
    if scan_router:
        for index, port in enumerate(range(34, 64)):
            at = 5.0 + index * 0.05
            add(at, scapy.IP(src=PHONE, dst=ROUTER) / scapy.TCP(sport=41000 + index, dport=port,
                                                                flags="S"))
            add(at + 0.01, scapy.IP(src=ROUTER, dst=PHONE) / scapy.TCP(
                sport=port, dport=41000 + index, flags="RA"))
    scapy.wrpcap(str(path), packets)
    return path


def every_flow_an(label):
    """A stand-in for score_batch: every flow gets ``label``, as a model might."""
    attack = label == "Attack"
    confidence = ATTACK_CONFIDENCE if attack else 0.97

    def score(pipeline, rows, columns, types=None):
        verdict = (1 if attack else 0, confidence, confidence if attack else 1 - confidence)
        return [verdict] * len(rows), [None] * len(rows), 1.0, None
    return score


@pytest.fixture
def home_network(monkeypatch):
    """This PC is on 192.168.1.0/24, whose broadcast address is 192.168.1.255."""
    monkeypatch.setattr(cloud_monitor, "this_pc_networks", lambda: frozenset({LAN}))
    monkeypatch.setattr(cloud_monitor, "broadcast_addresses",
                        lambda: frozenset({SUBNET_BROADCAST}))


def _owned(cloud, table):
    profile = cloud.fake.users[ANALYST[0]]["profile_id"]
    return [row for row in cloud.fake.rows(table) if row["owner_profile_id"] == profile]


def _replay(cloud, scan_router=False):
    folder = Path(get_config().capture_folder)
    folder.mkdir(parents=True, exist_ok=True)
    write_chatter_pcap(folder / "home.pcap", scan_router)
    client = signed_in(cloud.app)
    response = post_json(client, "/monitor/start", {
        "source_type": "pcap", "capture_file": "home.pcap", "speed": "fast", "persist": "all"})
    assert response.status_code == 200, response.get_json()
    data = monitor_until(client, lambda data: data["session"]["state"] in ("completed", "error"),
                         timeout=60)
    assert data["session"]["state"] == "completed", data["session"].get("error_message")
    queued = data["session"]["totals"]["queued"]
    wait_for(lambda: len(_owned(cloud, "prediction")) >= queued, timeout=30)
    return data


def _stored(cloud):
    """(source, destination) -> each stored flow between them, as (traffic, prediction, alert),
    the alert None when it has none."""
    traffic = {row["traffic_id"]: row for row in _owned(cloud, "network_traffic")}
    alerts = {row["prediction_id"]: row for row in _owned(cloud, "alert")}
    stored = {}
    for row in _owned(cloud, "prediction"):
        flow = traffic[row["traffic_id"]]
        stored.setdefault((flow["source_ip"], flow["destination_ip"]), []).append(
            (flow, row, alerts.get(row["prediction_id"])))
    return stored


def test_chatter_the_model_flagged_is_stored_at_low_with_its_reason(cloud, home_network,
                                                                     monkeypatch):
    monkeypatch.setattr(cloud_monitor, "score_batch", every_flow_an("Attack"))
    data = _replay(cloud)
    events = {(event["source_ip"], event["destination_ip"]): event for event in data["events"]}
    assert set(events) == set(FLOWS)
    for flow, (_, reason) in FLOWS.items():
        assert events[flow]["chatter"] == reason, flow
        assert events[flow]["prediction"] == "Attack", flow  # the verdict is kept

    stored = _stored(cloud)
    assert set(stored) == set(FLOWS)
    for (source, destination), (port, reason) in FLOWS.items():
        [(_, prediction, alert)] = stored[(source, destination)]
        assert prediction["predicted_label"] == "Attack"
        assert prediction["confidence_score"] == ATTACK_CONFIDENCE * 100
        if reason:
            assert alert["severity_level"] == "Low", (source, destination)
            assert alert["description"] == chatter_description(source, destination, port,
                                                               reason)
        else:
            assert alert["severity_level"] == severity_for_confidence(ATTACK_CONFIDENCE * 100)
            assert alert["description"] == (
                "Attack detected by Stacking Ensemble during live monitoring.")
    assert stored[(PC, ROUTER)][0][2]["description"] == (
        "Home network chatter: 192.168.1.217 to 192.168.1.1:53, DNS to a device on your network "
        "(AlgoGuard's chatter rule).")
    assert not [row for row in cloud.fake.rows("ingest_event") if row.get("rejected")]


def test_chatter_the_model_passed_is_left_alone(cloud, home_network, monkeypatch):
    monkeypatch.setattr(cloud_monitor, "score_batch", every_flow_an("Normal"))
    data = _replay(cloud)
    assert len(data["events"]) == len(FLOWS)
    assert all(event["chatter"] is None and event["prediction"] == "Normal"
               for event in data["events"])
    assert not _owned(cloud, "alert")


def test_a_port_scan_that_reaches_the_routers_dns_port_stays_a_port_scan(cloud, home_network,
                                                                        monkeypatch):
    monkeypatch.setattr(cloud_monitor, "score_batch", every_flow_an("Attack"))
    data = _replay(cloud, scan_router=True)
    probes = [event for event in data["events"] if event["source_ip"] == PHONE]
    assert [event["destination_port"] for event in probes] == list(range(34, 64))
    assert [event["found_by"] for event in probes] == [None] * 19 + ["port_scan"] * 11
    assert probes[19]["destination_port"] == 53
    assert all(event["chatter"] is None for event in probes)

    stored = _stored(cloud)
    [(_, _, router_dns)] = [item for item in stored[(PHONE, ROUTER)]
                            if item[0]["destination_port"] == 53]
    assert router_dns["severity_level"] == "Medium"
    assert router_dns["description"].startswith(f"Port scan: {PHONE} tried 20 ports of {ROUTER}")
    # The earlier probes stay as the model gave them, and the replay's chatter is still marked.
    assert {item[2]["severity_level"] for item in stored[(PHONE, ROUTER)]
            if item[0]["destination_port"] < 53} == {severity_for_confidence(
                ATTACK_CONFIDENCE * 100)}
    assert stored[(PC, ROUTER)][0][2]["severity_level"] == "Low"


def test_a_sample_replay_never_marks_chatter(cloud, monkeypatch):
    """The sample replay's flows carry made-up addresses on one made-up PC, so the rule is not
    asked at all: here it would call every flow chatter."""
    monkeypatch.setattr(cloud_monitor, "score_batch", every_flow_an("Attack"))
    monkeypatch.setattr(cloud_monitor, "chatter_reason", lambda *args, **kwargs: GROUP)
    client = signed_in(cloud.app)
    post_json(client, "/monitor/start", {"source_type": "csv", "speed": "fast", "persist": "none"})
    data = monitor_until(client, lambda data: data["session"]["totals"]["flows"] >= 40
                         or data["session"]["state"] in ("completed", "error"), timeout=60)
    post_json(client, "/monitor/stop")
    assert data["session"]["state"] != "error", data["session"].get("error_message")
    assert data["session"]["totals"]["flows"] >= 40
    assert all(event["chatter"] is None for event in data["events"])

# -- the cloud's 0.10 update: the client side (spec section 4) -----------------------------------


def _repo():
    return CloudRepository("https://example.supabase.co", "sb_publishable_test",
                           UserNodeContext(uuid4(), 1, uuid4(), "private-token"))


def test_the_support_probe_asks_one_function_and_reads_a_missing_one_as_unsupported(monkeypatch):
    client = _repo()
    calls = []

    def answer(method, path, **kwargs):
        calls.append((method, path, kwargs.get("body")))
        return True

    monkeypatch.setattr(client, "_request", answer)
    assert client.home_chatter_supported() is True
    assert calls == [("POST", "/rest/v1/rpc/home_chatter_supported", {})]
    for category in ("not_found", "validation"):
        def refused(*args, category=category, **kwargs):
            raise RepositoryError(category)
        monkeypatch.setattr(client, "_request", refused)
        assert client.home_chatter_supported() is False

    def offline(*args, **kwargs):
        raise RepositoryError("transient")

    monkeypatch.setattr(client, "_request", offline)
    with pytest.raises(RepositoryError):
        client.home_chatter_supported()


@pytest.mark.parametrize("chatter", [None, False, True])
def test_the_incident_calls_send_the_chatter_filter_only_when_one_is_chosen(monkeypatch, chatter):
    client = _repo()
    bodies = []

    def answer(method, path, **kwargs):
        bodies.append((path, kwargs.get("body")))
        return 2 if path.endswith("set_incident_status") else []

    monkeypatch.setattr(client, "_request", answer)
    client.alert_incidents(None, chatter=chatter)
    assert client.set_incident_status("192.168.1.30", "incoming", "2026-12-07 10:00:00",
                                      "2026-12-07 10:05:00", "Resolved", chatter=chatter) == 2
    for path, body in bodies:
        if chatter is None:
            assert "p_chatter" not in body, path  # a 0.9 database has no such parameter
        else:
            assert body["p_chatter"] is chatter, path


@pytest.mark.parametrize("chatter", [1, 0, 1.0, "true", "1"])
def test_a_chatter_filter_must_be_true_false_or_none(monkeypatch, chatter):
    client = _repo()
    monkeypatch.setattr(client, "_request", lambda *args, **kwargs: pytest.fail("no request"))
    with pytest.raises(RepositoryError) as caught:
        client.alert_incidents(None, chatter=chatter)
    assert caught.value.category == "validation"
    with pytest.raises(RepositoryError):
        client.set_incident_status("192.168.1.30", "incoming", "2026-12-07 10:00:00",
                                   "2026-12-07 10:05:00", "Resolved", chatter=chatter)


class _Probe:
    base_url = "https://example.supabase.co"

    def __init__(self, answers):
        self.answers = list(answers)
        self.asked = 0

    def home_chatter_supported(self):
        self.asked += 1
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def test_support_is_cached_once_confirmed_and_asked_again_later_otherwise(monkeypatch):
    repo = _Probe([RepositoryError("transient"), False, True])
    assert chatter_supported(repo) is False  # unreachable: not cached
    assert chatter_supported(repo) is False  # refused: cached for a while
    assert chatter_supported(repo) is False and repo.asked == 2
    clock = cloud_monitor.time.monotonic() + cloud_monitor.SCORE_SUPPORT_RECHECK_SECONDS + 1
    monkeypatch.setattr(cloud_monitor.time, "monotonic", lambda: clock)
    assert chatter_supported(repo) is True and repo.asked == 3
    assert chatter_supported(repo) is True and repo.asked == 3


# -- the Alerts page (spec section 5) ------------------------------------------------------------

HOME_PC = "192.168.50.10"  # this PC in tests/cloud_support.quiet_firewall


def _stored_alert(cloud, source, destination, port, minute, direction="incoming", reason=None,
                  status="Open"):
    """An alert as live capture stores it on this installation; with ``reason``, as the chatter
    rule marks it (severity Low and its description)."""
    profile = cloud.fake.users[ANALYST[0]]["profile_id"]
    stamp = f"2026-12-07 10:{minute:02d}:00"
    traffic = cloud.fake.insert("network_traffic", {
        "node_id": cloud.node, "owner_profile_id": profile, "capture_id": None,
        "timestamp": stamp, "source_ip": source, "destination_ip": destination,
        "source_port": 50000, "destination_port": port, "protocol": "udp",
        "dataset_source": "live_capture", "direction": direction, "feature_payload": "{}"})
    prediction = cloud.fake.insert("prediction", {
        "node_id": cloud.node, "owner_profile_id": profile, "traffic_id": traffic["traffic_id"],
        "model_id": 1, "deployment_id": 1, "model_name": "Stacking Ensemble",
        "predicted_label": "Attack", "confidence_score": 91.0, "latency_ms": 1.0,
        "prediction_timestamp": stamp})
    return cloud.fake.insert("alert", {
        "node_id": cloud.node, "owner_profile_id": profile,
        "prediction_id": prediction["prediction_id"],
        "severity_level": "Low" if reason else "High", "alert_status": status,
        "detected_at": stamp,
        "description": chatter_description(source, destination, port, reason) if reason
        else "Attack detected by Stacking Ensemble during live monitoring."})


def _home_alerts(cloud):
    """A real incident from the internet; one home device that both chattered and was flagged
    for something else; a device's mDNS; and this PC's lookup at the router (outgoing)."""
    return {
        "outside": _stored_alert(cloud, "45.33.32.156", HOME_PC, 445, 0),
        "chatter": _stored_alert(cloud, "192.168.50.30", "192.168.50.255", 137, 1,
                                 reason=BROADCAST),
        "other": _stored_alert(cloud, "192.168.50.30", HOME_PC, 445, 2),
        "mdns": _stored_alert(cloud, "192.168.50.201", "224.0.0.251", 5353, 3, reason=GROUP),
        "dns": _stored_alert(cloud, HOME_PC, "192.168.50.1", 53, 4, direction="outgoing",
                             reason=LOCAL_DNS),
    }


def _text(page):
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)))


def _number(pattern, text):
    found = re.search(pattern, text)
    assert found, pattern
    return int(found[1])


def test_grouped_alerts_fold_chatter_after_the_other_incidents(cloud):
    _home_alerts(cloud)
    client = signed_in(cloud.app)
    page = client.get("/alerts").get_data(as_text=True)  # Incoming, grouped
    main, folded = page.split('<details class="chatter-group">')
    assert "45.33.32.156" in main and "192.168.50.30" in main
    assert "192.168.50.201" not in main  # only chatter came from it
    assert "Home network chatter: 2 alerts from 2 addresses" in _text(folded)
    assert "192.168.50.30" in folded and "192.168.50.201" in folded
    assert "192.168.50.1" not in page  # outgoing is one tab away
    # Each review says which side it is for.
    assert main.count('name="incident_chatter" value="0"') == 2
    assert folded.count('name="incident_chatter" value="1"') == 2
    assert 'name="incident_chatter" value="1"' not in main
    assert "Resolve all 1 chatter alerts from 192.168.50.201" in folded

    everything = client.get("/alerts?direction=all").get_data(as_text=True)
    assert "Home network chatter: 3 alerts from 3 addresses" in _text(everything)
    # Later pages carry no group: it sits on the first.
    assert "chatter-group" not in client.get("/alerts?direction=all&offset=50").get_data(
        as_text=True)


def test_only_chatter_still_shows_the_folded_group(cloud):
    _stored_alert(cloud, "192.168.50.201", "224.0.0.251", 5353, 3, reason=GROUP)
    page = signed_in(cloud.app).get("/alerts").get_data(as_text=True)
    assert "No other incoming alerts match. Only home network chatter, below." in _text(page)
    assert "No alerts recorded" not in page
    assert "Home network chatter: 1 alert from 1 address" in _text(page)


def test_each_alert_lists_chatter_in_place_at_low(cloud):
    alerts = _home_alerts(cloud)
    page = signed_in(cloud.app).get("/alerts?view=list&direction=all").get_data(as_text=True)
    assert "chatter-group" not in page
    assert alerts["mdns"]["description"] in html.unescape(page)
    assert page.index("192.168.50.201") < page.index("45.33.32.156")  # newest first, as before


def test_a_review_changes_only_its_own_side_of_an_address(cloud):
    alerts = _home_alerts(cloud)
    client = signed_in(cloud.app)

    def review(status, chatter=None):
        data = {"_csrf_token": client.csrf, "incident_address": "192.168.50.30",
                "incident_direction": "incoming", "first": "2026-12-07 10:00:00",
                "last": "2026-12-07 10:05:00", "alert_status": status, "view": "grouped",
                "direction": "incoming"}
        if chatter is not None:
            data["incident_chatter"] = chatter
        response = client.post("/alerts/incident", data=data)
        assert response.status_code == 302
        return {row["alert_id"]: row["alert_status"] for row in cloud.fake.rows("alert")}

    states = review("Resolved", "0")
    assert states[alerts["other"]["alert_id"]] == "Resolved"
    assert states[alerts["chatter"]["alert_id"]] == "Open"  # the folded chatter is left alone
    states = review("Acknowledged", "1")
    assert states[alerts["chatter"]["alert_id"]] == "Acknowledged"
    assert states[alerts["other"]["alert_id"]] == "Resolved"
    # A form from 0.9's page (no field) reviews every alert of the address, as it showed them.
    states = review("Open")
    assert states[alerts["chatter"]["alert_id"]] == states[alerts["other"]["alert_id"]] == "Open"
    assert states[alerts["mdns"]["alert_id"]] == "Open"  # another address: untouched


def test_a_cloud_without_the_0_10_update_shows_0_9s_page(cloud):
    cloud.fake.home_chatter = False
    _home_alerts(cloud)
    client = signed_in(cloud.app)
    page = client.get("/alerts").get_data(as_text=True)
    assert "chatter-group" not in page and "incident_chatter" not in page
    assert "192.168.50.201" in page  # chatter stays among the incidents, as in 0.9
    # 192.168.50.30's chatter and its other alert make one incident, as in 0.9.
    assert "<td><strong>2</strong><small>2 open</small>" in page
    reviewed = client.post("/alerts/incident", data={
        "_csrf_token": client.csrf, "incident_address": "192.168.50.30",
        "incident_direction": "incoming", "first": "2026-12-07 10:00:00",
        "last": "2026-12-07 10:05:00", "alert_status": "Resolved"})
    assert reviewed.status_code == 302
    assert "2 alerts from 192.168.50.30 marked Resolved." in client.get(
        reviewed.headers["Location"]).get_data(as_text=True)


# -- local mode (spec section 5) -----------------------------------------------------------------


@pytest.fixture
def model_id(trained_bundle):
    from services import database_service as db

    with db.get_connection() as connection:
        row = connection.execute(
            "SELECT model_id FROM detection_model WHERE run_id = ? AND model_name = ?",
            (trained_bundle["run_id"], "Stacking Ensemble"),
        ).fetchone()
    return row["model_id"]


def _local_alert(model_id, source, destination, port, reason=None):
    from services import database_service as db

    _, _, alert_id = db.store_classified_flow(
        {"dur": 1.0, "proto": "udp", "source_ip": source, "destination_ip": destination,
         "source_port": 50000, "destination_port": port},
        "live_monitor", model_id, "Attack", 91.0, model_name="Stacking Ensemble",
        create_alert=True, alert_severity="Low" if reason else None,
        alert_description=chatter_description(source, destination, port, reason) if reason
        else "Attack detected by Stacking Ensemble during live monitoring.")
    return alert_id


def _alert_cell(alert_id):
    """The alert's own number; a row also shows its prediction's number as "#N"."""
    return f"<strong>#{alert_id}</strong>"


def test_local_mode_folds_chatter_after_the_other_alerts(authenticated_client, model_id):
    """The local database is shared by the whole run, so other tests' alerts may be listed too."""
    mdns = _local_alert(model_id, "192.168.1.201", "224.0.0.251", 5353, GROUP)
    outside = _local_alert(model_id, "45.33.32.156", "192.168.1.217", 445)
    dns = _local_alert(model_id, "192.168.1.217", "192.168.1.1", 53, LOCAL_DNS)
    page = authenticated_client.get("/alerts").get_data(as_text=True)
    main, folded = page.split('<details class="chatter-group">')
    assert _alert_cell(outside) in main
    assert _alert_cell(mdns) not in main and _alert_cell(dns) not in main
    assert _alert_cell(outside) not in folded
    assert folded.index(_alert_cell(dns)) < folded.index(_alert_cell(mdns))  # newest first
    assert f'action="/alerts/{mdns}/status"' in folded  # reviewable as any alert
    # The counts name every alert listed: the folded ones, and all of them in the heading.
    reviews = 'action="/alerts/'
    folded_count = _number(r"Home network chatter: (\d+) alerts?", _text(folded))
    assert folded_count == folded.count(reviews) >= 2
    assert _number(r"(\d+) most recent alerts?", _text(page)) == page.count(reviews)


def test_local_mode_without_chatter_shows_no_group(authenticated_client, model_id, app_module,
                                                   monkeypatch):
    from services import database_service as db

    outside = _local_alert(model_id, "45.33.32.156", "192.168.1.217", 445)
    [row] = [row for row in db.list_alerts(limit=1_000_000) if row["alert_id"] == outside]
    monkeypatch.setattr(app_module, "list_alerts", lambda limit: [row])
    page = authenticated_client.get("/alerts").get_data(as_text=True)
    assert "chatter-group" not in page and "Only home network chatter" not in page
    assert _alert_cell(outside) in page and "1 most recent alert " in _text(page)
