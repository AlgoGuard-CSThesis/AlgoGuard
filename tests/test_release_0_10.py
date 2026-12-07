"""Release 0.10: home-network chatter in the cloud application (spec 2026-12-07, part 2 of the
better-detection design). The rule itself is tested in tests/test_home_chatter.py, local mode in
tests/test_traffic_sources.py.

Against the offline fake Supabase service (tests/fake_supabase.py), like tests/test_release_0_9.py;
the integration lane checks the same contract against the real stack.
"""

import ipaddress
from functools import partial
from pathlib import Path

import pytest

import cloud_monitor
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
