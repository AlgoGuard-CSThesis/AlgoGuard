"""Tests for the Live Monitor's traffic sources, including PCAP replay."""

import queue
import sqlite3
import threading
import time
from functools import partial
from pathlib import Path
from unittest.mock import Mock

import pandas as pd
import pytest

import config
from services import live_monitor_service as monitor
from services import traffic_source_service as traffic_sources
from services.deployment_service import load_active_artifact
from services.flow_tracker_service import PacketInfo
from services.network_side import REPLAY_DEVICES, REPLAY_PC
from services.traffic_source_service import (
    CsvReplaySource,
    PcapReplaySource,
    TrafficSourceCancelled,
    TrafficSourceError,
    live_capture_available,
)

# The application imports scapy lazily on purpose, so the web app starts and
# both replay modes keep working on a machine with no capture stack (see
# services/traffic_source_service's module docstring). A hard `import
# scapy.all` here broke that contract: without scapy, pytest failed during
# COLLECTION and took the entire run down with it -- zero results instead of
# every other test still reporting. Skipping just this module keeps the
# suite's dependency story matching the application's.
#
# Placed after the imports above, which need no capture stack, so every
# import still sits at module top and ruff's E402 stays quiet.
scapy_all = pytest.importorskip(
    "scapy.all",
    reason="PCAP and live-capture tests need scapy: python -m pip install -r requirements.txt",
)


def write_sample_pcap(path, sessions=3):
    """Write a small capture: N complete HTTP sessions plus one DNS exchange."""
    # Explicit fixture MAC addresses prevent wrpcap from resolving real neighbors.
    Ether = partial(scapy_all.Ether, src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    IP = scapy_all.IP
    TCP = scapy_all.TCP
    UDP = scapy_all.UDP

    packets = []
    base = 1_700_000_000.0
    for index in range(sessions):
        client = f"192.168.1.{10 + index}"
        server = "203.0.113.7"
        sport = 51000 + index
        start = base + index * 2.0
        stream = [
            (0.00, IP(src=client, dst=server, ttl=62) / TCP(sport=sport, dport=80, flags="S")),
            (0.02, IP(src=server, dst=client, ttl=250) / TCP(sport=80, dport=sport, flags="SA")),
            (0.04, IP(src=client, dst=server, ttl=62) / TCP(sport=sport, dport=80, flags="A")),
            (
                0.06,
                IP(src=client, dst=server, ttl=62)
                / TCP(sport=sport, dport=80, flags="PA")
                / (b"x" * 120),
            ),
            (
                0.10,
                IP(src=server, dst=client, ttl=250)
                / TCP(sport=80, dport=sport, flags="PA")
                / (b"y" * 400),
            ),
            (0.14, IP(src=client, dst=server, ttl=62) / TCP(sport=sport, dport=80, flags="FA")),
            (0.16, IP(src=server, dst=client, ttl=250) / TCP(sport=80, dport=sport, flags="FA")),
            (0.18, IP(src=client, dst=server, ttl=62) / TCP(sport=sport, dport=80, flags="A")),
        ]
        for offset, payload in stream:
            frame = Ether() / payload
            frame.time = start + offset
            packets.append(frame)

    query = (
        Ether() / IP(src="192.168.1.50", dst="198.51.100.9", ttl=64) / UDP(sport=40000, dport=53)
    )
    query.time = base + 30.0
    answer = (
        Ether() / IP(src="198.51.100.9", dst="192.168.1.50", ttl=120) / UDP(sport=53, dport=40000)
    )
    answer.time = base + 30.02
    packets.extend([query, answer])

    scapy_all.wrpcap(str(path), packets)
    return path


def test_pcap_source_aggregates_packets_into_flows(tmp_path):
    pcap_path = write_sample_pcap(tmp_path / "sample.pcap", sessions=3)

    source = PcapReplaySource(str(pcap_path))
    source.prepare()

    assert source.row_total is None  # sequential replay does not pre-buffer the full capture
    events = []
    while True:
        try:
            events.append(source.next_event())
        except StopIteration:
            break

    assert source.row_total == 4  # three HTTP sessions plus one DNS exchange

    http_events = [event for event in events if event["record"]["service"] == "http"]
    dns_events = [event for event in events if event["record"]["service"] == "dns"]
    assert len(http_events) == 3
    assert len(dns_events) == 1

    event = http_events[0]
    assert set(event["record"]) == set(source.columns)
    assert event["actual"] is None
    assert event["source_ip"].startswith("192.168.1.")
    assert event["destination_ip"] == "203.0.113.7"
    assert event["destination_port"] == 80
    assert event["record"]["state"] == "FIN"
    assert event["record"]["spkts"] >= 4
    assert "sttl" not in event["record"]  # TTLs do not transfer from UNSW-NB15 to live traffic


@pytest.mark.parametrize("order", ["sequential", "random"])
def test_a_replayed_broadcast_to_the_network_stays_the_senders_flow(monkeypatch, tmp_path, order):
    """A device's broadcast to this PC's network, sent from a lower port to a higher one, is
    read from the device: the network's broadcast address only receives (DEF-41's fix, DEF-42)."""
    monkeypatch.setattr(traffic_sources.network_side, "broadcast_addresses",
                        lambda: frozenset({"192.168.1.255"}))
    frame = (scapy_all.Ether(src="02:00:00:00:00:01", dst="ff:ff:ff:ff:ff:ff")
             / scapy_all.IP(src="192.168.1.40", dst="192.168.1.255")
             / scapy_all.UDP(sport=1900, dport=50000))
    frame.time = 1_700_000_000.0
    path = tmp_path / "broadcast.pcap"
    scapy_all.wrpcap(str(path), [frame])
    source = PcapReplaySource(str(path), order=order)
    source.prepare()
    event = source.next_event()
    assert (event["source_ip"], event["source_port"]) == ("192.168.1.40", 1900)
    assert (event["destination_ip"], event["destination_port"]) == ("192.168.1.255", 50000)


def test_pcap_source_rejects_captures_without_ip_flows(tmp_path):
    empty = tmp_path / "empty.pcap"
    scapy_all.wrpcap(
        str(empty),
        [scapy_all.Ether(src="02:00:00:00:00:01", dst="ff:ff:ff:ff:ff:ff") / scapy_all.ARP()],
    )
    source = PcapReplaySource(str(empty))
    with pytest.raises(TrafficSourceError, match="no classifiable IP flows"):
        source.prepare()


@pytest.mark.parametrize("order", ["sequential", "random"])
def test_pcap_source_rejects_a_truncated_capture(tmp_path, order):
    """SYS-02 / DEF-14: a capture cut off mid-packet is refused, not replayed partially."""
    full = Path(write_sample_pcap(tmp_path / "full.pcap", sessions=3))
    cut = tmp_path / "cut.pcap"
    cut.write_bytes(full.read_bytes()[:-5])

    with pytest.raises(TrafficSourceError, match="incomplete"):
        PcapReplaySource(str(cut), order=order).prepare()
    complete = PcapReplaySource(str(full), order=order)
    complete.prepare()  # the complete file still replays
    complete.close()


def test_pcap_source_honors_cancellation_before_preparation(tmp_path):
    pcap_path = write_sample_pcap(tmp_path / "cancelled.pcap", sessions=1)
    cancel_event = threading.Event()
    cancel_event.set()

    source = PcapReplaySource(str(pcap_path), cancel_event=cancel_event)
    with pytest.raises(TrafficSourceCancelled, match="cancelled"):
        source.prepare()


def test_sequential_pcap_replay_does_not_buffer_the_full_capture(tmp_path):
    pcap_path = write_sample_pcap(tmp_path / "large.pcap", sessions=50)

    source = PcapReplaySource(str(pcap_path), order="sequential")
    source.prepare()

    assert source.row_total is None
    assert source.packets_read < 50
    assert source._flows == []
    source.close()


def test_csv_source_replays_rows_with_labels(tmp_path, trained_bundle):
    csv_path = tmp_path / "sample.csv"
    trained_bundle["frame"].to_csv(csv_path, index=False)

    source = CsvReplaySource(str(csv_path))
    source.prepare()
    assert source.row_total == len(trained_bundle["frame"])

    event = source.next_event()
    assert event["actual"] in {"Normal", "Attack"}
    assert event["source_ip"] in REPLAY_DEVICES and event["destination_ip"] == REPLAY_PC
    assert event["end_reason"] == "replay"


def test_csv_replay_sends_every_flow_from_one_of_twelve_made_up_devices(tmp_path):
    """Release 0.8: a small simulated network, so the address page and incidents mean something
    in a replay. Which device sends a row is chosen at random, never from its label."""
    rows = 400
    frame = pd.DataFrame({"value": range(rows), "label": ["Attack", "Normal"] * (rows // 2)})
    flipped = frame.assign(label=["Normal", "Attack"] * (rows // 2))
    sources = []
    for data in (frame, flipped):
        path = tmp_path / f"replay_{len(sources)}.csv"
        data.to_csv(path, index=False)
        replay = CsvReplaySource(str(path))
        replay._rng.seed(8)
        replay.prepare()
        events = [replay.next_event() for _ in range(rows)]
        assert {event["destination_ip"] for event in events} == {REPLAY_PC}
        assert {event["source_port"] for event in events} == {0}
        sources.append([event["source_ip"] for event in events])
    assert set(sources[0]) == set(REPLAY_DEVICES)  # all twelve take part
    assert sources[0] == sources[1]  # the same draw whatever the labels say


@pytest.mark.parametrize(
    "labels",
    [[0, 1], [0.0, 1.0], [" normal ", " attack "], ["BENIGN", "malicious"]],
)
def test_csv_source_normalizes_supported_labels(tmp_path, labels):
    csv_path = tmp_path / "labels.csv"
    pd.DataFrame({"value": [10, 20], "label": labels}).to_csv(csv_path, index=False)
    source = CsvReplaySource(csv_path)

    source.prepare()

    assert [source.next_event()["actual"] for _ in labels] == ["Normal", "Attack"]


@pytest.mark.parametrize("label", ["Normal", "Attack", 0, 1])
def test_csv_source_can_replay_a_single_known_class(tmp_path, label):
    csv_path = tmp_path / "single_class.csv"
    pd.DataFrame({"value": [10], "label": [label]}).to_csv(csv_path, index=False)
    source = CsvReplaySource(csv_path)
    source.prepare()
    assert source.next_event()["actual"] == ("Normal" if label in {"Normal", 0} else "Attack")


@pytest.mark.parametrize("labels", [["safe", "danger"], ["Normal", None]])
def test_csv_source_rejects_unusable_ground_truth(tmp_path, labels):
    csv_path = tmp_path / "ambiguous.csv"
    pd.DataFrame({"value": [10, 20], "label": labels}).to_csv(csv_path, index=False)
    with pytest.raises(TrafficSourceError, match="label|Normal"):
        CsvReplaySource(csv_path).prepare()


def test_live_capture_availability_reports_a_reason_when_unavailable():
    available, reason = live_capture_available()
    assert isinstance(available, bool)
    if not available:
        assert reason


def test_windows_without_pcap_provider_disables_live_capture(monkeypatch):
    from scapy.config import conf

    monkeypatch.setattr(traffic_sources.os, "name", "nt")
    monkeypatch.setattr(conf, "use_pcap", False)

    available, reason = live_capture_available()

    assert available is False
    assert reason is not None and "Npcap" in reason


def wait_for(condition, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.05)
    return False


@pytest.fixture()
def deployed_stack(monkeypatch, trained_bundle):
    from services import database_service as db
    from services.deployment_service import deploy_model

    with db.get_connection() as connection:
        row = connection.execute(
            "SELECT model_id FROM detection_model WHERE run_id = ? AND model_name = ?",
            (trained_bundle["run_id"], "Stacking Ensemble"),
        ).fetchone()
    deploy_model(row["model_id"], 1)
    monkeypatch.setitem(monitor.SPEED_CHOICES, "fast", 0.001)
    return trained_bundle


def test_monitor_replays_a_pcap_end_to_end(monkeypatch, tmp_path, deployed_stack):
    write_sample_pcap(tmp_path / "office.pcap", sessions=3)
    # live_monitor_service now resolves the capture folder from configuration at
    # use time, so there is no module-level CAPTURE_FOLDER left to patch.
    monkeypatch.setenv("ALGOGUARD_CAPTURE_FOLDER", str(tmp_path))
    config.reset_config_cache()

    monitor.start_session(
        1, source_type="pcap", capture_file="office.pcap", speed="fast", persist="none"
    )
    assert wait_for(lambda: monitor.get_status()["session"]["state"] == "completed")

    status = monitor.get_status()
    session = status["session"]
    assert session["source_type"] == "pcap"
    assert session["row_total"] == 4
    assert session["totals"]["flows"] == 4
    assert session["totals"]["labelled"] == 0
    assert session["totals"]["mismatches"] == 0

    events = status["events"]
    assert all(event["actual"] is None for event in events)
    assert all(event["match"] is None for event in events)
    assert any(event["destination_port"] == 80 for event in events)
    assert all(event["prediction"] in {"Normal", "Attack"} for event in events)


def test_monitor_flags_a_replayed_port_scan_in_local_mode(monkeypatch, tmp_path, deployed_stack):
    """Release 0.9 (DEF-52): local mode runs the same port-scan check as the cloud monitor."""
    from services import database_service as db
    from tests.test_release_0_9 import PC, PHONE, write_scan_pcap

    write_scan_pcap(tmp_path / "scan.pcap")
    monkeypatch.setenv("ALGOGUARD_CAPTURE_FOLDER", str(tmp_path))
    config.reset_config_cache()
    monitor.start_session(1, source_type="pcap", capture_file="scan.pcap", speed="fast",
                          persist="all")
    # It stores every flow, so it waits as the other storing replays do (DEF-55).
    assert wait_for(lambda: monitor.get_status()["session"]["state"] in {"completed", "error"},
                    timeout=30.0)
    session = monitor.get_status()["session"]
    assert session["state"] == "completed", session["error_message"]

    events = [event for event in monitor.get_status()["events"] if event["source_ip"] == PHONE]
    assert [event["found_by"] for event in events] == [None] * 19 + ["port_scan"] * 11
    assert all(event["prediction"] == "Attack" and event["alert_id"] for event in events[19:])
    with db.get_connection() as connection:
        alerts = [connection.execute(
            "SELECT severity_level, description FROM alert WHERE alert_id = ?",
            (event["alert_id"],)).fetchone() for event in events[19:]]
        predictions = [connection.execute(
            "SELECT predicted_label, confidence_score, attack_probability FROM prediction "
            "WHERE prediction_id = ?", (event["prediction_id"],)).fetchone()
            for event in events[19:]]
    assert {row["severity_level"] for row in alerts} == {"Medium"}
    assert alerts[0]["description"] == (
        f"Port scan: {PHONE} tried 20 ports of {PC} within 60 s (AlgoGuard's port-scan check).")
    assert all(row["predicted_label"] == "Attack" and row["confidence_score"] == 100.0
               for row in predictions)
    # The model's own probability is stored as it gave it.
    assert [row["attack_probability"] for row in predictions] == [
        event["attack_probability"] for event in events[19:]]


def test_monitor_marks_home_network_chatter_in_local_mode(monkeypatch, tmp_path, deployed_stack):
    """Release 0.10: local mode runs the same chatter rule as the cloud monitor."""
    import ipaddress

    from services import database_service as db
    from services.alert_policy import severity_for_confidence
    from services.home_chatter import chatter_description
    from tests.test_release_0_10 import (
        ATTACK_CONFIDENCE,
        FLOWS,
        SUBNET_BROADCAST,
        write_chatter_pcap,
    )

    def every_flow_an_attack(pipeline, rows, columns):
        return [(1, ATTACK_CONFIDENCE, ATTACK_CONFIDENCE)] * len(rows), 1.0

    monkeypatch.setattr(monitor, "score_rows", every_flow_an_attack)
    monkeypatch.setattr(monitor, "this_pc_networks",
                        lambda: frozenset({ipaddress.ip_network("192.168.1.0/24")}))
    monkeypatch.setattr(monitor, "broadcast_addresses", lambda: frozenset({SUBNET_BROADCAST}))
    write_chatter_pcap(tmp_path / "home.pcap")
    monkeypatch.setenv("ALGOGUARD_CAPTURE_FOLDER", str(tmp_path))
    config.reset_config_cache()
    monitor.start_session(1, source_type="pcap", capture_file="home.pcap", speed="fast",
                          persist="all")
    assert wait_for(lambda: monitor.get_status()["session"]["state"] in {"completed", "error"},
                    timeout=30.0)
    session = monitor.get_status()["session"]
    assert session["state"] == "completed", session["error_message"]

    events = {(event["source_ip"], event["destination_ip"]): event
              for event in monitor.get_status()["events"]}
    assert set(events) == set(FLOWS)
    with db.get_connection() as connection:
        for (source, destination), (port, reason) in FLOWS.items():
            event = events[(source, destination)]
            assert event["chatter"] == reason and event["prediction"] == "Attack"
            alert = connection.execute(
                "SELECT severity_level, description FROM alert WHERE alert_id = ?",
                (event["alert_id"],)).fetchone()
            if reason:
                assert alert["severity_level"] == "Low"
                assert alert["description"] == chatter_description(source, destination, port,
                                                                   reason)
            else:
                assert alert["severity_level"] == severity_for_confidence(
                    ATTACK_CONFIDENCE * 100)
                assert alert["description"] == (
                    "Attack detected by Stacking Ensemble during live monitoring.")


@pytest.mark.parametrize("source_type", ["pcap", "live"])
def test_packet_monitor_rejects_incompatible_model_before_capture(
    monkeypatch, deployed_stack, source_type
):
    artifact, deployment = load_active_artifact()
    artifact["feature_columns"] = [*artifact["feature_columns"], "custom_feature"]
    artifact["feature_defaults"]["custom_feature"] = 42
    monkeypatch.setattr(monitor, "load_active_artifact", lambda: (artifact, deployment))
    source = (
        PcapReplaySource("unused.pcap")
        if source_type == "pcap"
        else traffic_sources.LiveCaptureSource(None)
    )
    prepare = Mock()
    close = Mock()
    monkeypatch.setattr(source, "prepare", prepare)
    monkeypatch.setattr(source, "close", close)
    monkeypatch.setattr(monitor, "_make_source", lambda *args, **kwargs: source)
    session = monitor._new_session(
        source_type, None, None, "fast", "sequential", "none", 1
    )

    monitor._worker(session, threading.Event(), threading.Event())

    assert session["state"] == "error"
    assert "unavailable from packet capture: custom_feature" in session["error_message"]
    assert session["totals"]["flows"] == 0
    prepare.assert_not_called()
    close.assert_called_once()


def test_live_capture_starts_only_when_the_monitor_is_ready(monkeypatch, deployed_stack):
    """DEF-17: packets captured during start-up would wait in the queue for late verdicts."""
    artifact, _ = load_active_artifact()
    order = []
    source = Mock(columns=artifact["feature_columns"], row_total=None, paced=False)
    source.prepare.side_effect = lambda: order.append("start capture")
    source.stats.return_value = {"packets": 0, "dropped": 0, "flows": 0}
    source.next_event.side_effect = StopIteration
    monkeypatch.setattr(monitor, "_make_source", lambda *args, **kwargs: source)
    monkeypatch.setattr(monitor, "score_rows",
                        lambda *args: order.append("warm up") or ([], 0.0))
    scorer = Mock(fallback_reason=None)
    scorer.score.return_value = ([], 0.0)
    monkeypatch.setattr(monitor, "LiveScorer",
                        lambda *args: order.append("inference process") or scorer)
    monkeypatch.setattr(monitor, "insert_capture_session",
                        lambda *args: order.append("capture record") or 7)
    monkeypatch.setattr(monitor, "finalize_capture_session", lambda *args: None)
    session = monitor._new_session("live", "test interface", None, "fast", "sequential",
                                   "none", 1)

    monitor._worker(session, threading.Event(), threading.Event())

    assert order == ["warm up", "inference process", "capture record", "start capture"]
    assert session["state"] == "completed"
    scorer.close.assert_called_once()


def test_packet_fixtures_do_not_resolve_network_addresses(monkeypatch, tmp_path):
    def reject_lookup(*args, **kwargs):
        raise AssertionError("Packet fixtures must not look up real network addresses")

    monkeypatch.setattr(scapy_all.conf.neighbor, "resolve", reject_lookup)
    write_sample_pcap(tmp_path / "offline.pcap", sessions=1)


@pytest.mark.parametrize(
    "failure_stage", ["capture_record", "start_log", "store_flow", "finish_log"]
)
def test_capture_is_closed_even_when_database_and_error_logging_fail(
    monkeypatch, deployed_stack, failure_stage
):
    artifact, _ = load_active_artifact()
    source = Mock(columns=artifact["feature_columns"], row_total=None, paced=False)
    source.stats.return_value = {"packets": 2, "dropped": 0, "flows": 1}
    source.next_event.side_effect = [
        {
            "record": dict(artifact["feature_defaults"]), "actual": None,
            "source_ip": "192.0.2.1", "destination_ip": "198.51.100.1",
            "source_port": 12345, "destination_port": 80, "protocol": "tcp",
            "flow_last_ts": None,
        },
        StopIteration,
    ]
    monkeypatch.setattr(monitor, "_make_source", lambda *args, **kwargs: source)

    def database_failure(*args, **kwargs):
        raise sqlite3.DatabaseError("simulated database failure")

    def log_event(admin, module, action, *args, **kwargs):
        if action == "monitor_failed" or (
            failure_stage == "start_log" and action == "monitor_started"
        ) or (failure_stage == "finish_log" and action == "monitor_completed"):
            database_failure()

    monkeypatch.setattr(monitor, "log_system_event", log_event)
    monkeypatch.setattr(
        monitor, "insert_capture_session",
        database_failure if failure_stage == "capture_record" else lambda *args: 42,
    )
    monkeypatch.setattr(monitor, "store_classified_flow", database_failure)
    finalized = []

    def finalize(*args):
        source.close.assert_called_once()
        finalized.append(args)

    monkeypatch.setattr(monitor, "finalize_capture_session", finalize)
    session = monitor._new_session(
        "live", "test interface", None, "fast", "sequential",
        "all" if failure_stage == "store_flow" else "none", 1,
    )

    monitor._worker(session, threading.Event(), threading.Event())

    assert session["state"] == "error"
    assert "database failure" in session["error_message"]
    source.close.assert_called_once()
    assert finalized == ([] if failure_stage == "capture_record" else [(42, 2, 0, 1, "error")])


def test_monitor_rejects_bad_capture_selections(monkeypatch, tmp_path):
    monkeypatch.setenv("ALGOGUARD_CAPTURE_FOLDER", str(tmp_path))
    config.reset_config_cache()
    with pytest.raises(monitor.LiveMonitorError, match="captures folder"):
        monitor.start_session(1, source_type="pcap", capture_file="../evil.pcap")
    with pytest.raises(monitor.LiveMonitorError, match="recordings"):
        monitor.start_session(1, source_type="pcap", capture_file="notes.txt")
    with pytest.raises(monitor.LiveMonitorError, match="missing"):
        monitor.start_session(1, source_type="pcap", capture_file="ghost.pcap")
    with pytest.raises(monitor.LiveMonitorError, match="source type"):
        monitor.start_session(1, source_type="telepathy")


def test_capture_filter_excludes_the_application_port(monkeypatch):
    from services.traffic_source_service import algoguard_port, build_capture_filter

    monkeypatch.setenv("ALGOGUARD_PORT", "5000")
    assert algoguard_port() == 5000
    assert build_capture_filter({5000}) == "ip and (tcp or udp) and not port 5000"
    assert build_capture_filter({}) == "ip and (tcp or udp)"

    monkeypatch.setenv("ALGOGUARD_PORT", "not-a-port")
    assert algoguard_port() == 5000  # falls back instead of crashing capture


def test_live_source_defaults_to_excluding_algoguards_own_traffic(monkeypatch):
    from services.traffic_source_service import LiveCaptureSource

    monkeypatch.setenv("ALGOGUARD_PORT", "5077")
    source = LiveCaptureSource("lo")
    assert source.exclude_ports == {5077}
    assert "not port 5077" in source.bpf_filter


def test_own_traffic_is_dropped_even_when_the_bpf_filter_did_not_apply():
    """The Python-side guard is what protects unfiltered fallback captures."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether

    from services.traffic_source_service import LiveCaptureSource

    source = LiveCaptureSource("lo", exclude_ports={5000})

    own = Ether() / IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=44444, dport=5000, flags="S")
    other = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=44444, dport=80, flags="S")
    own.time = other.time = 1_700_000_000.0

    source._on_packet(own)
    assert source.next_event(timeout=0.1) is None
    assert source.packets_excluded == 1
    assert source.packets_captured == 0

    source._on_packet(other)
    source.next_event(timeout=0.1)
    assert source.packets_captured == 1
    assert source.stats()["excluded"] == 1


def test_live_source_backlog_reports_queued_packets_and_pending_flows():
    source = traffic_sources.LiveCaptureSource("test interface", exclude_ports={5000})
    assert source.backlog() is False

    for flags in ("S", "R"):
        packet = scapy_all.IP(src="192.0.2.1", dst="192.0.2.2") / scapy_all.TCP(
            sport=40000, dport=80, flags=flags)
        packet.time = 1000.0
        source._on_packet(packet)
    assert source.backlog() is True

    assert source.next_event(timeout=0) is None  # SYN: the flow is still open
    assert source.next_event(timeout=0) is None  # RST: held for packets still in flight
    event = source.next_event(timeout=0)  # the hold has passed
    assert event is not None and event["end_reason"] == "rst"
    assert source.backlog() is False


def test_replay_sources_report_a_backlog_until_exhausted(tmp_path, trained_bundle):
    csv_path = tmp_path / "sample.csv"
    trained_bundle["frame"].head(2).to_csv(csv_path, index=False)
    csv_source = CsvReplaySource(str(csv_path))
    csv_source.prepare()
    assert csv_source.backlog() is True
    csv_source.next_event()
    csv_source.next_event()
    assert csv_source.backlog() is False

    pcap_source = PcapReplaySource(str(write_sample_pcap(tmp_path / "s.pcap", sessions=1)))
    pcap_source.prepare()
    flows = 0
    while pcap_source.backlog():
        try:
            pcap_source.next_event(timeout=0)
        except StopIteration:
            break
        flows += 1
    assert flows == 2  # one HTTP session and one DNS exchange
    assert pcap_source.backlog() is False


def test_monitor_options_advertise_all_source_types():
    options = monitor.get_options()
    values = {item["value"] for item in options["sources"]}
    assert values == {"csv", "pcap", "live"}
    assert "live_capture" in options
    assert isinstance(options["captures"], list)


def test_live_source_reports_a_capture_process_that_stops_after_startup():
    source = traffic_sources.LiveCaptureSource("test interface")
    capture = Mock()
    capture.receive.side_effect = traffic_sources.CaptureWorkerError("capture device disconnected")
    source._capture = capture
    source._track()

    with pytest.raises(TrafficSourceError, match="capture.*stopped.*disconnected"):
        source.next_event(timeout=0)


@pytest.mark.parametrize("ignored_type", ["own_traffic", "non_ip"])
def test_ignored_packets_still_expire_idle_flows(monkeypatch, ignored_type):
    source = traffic_sources.LiveCaptureSource("test interface", exclude_ports={5000})
    packet = scapy_all.IP(src="192.0.2.1", dst="192.0.2.2") / scapy_all.UDP(sport=40000, dport=53)
    packet.time = 1000.0
    monkeypatch.setattr(traffic_sources.time, "time", lambda: 1000.0)
    source._on_packet(packet)
    assert source.next_event(timeout=0) is None

    ignored = (
        scapy_all.IP(src="192.0.2.1", dst="192.0.2.2") / scapy_all.TCP(dport=5000)
        if ignored_type == "own_traffic" else scapy_all.ARP()
    )
    ignored.time = 1020.0
    source._on_packet(ignored)
    # Keep the queue nonempty: capture may constantly receive excluded traffic.
    source._on_packet(ignored)
    event = source.next_event(timeout=0)
    if event is None:
        event = source.next_event(timeout=0)

    assert event is not None
    assert event["end_reason"] == "idle_timeout"
    assert event["destination_port"] == 53
    assert source.packets_captured == 1


class FakeCapture:
    """Stands in for the capture process: hands the tracking thread the frames a test queues."""

    def __init__(self):
        self.frames = queue.Queue()

    def send(self, *infos):
        self.frames.put(("packets", list(infos), None, 0))

    def receive(self):
        frame = self.frames.get(timeout=10)
        if isinstance(frame, Exception):
            raise frame
        return frame

    def close(self, wait=True):
        self.frames.put(traffic_sources.CaptureWorkerError("closed"))


def start_tracking(source):
    """What prepare() does once the capture process runs, without a capture device."""
    capture = FakeCapture()
    source._capture = capture
    source._worker = threading.Thread(target=source._track, daemon=True)
    source._worker.start()
    return capture


def tcp_info(ts, flags):
    return PacketInfo(ts=ts, src_ip="192.0.2.1", dst_ip="192.0.2.2", src_port=40001, dst_port=80,
                      proto="tcp", length=40, ttl=64, tcp_flags=flags)


def test_live_flows_finish_while_the_monitor_is_busy_classifying():
    """DEF-17: a dedicated thread turns captured packets into flows; next_event is not needed."""
    source = traffic_sources.LiveCaptureSource("test interface", exclude_ports={5000})
    capture = start_tracking(source)
    try:
        capture.send(tcp_info(1000.0, "S"), tcp_info(1000.0, "R"))
        deadline = time.time() + 5
        while not source.backlog() and time.time() < deadline:
            time.sleep(0.01)
        assert source.backlog() is True  # finished before the monitor asked for it
        event = source.next_event(timeout=0)
        assert event is not None and event["end_reason"] == "rst"
        assert source.packets_captured == 2
        assert source.backlog() is False
    finally:
        source.close()
    worker = source._worker
    assert worker is not None
    worker.join(timeout=5)
    assert not worker.is_alive()


def test_a_failing_flow_tracker_thread_is_reported(monkeypatch):
    source = traffic_sources.LiveCaptureSource("test interface", exclude_ports={5000})
    monkeypatch.setattr(source._tracker, "add_packet", Mock(side_effect=RuntimeError("bad packet")))
    capture = start_tracking(source)
    try:
        capture.send(tcp_info(1000.0, "S"))
        worker = source._worker
        assert worker is not None
        worker.join(timeout=5)
        with pytest.raises(TrafficSourceError, match="Flow tracking stopped"):
            source.next_event(timeout=0)
    finally:
        source.close()


# --- DEF-28: "Default interface" follows the route to the internet -------------------------


def _fake_route(monkeypatch, device, interfaces):
    """Replace scapy's route to the internet and its interface table."""
    from types import SimpleNamespace

    from scapy.config import conf

    table = {name: SimpleNamespace(name=name, description=description, ip=ip)
             for name, description, ip in interfaces}
    monkeypatch.setattr(conf.route, "route",
                        lambda *args, **kwargs: (device, "192.0.2.5", "192.0.2.1"))
    monkeypatch.setattr(conf.ifaces, "dev_from_networkname", lambda name: table[name])
    monkeypatch.setattr(conf.ifaces, "values", lambda: list(table.values()))


def test_default_capture_interface_follows_the_route_to_the_internet(monkeypatch):
    _fake_route(monkeypatch, "Wi-Fi", [("VPN", "A VPN adapter", "198.51.100.7"),
                                         ("Wi-Fi", "Wireless adapter", "192.0.2.5")])
    assert traffic_sources.default_capture_interface() == "Wi-Fi"


def test_default_capture_interface_is_none_when_it_cannot_be_resolved(monkeypatch):
    from scapy.config import conf

    def broken(*args, **kwargs):
        raise OSError("no route table")

    monkeypatch.setattr(conf.route, "route", broken)
    assert traffic_sources.default_capture_interface() is None


def test_default_capture_interface_ignores_the_loopback_adapter(monkeypatch):
    _fake_route(monkeypatch, "Loopback", [("Loopback", "Software Loopback", "127.0.0.1")])
    assert traffic_sources.default_capture_interface() is None


def test_live_capture_without_a_choice_uses_the_default_adapter(monkeypatch):
    monkeypatch.setattr(traffic_sources, "default_capture_interface", lambda: "Wi-Fi")
    assert traffic_sources.LiveCaptureSource("")._interface == "Wi-Fi"
    assert traffic_sources.LiveCaptureSource(None)._interface == "Wi-Fi"
    assert traffic_sources.LiveCaptureSource("Ethernet")._interface == "Ethernet"


def test_live_capture_keeps_no_interface_when_the_default_is_unknown(monkeypatch):
    monkeypatch.setattr(traffic_sources, "default_capture_interface", lambda: None)
    assert traffic_sources.LiveCaptureSource("")._interface is None


def test_the_interface_list_puts_the_default_adapter_first(monkeypatch):
    _fake_route(monkeypatch, "Wi-Fi", [("VPN", "A VPN adapter", "198.51.100.7"),
                                         ("Wi-Fi", "Wireless adapter", "192.0.2.5")])
    monkeypatch.setattr(traffic_sources, "live_capture_available", lambda: (True, None))
    values = [item["value"] for item in traffic_sources.list_capture_interfaces()]
    assert values == ["Wi-Fi", "VPN"]


def test_default_capture_interface_loads_the_route_table_itself():
    """The web process never imports scapy.all, so conf.route starts out empty (DEF-28)."""
    import subprocess
    import sys

    script = ("from scapy.config import conf\n"
              "assert conf.route is None\n"
              "from services.traffic_source_service import default_capture_interface\n"
              "default_capture_interface()\n"
              "print(conf.route is not None)\n")
    result = subprocess.run([sys.executable, "-c", script], cwd=Path(__file__).parents[1],
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr[-2000:]
    assert result.stdout.strip().splitlines()[-1] == "True"


def test_options_name_the_default_adapter(monkeypatch):
    monkeypatch.setattr(monitor, "live_capture_available", lambda: (True, None))
    monkeypatch.setattr(monitor, "list_capture_interfaces", lambda: [
        {"value": "Wi-Fi", "label": "Wireless adapter"},
        {"value": "VPN", "label": "A VPN adapter"}])
    monkeypatch.setattr(monitor, "default_capture_interface", lambda: "Wi-Fi")
    assert monitor.get_options()["default_interface"] == "Wireless adapter"
    monkeypatch.setattr(monitor, "default_capture_interface", lambda: None)
    assert monitor.get_options()["default_interface"] is None
