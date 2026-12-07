"""AlgoGuard's port-scan check (release 0.9, DEF-52; spec 2026-12-06 part 1)."""

import csv
import os
from pathlib import Path

import pytest

from services.attack_types import TYPE_POLICY, TYPE_SCORES
from services.scan_detector import (
    PORT_THRESHOLD,
    SCAN_POLICY,
    WINDOW_SECONDS,
    PortScanDetector,
    ScanHit,
    mark_scan,
    scan_description,
)

PHONE, PC = "192.168.1.206", "192.168.1.217"
START = 1_765_029_705.0  # 6 Dec 2026, 14:01:45 UTC: the cycle 5 phone scan (session 101)
DATA = Path(__file__).parent / "data"
RECORDINGS = Path(os.environ.get(
    "SCAN_CHECK_RECORDINGS",
    Path(__file__).resolve().parents[1] / "research" / "dataset" / "processed"))


def probe(detector, port, at, proto="tcp", src=PHONE, dst=PC):
    return detector.observe(src, dst, proto, port, at)


def test_the_twentieth_distinct_port_within_a_minute_is_a_scan():
    assert (PORT_THRESHOLD, WINDOW_SECONDS) == (20, 60.0)
    detector = PortScanDetector()
    hits = [probe(detector, 1000 + n, 0.1 * n) for n in range(PORT_THRESHOLD)]
    assert hits[:-1] == [None] * (PORT_THRESHOLD - 1)
    assert hits[-1] == ScanHit(PHONE, PC, PORT_THRESHOLD)
    # Every later flow of the pair is part of the scan while the count stays at 20 or more,
    # a port already tried included.
    assert probe(detector, 5000, 2.5) == ScanHit(PHONE, PC, PORT_THRESHOLD + 1)
    assert probe(detector, 1000, 3.0) == ScanHit(PHONE, PC, PORT_THRESHOLD + 1)


def test_repeated_ports_do_not_count_twice():
    detector = PortScanDetector()
    assert all(probe(detector, 443, n) is None for n in range(100))


def test_ports_older_than_the_window_are_forgotten():
    detector = PortScanDetector()
    for n in range(PORT_THRESHOLD - 1):
        probe(detector, 1000 + n, 0.0)
    assert probe(detector, 2000, 60.5) is None  # the first 19 are 60.5 s old: gone
    detector = PortScanDetector()
    for n in range(PORT_THRESHOLD - 1):
        probe(detector, 1000 + n, 0.0)
    assert probe(detector, 2000, 60.0) == ScanHit(PHONE, PC, PORT_THRESHOLD)  # exactly 60 s


def test_a_late_flow_does_not_forget_newer_ports():
    """Flows finish out of order (a long one ends after short later ones): an older time
    never removes ports seen later, and never makes a port look older than it is."""
    detector = PortScanDetector()
    for n in range(PORT_THRESHOLD - 1):
        probe(detector, 1000 + n, 100.0)
    assert probe(detector, 1000, 10.0) is None
    assert probe(detector, 2000, 159.0) == ScanHit(PHONE, PC, PORT_THRESHOLD)


def test_tcp_and_udp_ports_count_separately():
    detector = PortScanDetector()
    for n in range(PORT_THRESHOLD // 2 - 1):
        assert probe(detector, 1000 + n, n, "tcp") is None
        assert probe(detector, 1000 + n, n, "udp") is None
    assert probe(detector, 1009, 9, "TCP") is None  # 19 pairs; names in any case
    assert probe(detector, 1009, 9, "udp") == ScanHit(PHONE, PC, PORT_THRESHOLD)


def test_pairs_are_separate():
    detector = PortScanDetector()
    for n in range(PORT_THRESHOLD - 1):
        probe(detector, 1000 + n, 0.0)
    assert probe(detector, 3000, 0.0, dst="192.168.1.1") is None
    assert probe(detector, 3000, 0.0, src="192.168.1.50") is None


@pytest.mark.parametrize("change", [
    {"dst": "224.0.0.251", "proto": "udp"},         # mDNS group
    {"dst": "239.255.255.250", "proto": "udp"},     # SSDP group
    {"dst": "ff02::fb", "proto": "udp"},            # IPv6 mDNS group
    {"dst": "255.255.255.255", "proto": "udp"},     # everyone
    {"dst": "192.168.1.255", "proto": "udp"},       # this network's broadcast address
    {"proto": "icmp"},
    {"proto": None},
    {"src": PC},                                    # a source talking to itself
    {"src": "not-an-address"},
    {"dst": None},
])
def test_group_addresses_broadcasts_and_odd_flows_are_ignored(change):
    detector = PortScanDetector(broadcasts=frozenset({"192.168.1.255"}))
    for n in range(50):
        values = {"src": PHONE, "dst": PC, "proto": "tcp", "port": 1000 + n, "at": float(n)}
        values.update(change)
        assert probe(detector, values["port"], values["at"], values["proto"], values["src"],
                     values["dst"]) is None


@pytest.mark.parametrize("port", [None, 0, -1, 65536, "443", 443.0, True])
def test_flows_without_a_real_port_are_ignored(port):
    detector = PortScanDetector()
    for n in range(PORT_THRESHOLD - 1):
        probe(detector, 1000 + n, 0.0)
    assert probe(detector, port, 0.0) is None


def test_flows_without_a_time_are_ignored():
    detector = PortScanDetector()
    for n in range(50):
        assert probe(detector, 1000 + n, None) is None


def test_the_least_recently_seen_pair_is_dropped_at_the_cap():
    detector = PortScanDetector(max_pairs=2)
    for n in range(PORT_THRESHOLD - 1):
        probe(detector, 1000 + n, 0.0)
    probe(detector, 1, 0.0, src="10.0.0.2")
    probe(detector, 1, 0.0, src="10.0.0.3")   # a third pair: the phone's goes
    assert probe(detector, 3000, 0.0) is None
    assert detector.tracked_pairs == 2


def test_quiet_pairs_are_dropped_after_the_window():
    detector = PortScanDetector()
    for n in range(10):
        probe(detector, 1, 0.0, src=f"10.0.0.{n + 2}")
    probe(detector, 1, 61.0, src="10.0.0.200")
    assert detector.tracked_pairs == 1


def test_the_cycle_5_phone_scan_is_caught_at_its_twentieth_port():
    """The 235 probes Fing sent PC A in session 101 (TC5-03), as stored by the hosted pilot:
    the model flagged 5 of them, never as Reconnaissance (DEF-52)."""
    with open(DATA / "phone_scan_session101.csv", newline="", encoding="utf-8") as handle:
        probes = list(csv.DictReader(handle))
    assert len(probes) == 235
    detector = PortScanDetector()
    hits = [detector.observe(PHONE, PC, row["protocol"], int(row["port"]),
                             START + float(row["at"])) for row in probes]
    assert hits[:PORT_THRESHOLD - 1] == [None] * (PORT_THRESHOLD - 1)
    assert hits[PORT_THRESHOLD - 1] == ScanHit(PHONE, PC, PORT_THRESHOLD)
    assert probes[PORT_THRESHOLD - 1]["at"] == "18"  # 18 s after the first probe
    assert all(hit is not None for hit in hits[PORT_THRESHOLD - 1:])
    assert hits[-1] == ScanHit(PHONE, PC, 235)


# Measured on 6 Dec 2026: no pair in these went above 3 distinct ports in a minute.
RECORDED = ("def19/browser.pcap", "def19/final_browser.pcap", "def19/train_browser.pcap",
            "def19/final_unseen.pcap", "def19/generator.pcap", "def19/train_generator.pcap",
            "run13/fresh_unseen.pcap", "run13/fresh_generator.pcap")


@pytest.mark.parametrize("name", RECORDED)
def test_pc_a_recorded_traffic_gives_no_hit(name):
    """PC A's own recorded browsing and generated traffic (DEF-19 and run 13; not in the
    repository: set SCAN_CHECK_RECORDINGS, else skipped) through the flow tracker and the
    check."""
    path = RECORDINGS / name
    if not path.is_file():
        pytest.skip(f"{name} is not on this computer")
    pytest.importorskip("scapy.all")
    from services.traffic_source_service import PcapReplaySource

    source = PcapReplaySource(str(path))
    source.prepare()
    detector, flows, hits = PortScanDetector(), 0, []
    try:
        while True:
            try:
                event = source.next_event()
            except StopIteration:
                break
            if event is None:
                continue
            flows += 1
            hit = detector.observe(event["source_ip"], event["destination_ip"],
                                   event["protocol"], event["destination_port"],
                                   event["flow_last_ts"])
            if hit is not None:
                hits.append(hit)
    finally:
        source.close()
    assert flows > 100
    assert hits == []


MODEL_NORMAL = {"prediction": "Normal", "confidence": 97.0, "latency_ms": 2.0,
                "attack_probability": 0.05, "attack_score_band": "Low",
                "score_band_policy": "attack-score-bands-v1"}
MODEL_ATTACK = {"prediction": "Attack", "confidence": 88.0, "latency_ms": 2.0,
                "attack_probability": 0.88, "attack_score_band": "High",
                "score_band_policy": "attack-score-bands-v1",
                "attack_type": "Exploits", "attack_type_guess_1": "Exploits",
                "attack_type_p1": 0.64, "attack_type_guess_2": "DoS", "attack_type_p2": 0.19,
                "attack_type_policy": TYPE_POLICY,
                TYPE_SCORES: [["Exploits", 0.64], ["DoS", 0.19], ["Generic", 0.1]]}


def test_the_alert_says_what_the_check_saw():
    assert scan_description(ScanHit(PHONE, PC, 25)) == (
        "Port scan: 192.168.1.206 tried 25 ports of 192.168.1.217 within 60 s "
        "(AlgoGuard's port-scan check).")


def test_a_hit_on_a_normal_flow_gets_no_invented_estimates():
    marked = mark_scan(MODEL_NORMAL, ScanHit(PHONE, PC, 25))
    assert marked["prediction"] == "Attack" and marked["confidence"] == 100.0
    assert marked["latency_ms"] == 2.0
    # The model's own score stays as it was: the record shows what the model said.
    assert (marked["attack_probability"], marked["attack_score_band"],
            marked["score_band_policy"]) == (0.05, "Low", "attack-score-bands-v1")
    assert marked["attack_type"] == "Reconnaissance"
    assert marked["attack_type_policy"] == SCAN_POLICY == "port-scan-v1"
    for key in ("attack_type_guess_1", "attack_type_p1", "attack_type_guess_2",
                "attack_type_p2", "model_attack_type", TYPE_SCORES):
        assert marked[key] is None
    assert marked["alert_severity"] == "Medium"
    assert marked["alert_description"] == scan_description(ScanHit(PHONE, PC, 25))
    assert marked["found_by"] == "port_scan"
    assert marked["scan_ports"] == 25
    assert MODEL_NORMAL["prediction"] == "Normal" and "found_by" not in MODEL_NORMAL


def test_a_hit_on_a_model_attack_keeps_the_type_models_estimates():
    marked = mark_scan(MODEL_ATTACK, ScanHit(PHONE, PC, 21))
    assert marked["prediction"] == "Attack" and marked["confidence"] == 100.0
    assert marked["attack_probability"] == 0.88
    assert marked["attack_type"] == "Reconnaissance"
    assert marked["attack_type_policy"] == SCAN_POLICY
    assert (marked["attack_type_guess_1"], marked["attack_type_p1"]) == ("Exploits", 0.64)
    assert (marked["attack_type_guess_2"], marked["attack_type_p2"]) == ("DoS", 0.19)
    assert marked["model_attack_type"] == "Exploits"
    assert marked[TYPE_SCORES] == MODEL_ATTACK[TYPE_SCORES]
    assert MODEL_ATTACK["attack_type"] == "Exploits"


def test_a_model_attack_without_types_gets_none_invented():
    plain = {key: value for key, value in MODEL_ATTACK.items()
             if not key.startswith("attack_type")}
    marked = mark_scan(plain, ScanHit(PHONE, PC, 21))
    assert marked["attack_type"] == "Reconnaissance"
    assert marked["attack_type_guess_1"] is None and marked["model_attack_type"] is None
