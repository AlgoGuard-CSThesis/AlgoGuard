"""Home-network chatter (release 0.10, spec 2026-12-07): the rule and how it marks an alert."""

import ipaddress

import pytest

from services.home_chatter import (
    BROADCAST,
    CHATTER_PREFIX,
    CHATTER_SEVERITY,
    GROUP,
    LOCAL_DNS,
    chatter_description,
    chatter_reason,
    is_chatter_alert,
    mark_chatter,
)

NETWORKS = frozenset({ipaddress.ip_network("192.168.1.0/24")})
BROADCASTS = frozenset({"192.168.1.255"})


def reason(source, destination, protocol="udp", port=None):
    return chatter_reason(source, destination, protocol, port, networks=NETWORKS,
                          broadcasts=BROADCASTS)


@pytest.mark.parametrize(("source", "destination", "protocol", "port", "expected"), [
    ("192.168.1.201", "224.0.0.251", "udp", 5353, GROUP),        # mDNS
    ("192.168.1.217", "239.255.255.250", "udp", 1900, GROUP),    # SSDP
    ("192.168.1.30", "224.0.0.252", "udp", 5355, GROUP),         # LLMNR
    ("192.168.1.30", "224.0.0.22", "igmp", None, GROUP),         # IGMP, no port
    ("fe80::1", "ff02::fb", "udp", 5353, GROUP),                 # mDNS over IPv6
    ("fe80::1", "ff02::1", "icmp", None, GROUP),                 # IPv6 neighbour discovery
    ("192.168.1.200", "255.255.255.255", "udp", 10008, BROADCAST),
    ("192.168.1.200", "192.168.1.255", "udp", 10008, BROADCAST),
    ("192.168.1.217", "192.168.1.1", "udp", 53, LOCAL_DNS),      # DNS to the router
    ("192.168.1.217", "192.168.1.1", "tcp", 53, LOCAL_DNS),      # DNS over TCP too
    ("192.168.1.217", "192.168.1.1", "TCP", 53, LOCAL_DNS),      # any case
])
def test_chatter_is_named_by_its_reason(source, destination, protocol, port, expected):
    assert reason(source, destination, protocol, port) == expected


@pytest.mark.parametrize(("source", "destination", "protocol", "port"), [
    ("192.168.1.217", "142.250.66.78", "tcp", 443),    # a website
    ("192.168.1.217", "8.8.8.8", "udp", 53),           # DNS to the internet
    ("192.168.1.217", "10.0.0.1", "udp", 53),          # DNS to a private address on no own network
    ("192.168.1.217", "192.168.1.1", "udp", 5353),     # the router, not DNS
    ("192.168.1.217", "192.168.1.1", "icmp", 53),      # port 53 only for TCP and UDP
    ("192.168.1.217", "192.168.1.1", "udp", True),     # a flag is not a port
    ("192.168.1.217", "192.168.1.1", "udp", "53"),     # nor is text
    ("192.168.1.217", "192.168.2.255", "udp", 10008),  # another network's broadcast address
    ("192.168.1.206", "192.168.1.217", "tcp", 445),    # a device to this PC
    ("224.0.0.251", "224.0.0.251", "udp", 5353),       # a source equal to its destination
    ("manual", "224.0.0.251", "udp", 5353),            # not an address
    ("192.168.1.201", None, "udp", 5353),
    (None, None, None, None),
])
def test_other_flows_are_not_chatter(source, destination, protocol, port):
    assert reason(source, destination, protocol, port) is None


def test_without_own_networks_dns_is_not_chatter_but_group_addresses_still_are():
    assert chatter_reason("192.168.1.217", "192.168.1.1", "udp", 53) is None
    assert chatter_reason("192.168.1.201", "224.0.0.251", "udp", 5353) == GROUP
    assert chatter_reason("192.168.1.200", "255.255.255.255", "udp", 10008) == BROADCAST
    assert chatter_reason("192.168.1.200", "192.168.1.255", "udp", 10008) is None


def test_networks_and_broadcasts_may_be_given_as_text():
    assert chatter_reason("192.168.1.217", "192.168.1.1", "udp", 53,
                          networks=["192.168.1.0/24"]) == LOCAL_DNS
    assert chatter_reason("192.168.1.200", "192.168.1.255", "udp", 1,
                          broadcasts=["192.168.1.255"]) == BROADCAST


def test_the_description_names_the_flow_and_the_reason():
    assert chatter_description("192.168.1.201", "224.0.0.251", 5353, GROUP) == (
        "Home network chatter: 192.168.1.201 to 224.0.0.251:5353, a group address "
        "(AlgoGuard's chatter rule).")
    assert chatter_description("192.168.1.30", "224.0.0.22", None, GROUP) == (
        "Home network chatter: 192.168.1.30 to 224.0.0.22, a group address "
        "(AlgoGuard's chatter rule).")
    assert chatter_description("192.168.1.217", "192.168.1.1", 53, LOCAL_DNS).startswith(
        CHATTER_PREFIX)


ATTACK = {
    "prediction": "Attack", "confidence": 97.5, "latency_ms": 3.0,
    "attack_probability": 0.975, "attack_score_band": "Very high",
    "score_band_policy": "attack-score-bands-v1",
    "attack_type": "Exploits", "attack_type_guess_1": "Exploits", "attack_type_p1": 0.6,
    "attack_type_guess_2": "DoS", "attack_type_p2": 0.2, "attack_type_policy": "attack-types-v1",
}


def test_a_flagged_chatter_flow_is_shown_at_low_with_everything_else_kept():
    marked = mark_chatter(ATTACK, GROUP, "192.168.1.201", "224.0.0.251", 5353)
    assert marked["alert_severity"] == CHATTER_SEVERITY == "Low"
    assert marked["alert_description"] == chatter_description(
        "192.168.1.201", "224.0.0.251", 5353, GROUP)
    assert marked["chatter"] == GROUP
    assert {key: marked[key] for key in ATTACK} == ATTACK
    assert "alert_severity" not in ATTACK  # the model's result is not changed in place


def test_a_normal_verdict_is_never_marked():
    normal = {**ATTACK, "prediction": "Normal"}
    assert mark_chatter(normal, GROUP, "192.168.1.201", "224.0.0.251", 5353) is normal


def test_a_port_scan_hit_is_never_marked():
    scan = {**ATTACK, "found_by": "port_scan", "alert_severity": "Medium",
            "alert_description": "Port scan: ..."}
    assert mark_chatter(scan, LOCAL_DNS, "192.168.1.217", "192.168.1.1", 53) is scan


def test_no_reason_marks_nothing():
    assert mark_chatter(ATTACK, None, "192.168.1.217", "142.250.66.78", 443) is ATTACK


@pytest.mark.parametrize(("severity", "description", "expected"), [
    ("Low", "Home network chatter: 192.168.1.201 to 224.0.0.251:5353, a group address "
            "(AlgoGuard's chatter rule).", True),
    ("High", "Home network chatter: 192.168.1.201 to 224.0.0.251:5353, ...", False),
    ("Low", "Attack detected by Stacking Ensemble during live monitoring.", False),
    ("Low", None, False),
    (None, None, False),
])
def test_a_chatter_alert_is_known_by_its_severity_and_description(severity, description,
                                                                   expected):
    assert is_chatter_alert(severity, description) is expected
