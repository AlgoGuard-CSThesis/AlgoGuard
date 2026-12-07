"""Which way a flow goes, seen from this PC (release 0.8, spec 2026-11-30 section 4.1)."""

import ipaddress
import socket
from types import SimpleNamespace

import pytest

from services import network_side
from services.network_side import (
    REPLAY_DEVICES,
    REPLAY_PC,
    broadcast_addresses,
    direction,
    is_made_up,
    place,
    remote_address,
    this_pc_addresses,
)

LOCAL = frozenset({"192.168.1.23", "192.168.1.255", "fe80::1", "127.0.0.1"})


@pytest.mark.parametrize(("source", "destination", "expected"), [
    ("192.168.1.23", "142.250.66.78", "outgoing"),       # this PC opened a website
    ("192.168.1.23", "192.168.1.1", "outgoing"),         # this PC asked the router
    ("203.0.113.9", "192.168.1.23", "incoming"),         # someone outside connected in
    ("192.168.1.40", "192.168.1.23", "incoming"),        # a device on the network connected in
    ("192.168.1.40", "192.168.1.255", "incoming"),       # the network's broadcast reaches this PC
    ("192.168.1.40", "255.255.255.255", "incoming"),     # the limited broadcast too
    ("192.168.1.40", "239.255.255.250", "incoming"),     # multicast (SSDP) too
    ("fe80::9", "fe80::1", "incoming"),                  # IPv6
    ("192.168.1.40", "192.168.1.50", "passing"),         # two other devices
    ("192.168.1.23", "192.168.1.23", "outgoing"),        # this PC to itself
])
def test_direction_is_seen_from_this_pc(source, destination, expected):
    assert direction(source, destination, LOCAL) == expected


@pytest.mark.parametrize(("source", "destination"), [
    (None, "192.168.1.23"), ("192.168.1.23", None), ("manual", "192.168.1.23"), ("", ""),
    ("not an address", "192.168.1.23"),
])
def test_a_flow_without_two_addresses_has_no_direction(source, destination):
    assert direction(source, destination, LOCAL) is None


def test_ipv6_scope_ids_and_spellings_are_compared_as_addresses():
    assert direction("FE80:0:0:0:0:0:0:1%12", "2001:4860:4860::8888", LOCAL) == "outgoing"


def test_the_remote_address_is_the_other_side():
    assert remote_address("incoming", "203.0.113.9", "192.168.1.23") == "203.0.113.9"
    assert remote_address("outgoing", "192.168.1.23", "8.8.8.8") == "8.8.8.8"
    assert remote_address("passing", "192.168.1.40", "192.168.1.50") is None
    assert remote_address(None, "192.168.1.40", "192.168.1.50") is None


@pytest.mark.parametrize(("address", "expected"), [
    ("8.8.8.8", "internet"), ("2001:4860:4860::8888", "internet"),
    ("203.0.113.5", "internet"),   # the replay's made-up outside devices (documentation range)
    ("198.51.100.7", "internet"), ("192.0.2.1", "internet"),
    ("192.168.1.1", "network"), ("10.0.0.8", "network"), ("172.16.4.4", "network"),
    ("169.254.10.10", "network"), ("127.0.0.1", "network"), ("fe80::1", "network"),
    ("fd00::5", "network"), ("224.0.0.251", "network"),
    (None, None), ("manual", None),
])
def test_place_says_whether_an_address_is_on_your_network_or_the_internet(address, expected):
    assert place(address) == expected


def test_made_up_addresses_are_the_documentation_ranges():
    assert is_made_up("203.0.113.42") and is_made_up("198.51.100.1") and is_made_up("192.0.2.9")
    assert is_made_up("2001:db8::1")
    assert not is_made_up("8.8.8.8") and not is_made_up("192.168.50.20") and not is_made_up(None)


def test_the_replay_network_is_a_simulated_pc_and_twelve_devices():
    assert REPLAY_PC == "192.168.50.10" and len(REPLAY_DEVICES) == 12
    assert len(set(REPLAY_DEVICES)) == 12 and REPLAY_PC not in REPLAY_DEVICES
    assert sum(place(device) == "network" for device in REPLAY_DEVICES) == 8
    assert all(is_made_up(device) for device in REPLAY_DEVICES if place(device) == "internet")
    assert all(direction(device, REPLAY_PC, frozenset({REPLAY_PC})) == "incoming"
               for device in REPLAY_DEVICES)


def _entry(family, address, broadcast=None):
    return SimpleNamespace(family=family, address=address, netmask=None, broadcast=broadcast,
                           ptp=None)


def test_this_pc_addresses_come_from_every_adapter_with_their_broadcasts():
    network_side.reset_cache()
    adapters = {
        "Wi-Fi": [_entry(socket.AF_INET, "192.168.1.23", "192.168.1.255"),
                  _entry(socket.AF_INET6, "fe80::1c2b:3a4d:5e6f:7081%12"),
                  _entry(-1, "AA-BB-CC-DD-EE-FF")],  # a hardware address is not an IP address
        "Loopback Pseudo-Interface 1": [_entry(socket.AF_INET, "127.0.0.1")],
    }
    found = this_pc_addresses(read=lambda: adapters)
    assert found == frozenset({"192.168.1.23", "192.168.1.255", "fe80::1c2b:3a4d:5e6f:7081",
                               "127.0.0.1"})


def test_this_pc_addresses_are_read_again_only_after_a_minute():
    network_side.reset_cache()
    clock = [100.0]
    reads = []

    def read():
        reads.append(clock[0])
        return {"Wi-Fi": [_entry(socket.AF_INET, f"192.168.1.{len(reads)}")]}

    assert this_pc_addresses(read=read, now=lambda: clock[0]) == frozenset({"192.168.1.1"})
    clock[0] += 59
    assert this_pc_addresses(read=read, now=lambda: clock[0]) == frozenset({"192.168.1.1"})
    clock[0] += 2
    assert this_pc_addresses(read=read, now=lambda: clock[0]) == frozenset({"192.168.1.2"})
    assert len(reads) == 2


def test_an_unreadable_adapter_list_leaves_this_pc_without_addresses():
    network_side.reset_cache()

    def broken():
        raise OSError("no adapters")

    assert this_pc_addresses(read=broken) == frozenset()
    assert broadcast_addresses(read=broken) == frozenset()


def test_without_a_broadcast_from_windows_it_is_worked_out_from_the_netmask():
    """DEF-42: psutil reports no broadcast address on Windows. The network's broadcast still
    counts as this PC's, so a device's broadcast to the network is incoming, and Block refuses
    it as this PC's own address."""
    network_side.reset_cache()
    wifi = _entry(socket.AF_INET, "192.168.1.23")
    wifi.netmask = "255.255.255.0"
    office = _entry(socket.AF_INET, "10.20.30.40")
    office.netmask = "255.255.240.0"
    vpn = _entry(socket.AF_INET, "100.64.0.9")
    vpn.netmask = "255.255.255.255"  # a single address has no broadcast
    link = _entry(socket.AF_INET6, "fe80::1c2b:3a4d:5e6f:7081%12")
    link.netmask = "ffff:ffff:ffff:ffff::"  # IPv6 has no broadcast
    adapters = {"Wi-Fi": [wifi, link], "Office": [office], "VPN": [vpn]}
    found = this_pc_addresses(read=lambda: adapters)
    assert found == frozenset({"192.168.1.23", "192.168.1.255", "10.20.30.40", "10.20.31.255",
                               "100.64.0.9", "fe80::1c2b:3a4d:5e6f:7081"})
    assert broadcast_addresses(read=lambda: adapters) == frozenset({"192.168.1.255",
                                                                    "10.20.31.255"})
    assert direction("192.168.1.40", "192.168.1.255", found) == "incoming"


def test_a_broadcast_psutil_gives_is_kept():
    network_side.reset_cache()
    wifi = _entry(socket.AF_INET, "192.168.1.23", "192.168.1.255")
    wifi.netmask = "255.255.255.0"
    assert broadcast_addresses(read=lambda: {"Wi-Fi": [wifi]}) == frozenset({"192.168.1.255"})


def test_this_pc_networks_are_its_ipv4_adapter_networks():
    """Release 0.10: the home-network chatter rule asks whether a DNS server is on this PC's own
    network. Single addresses, loopback, link-local and IPv6 adapters name no such network."""
    network_side.reset_cache()
    wifi = _entry(socket.AF_INET, "192.168.1.23")
    wifi.netmask = "255.255.255.0"
    office = _entry(socket.AF_INET, "10.20.30.40")
    office.netmask = "255.255.240.0"
    vpn = _entry(socket.AF_INET, "100.64.0.9")
    vpn.netmask = "255.255.255.255"
    loopback = _entry(socket.AF_INET, "127.0.0.1")
    loopback.netmask = "255.0.0.0"
    apipa = _entry(socket.AF_INET, "169.254.10.20")
    apipa.netmask = "255.255.0.0"
    link = _entry(socket.AF_INET6, "fe80::1c2b:3a4d:5e6f:7081%12")
    link.netmask = "ffff:ffff:ffff:ffff::"
    no_mask = _entry(socket.AF_INET, "172.16.5.5")
    adapters = {"Wi-Fi": [wifi, link], "Office": [office], "VPN": [vpn],
                "Loopback": [loopback], "Unconfigured": [apipa], "Other": [no_mask]}
    assert network_side.this_pc_networks(read=lambda: adapters) == frozenset({
        ipaddress.ip_network("192.168.1.0/24"), ipaddress.ip_network("10.20.16.0/20")})


def test_this_pc_networks_are_read_with_the_addresses():
    network_side.reset_cache()
    reads = []

    def read():
        reads.append(1)
        wifi = _entry(socket.AF_INET, "192.168.1.23")
        wifi.netmask = "255.255.255.0"
        return {"Wi-Fi": [wifi]}

    this_pc_addresses(read=read, now=lambda: 5.0)
    assert network_side.this_pc_networks(read=read, now=lambda: 6.0) == frozenset({
        ipaddress.ip_network("192.168.1.0/24")})
    assert len(reads) == 1
