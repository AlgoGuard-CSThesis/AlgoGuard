"""Which way a flow goes, seen from this PC (release 0.8, spec 2026-11-30 section 4.1).

A flow's source is the side that started its connection (services/flow_tracker_service.py; from
release 0.8.1 also after a quiet spell or mid-connection, DEF-41). Seen from this PC that makes a
flow:

* outgoing: this PC started it;
* incoming: another device started it towards this PC, or sent it to everyone (a broadcast or
  multicast address, which this PC receives too);
* passing: traffic between two other devices.
"""

from __future__ import annotations

import ipaddress
import threading
import time

import psutil

DIRECTIONS = ("incoming", "outgoing", "passing")
LABELS = {"incoming": "Incoming", "outgoing": "Outgoing", "passing": "Between other devices"}
PLACES = {"network": "your network", "internet": "the internet"}

# The sample replay's simulated PC and the twelve made-up devices that send it every replayed flow
# (spec 4.3): eight on its network, four outside in a documentation range (RFC 5737) that is never
# a real address.
REPLAY_PC = "192.168.50.10"
REPLAY_DEVICES = tuple(f"192.168.50.{number}" for number in range(20, 28)) + (
    "203.0.113.5", "203.0.113.17", "203.0.113.42", "203.0.113.88")
DOCUMENTATION = tuple(ipaddress.ip_network(network) for network in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))
LIMITED_BROADCAST = ipaddress.ip_address("255.255.255.255")
CACHE_SECONDS = 60.0

_lock = threading.Lock()
_cache: dict = {"at": None, "value": frozenset(), "broadcasts": frozenset(),
                "networks": frozenset()}


def parse(value) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """An address, without an IPv6 scope ID, or ``None`` for anything else."""
    if value is None:
        return None
    try:
        return ipaddress.ip_address(str(value).strip().split("%", 1)[0])
    except ValueError:
        return None


def reset_cache():
    with _lock:
        _cache.update(at=None, value=frozenset(), broadcasts=frozenset(), networks=frozenset())


def _broadcast(entry):
    """An adapter address's broadcast address: psutil's, else worked out from the netmask, as
    psutil reports none on Windows (DEF-42). IPv6 and single-address networks have none."""
    given = parse(entry.broadcast)
    if given is not None:
        return given
    if not entry.netmask or parse(entry.address) is None:
        return None
    try:
        network = ipaddress.ip_interface(f"{entry.address}/{entry.netmask}").network
    except ValueError:  # an IPv6 address with a scope ID, or an odd netmask
        return None
    if network.version != 4 or network.prefixlen >= 31:
        return None
    return network.broadcast_address


def _network(entry):
    """An adapter's own IPv4 network (release 0.10), or ``None``: IPv6, a single address,
    loopback, link-local or a missing netmask name no network of devices."""
    address = parse(entry.address)
    if address is None or address.version != 4 or not entry.netmask:
        return None
    try:
        network = ipaddress.ip_interface(f"{address}/{entry.netmask}").network
    except ValueError:
        return None
    if network.prefixlen >= 31 or address.is_loopback or address.is_link_local:
        return None
    return network


def _adapters(read=None, now=None):
    """This PC's addresses (with their broadcast addresses), the broadcast addresses alone and
    its IPv4 networks, read once a minute."""
    clock = now or time.monotonic
    with _lock:
        if _cache["at"] is not None and clock() - _cache["at"] < CACHE_SECONDS:
            return _cache["value"], _cache["broadcasts"], _cache["networks"]
    found, broadcasts, networks = set(), set(), set()
    try:
        adapters = (read or psutil.net_if_addrs)()
    except Exception:
        adapters = {}
    for entries in adapters.values():
        for entry in entries:
            address = parse(entry.address)  # hardware (MAC) addresses do not parse
            if address is not None:
                found.add(str(address))
            broadcast = _broadcast(entry)
            if broadcast is not None:
                found.add(str(broadcast))
                broadcasts.add(str(broadcast))
            network = _network(entry)
            if network is not None:
                networks.add(network)
    value, groups, own = frozenset(found), frozenset(broadcasts), frozenset(networks)
    with _lock:
        _cache.update(at=clock(), value=value, broadcasts=groups, networks=own)
    return value, groups, own


def this_pc_addresses(read=None, now=None) -> frozenset[str]:
    """Every address of this PC's adapters and their broadcast addresses, read once a minute."""
    return _adapters(read, now)[0]


def broadcast_addresses(read=None, now=None) -> frozenset[str]:
    """The broadcast addresses of this PC's networks: they receive, they never start a flow."""
    return _adapters(read, now)[1]


def this_pc_networks(read=None, now=None) -> frozenset[ipaddress.IPv4Network]:
    """The IPv4 networks of this PC's adapters (release 0.10), read once a minute."""
    return _adapters(read, now)[2]


def direction(source_ip, destination_ip, local) -> str | None:
    """``incoming``, ``outgoing`` or ``passing``, seen from the addresses in ``local``."""
    source, destination = parse(source_ip), parse(destination_ip)
    if source is None or destination is None:
        return None
    if str(source) in local:
        return "outgoing"
    if (str(destination) in local or destination.is_multicast
            or destination == LIMITED_BROADCAST):
        return "incoming"
    return "passing"


def remote_address(flow_direction, source_ip, destination_ip) -> str | None:
    """The other side of a flow: who connected in, or where this PC connected to."""
    if flow_direction == "incoming":
        address = parse(source_ip)
    elif flow_direction == "outgoing":
        address = parse(destination_ip)
    else:
        return None
    return None if address is None else str(address)


def is_made_up(address) -> bool:
    """Whether an address lies in a documentation range, which no real device uses."""
    parsed = parse(address)
    return parsed is not None and any(
        parsed.version == network.version and parsed in network for network in DOCUMENTATION)


def place(address) -> str | None:
    """``internet`` for public addresses (and the replay's made-up outside ones), else
    ``network``."""
    parsed = parse(address)
    if parsed is None:
        return None
    if parsed.is_multicast:  # a group on the local network (mDNS, SSDP), whatever Python says
        return "network"
    return "internet" if parsed.is_global or is_made_up(parsed) else "network"
