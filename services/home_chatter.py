"""Home-network chatter (release 0.10; spec 2026-12-07, part 2 of the better-detection design).

The model flags some ordinary discovery and lookups on a home network: in test cycles 5 and 6,
9 of 33 stored false alarms, and in one session a single device's broadcasts made 239 of 300.
The Lead Architect chose to keep every such alert but show it at Low, labelled "Home network
chatter", folded after the other alerts, so nothing is hidden.

A flow is chatter when it goes

* to a group address (IPv4 224.0.0.0/4, IPv6 ff00::/8), any protocol: mDNS, SSDP, LLMNR, IGMP,
  IPv6 neighbour discovery;
* to a broadcast address: 255.255.255.255, or the broadcast address of one of this PC's networks;
* or is DNS (port 53, TCP or UDP) to a private address inside one of this PC's own networks: the
  home router.

Only a flow the model called Attack, and the port-scan check did not, is marked: severity Low and
a description naming the reason. Its verdict, confidence, score and type stay as the model gave
them. The cloud knows a chatter alert by that pair (severity Low, the description's prefix), so
nothing new is uploaded. Kept free of database and web imports, like services/scan_detector.py.
"""

from __future__ import annotations

import ipaddress
import numbers

from services.network_side import LIMITED_BROADCAST, parse

CHATTER_SEVERITY = "Low"
CHATTER_PREFIX = "Home network chatter: "
GROUP = "a group address"
BROADCAST = "a broadcast address"
LOCAL_DNS = "DNS to a device on your network"
DNS_PORT = 53
DNS_PROTOCOLS = frozenset({"tcp", "udp"})


def _networks(networks):
    found = []
    for network in networks or ():
        try:
            found.append(ipaddress.ip_network(network, strict=False))
        except (TypeError, ValueError):
            continue
    return found


def chatter_reason(source_ip, destination_ip, protocol, destination_port, networks=(),
                   broadcasts=()) -> str | None:
    """Why a flow is home-network chatter (``GROUP``, ``BROADCAST`` or ``LOCAL_DNS``), else
    ``None``. ``networks`` and ``broadcasts`` are this PC's (``network_side``)."""
    source, destination = parse(source_ip), parse(destination_ip)
    if source is None or destination is None or source == destination:
        return None
    if destination.is_multicast:
        return GROUP
    if destination == LIMITED_BROADCAST or str(destination) in {str(item) for item in broadcasts}:
        return BROADCAST
    name = str(protocol).lower() if protocol is not None else ""
    if (isinstance(destination_port, numbers.Integral) and not isinstance(destination_port, bool)
            and int(destination_port) == DNS_PORT and name in DNS_PROTOCOLS
            and destination.is_private
            and any(destination in network for network in _networks(networks)
                    if network.version == destination.version)):
        return LOCAL_DNS
    return None


def chatter_description(source_ip, destination_ip, destination_port, reason) -> str:
    port = (f":{int(destination_port)}"
            if isinstance(destination_port, numbers.Integral)
            and not isinstance(destination_port, bool) and 1 <= int(destination_port) <= 65535
            else "")
    return (f"{CHATTER_PREFIX}{source_ip} to {destination_ip}{port}, {reason} "
            "(AlgoGuard's chatter rule).")


def mark_chatter(result: dict, reason, source_ip, destination_ip, destination_port) -> dict:
    """A copy of a flow's ``result`` shown as chatter, when the model called it Attack and the
    port-scan check did not; otherwise ``result`` itself, unchanged."""
    if not reason or result.get("prediction") != "Attack" or result.get("found_by"):
        return result
    marked = dict(result)
    marked.update(
        alert_severity=CHATTER_SEVERITY,
        alert_description=chatter_description(source_ip, destination_ip, destination_port,
                                              reason),
        chatter=reason,
    )
    return marked


def is_chatter_alert(severity, description) -> bool:
    """Whether a stored alert is a chatter alert: severity Low and the rule's description."""
    return severity == CHATTER_SEVERITY and isinstance(description, str) and description.startswith(
        CHATTER_PREFIX)
