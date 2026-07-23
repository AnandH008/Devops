"""Capture source interface. Every datapath (eBPF, PCAP, synthetic) yields the
same PacketMeta stream so the control/AI plane is datapath-agnostic."""
from __future__ import annotations

import ipaddress
from typing import Iterator, Protocol

from ..config import UE_SUBNET
from ..platform.models import PacketMeta

_UE_NET = ipaddress.ip_network(UE_SUBNET)


def is_ue_ip(ip: str) -> bool:
    """True if `ip` belongs to the UE subnet (the subscriber side of N6)."""
    try:
        return ipaddress.ip_address(ip) in _UE_NET
    except ValueError:
        return False


class Source(Protocol):
    """A packet source. Implementations must yield PacketMeta objects."""

    def packets(self) -> Iterator[PacketMeta]:
        ...

    def close(self) -> None:
        ...
