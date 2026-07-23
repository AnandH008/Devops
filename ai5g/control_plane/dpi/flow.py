"""Flow table: aggregate PacketMeta into bidirectional 5-tuple flows.

Handles direction normalization (UE side vs data-network side), byte/packet
counts, inter-arrival timing, TCP-flag accumulation, and capture of the first
TLS SNI / JA3 / DNS name for App-ID. Flows are emitted when they go idle or on
flush, so the pipeline can classify complete-ish flows.
"""
from __future__ import annotations

import time
from typing import Dict, Iterator, List, Optional, Tuple

from ..capture.base import is_ue_ip
from ..platform.models import FlowKey, FlowRecord, PacketMeta


def _norm_key(p: PacketMeta) -> Tuple[FlowKey, bool]:
    """Return a canonical FlowKey and whether the packet is in the 'a->b'
    (src==ip_a) direction. Canonical order = lexicographically smaller ip first
    so both directions map to one flow."""
    a = (p.src_ip, p.src_port)
    b = (p.dst_ip, p.dst_port)
    if a <= b:
        key = FlowKey(p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.proto)
        forward = True
    else:
        key = FlowKey(p.dst_ip, p.src_ip, p.dst_port, p.src_port, p.proto)
        forward = False
    return key, forward


class FlowTable:
    def __init__(self, idle_timeout: float = 5.0):
        self.idle_timeout = idle_timeout
        self._flows: Dict[tuple, FlowRecord] = {}

    def update(self, p: PacketMeta) -> None:
        key, _forward = _norm_key(p)
        k = key.as_tuple()
        rec = self._flows.get(k)
        if rec is None:
            rec = FlowRecord(key=key, first_ts=p.ts, last_ts=p.ts)
            # Decide UE side: the endpoint whose IP is in the UE subnet.
            if is_ue_ip(p.src_ip):
                rec.ue_ip, rec.dn_ip = p.src_ip, p.dst_ip
                rec.ue_port, rec.dn_port = p.src_port, p.dst_port
            elif is_ue_ip(p.dst_ip):
                rec.ue_ip, rec.dn_ip = p.dst_ip, p.src_ip
                rec.ue_port, rec.dn_port = p.dst_port, p.src_port
            else:
                # Neither side is a UE (e.g. infra); treat src as UE-ish.
                rec.ue_ip, rec.dn_ip = p.src_ip, p.dst_ip
                rec.ue_port, rec.dn_port = p.src_port, p.dst_port
            self._flows[k] = rec

        # inter-arrival
        if p.ts >= rec.last_ts:
            rec.inter_arrivals.append(p.ts - rec.last_ts)
        rec.last_ts = max(rec.last_ts, p.ts)
        rec.tcp_flags |= p.tcp_flags

        # direction relative to the UE
        if p.src_ip == rec.ue_ip:
            rec.pkts_up += 1
            rec.bytes_up += p.length
        else:
            rec.pkts_down += 1
            rec.bytes_down += p.length

        # App-ID signals (keep the first seen)
        if p.sni and not rec.sni:
            rec.sni = p.sni
        if p.ja3 and not rec.ja3:
            rec.ja3 = p.ja3
        if p.dns_qname and not rec.dns_qname:
            rec.dns_qname = p.dns_qname

    def expire(self, now: Optional[float] = None) -> List[FlowRecord]:
        """Return and remove flows idle longer than idle_timeout."""
        now = now if now is not None else time.time()
        expired = [k for k, r in self._flows.items()
                   if now - r.last_ts > self.idle_timeout]
        out = [self._flows.pop(k) for k in expired]
        return out

    def flush(self) -> List[FlowRecord]:
        out = list(self._flows.values())
        self._flows.clear()
        return out

    def __len__(self) -> int:
        return len(self._flows)
