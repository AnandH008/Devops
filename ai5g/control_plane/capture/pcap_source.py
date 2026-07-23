"""PCAP replay source — reads a capture file (or a live interface) via scapy
and yields PacketMeta, extracting TLS SNI / DNS names where present."""
from __future__ import annotations

from typing import Iterator, Optional

from ..platform.models import PacketMeta


def _extract_sni(payload: bytes) -> Optional[str]:
    """Best-effort SNI extraction from a TLS ClientHello record."""
    try:
        # TLS record: 0x16 (handshake), version(2), length(2)
        if len(payload) < 6 or payload[0] != 0x16:
            return None
        # handshake: type(1)=0x01 ClientHello, len(3), version(2), random(32)
        if payload[5] != 0x01:
            return None
        idx = 43  # skip to session id length
        if idx >= len(payload):
            return None
        sid_len = payload[idx]; idx += 1 + sid_len
        if idx + 2 > len(payload):
            return None
        cs_len = int.from_bytes(payload[idx:idx + 2], "big"); idx += 2 + cs_len
        if idx >= len(payload):
            return None
        comp_len = payload[idx]; idx += 1 + comp_len
        if idx + 2 > len(payload):
            return None
        ext_total = int.from_bytes(payload[idx:idx + 2], "big"); idx += 2
        end = min(idx + ext_total, len(payload))
        while idx + 4 <= end:
            etype = int.from_bytes(payload[idx:idx + 2], "big")
            elen = int.from_bytes(payload[idx + 2:idx + 4], "big")
            idx += 4
            if etype == 0x0000:  # server_name
                # server_name_list(2) + type(1) + name_len(2) + name
                nlen = int.from_bytes(payload[idx + 3:idx + 5], "big")
                return payload[idx + 5:idx + 5 + nlen].decode("idna", "ignore")
            idx += elen
    except Exception:
        return None
    return None


class PcapSource:
    def __init__(self, path: Optional[str] = None, iface: Optional[str] = None,
                 count: int = 0):
        self.path = path
        self.iface = iface
        self.count = count
        self._closed = False

    def close(self) -> None:
        self._closed = True

    def packets(self) -> Iterator[PacketMeta]:
        # Imported lazily so the platform imports without scapy present.
        from scapy.all import DNS, IP, TCP, UDP, PcapReader, sniff  # type: ignore

        def handle(pkt) -> Optional[PacketMeta]:
            if IP not in pkt:
                return None
            ip = pkt[IP]
            proto = "OTHER"
            sport = dport = 0
            flags = 0
            sni = dns_q = None
            if TCP in pkt:
                proto = "TCP"
                sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport)
                flags = int(pkt[TCP].flags)
                if hasattr(pkt[TCP], "load"):
                    sni = _extract_sni(bytes(pkt[TCP].load))
            elif UDP in pkt:
                proto = "UDP"
                sport, dport = int(pkt[UDP].sport), int(pkt[UDP].dport)
                if DNS in pkt and pkt[DNS].qd is not None:
                    try:
                        dns_q = pkt[DNS].qd.qname.decode().rstrip(".")
                    except Exception:
                        dns_q = None
            return PacketMeta(float(pkt.time), ip.src, ip.dst, sport, dport,
                              proto, int(len(pkt)), tcp_flags=flags, sni=sni,
                              dns_qname=dns_q)

        if self.path:
            with PcapReader(self.path) as rdr:
                for pkt in rdr:
                    if self._closed:
                        break
                    m = handle(pkt)
                    if m:
                        yield m
        elif self.iface:
            # Live sniff — blocks; yields via a queue-less generator callback.
            for pkt in sniff(iface=self.iface, count=self.count, store=False,
                             prn=None):
                if self._closed:
                    break
                m = handle(pkt)
                if m:
                    yield m
        else:
            raise ValueError("PcapSource needs either path= or iface=")
