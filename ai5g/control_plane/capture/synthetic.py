"""Synthetic N6 traffic generator.

Produces realistic post-UPF subscriber flows so the whole platform is
demoable with zero 5G hardware and zero external PCAPs. It models:

  * A pool of UEs (each a UE-subnet IP that the mock NEF can resolve to an IMSI)
  * A mix of benign applications (web/TLS, video, DNS, VoIP-ish UDP)
  * Injected malicious behaviour: C2 beacons to known-bad IPs/domains,
    port scans, and a data-exfil flow — so detectors have something to catch.

The generator emits packets in (roughly) time order with realistic sizes,
directions and TLS ClientHello SNI values.
"""
from __future__ import annotations

import random
import time
from typing import Iterator, List

from ..config import UE_SUBNET
from ..platform.models import PacketMeta

# Deterministic-ish but lively.
_rng = random.Random(1337)

# UE pool: 10.45.0.x — must line up with mocks/nef_mock.py subscriber DB.
_UE_IPS = [f"10.45.0.{i}" for i in range(10, 26)]

# Benign destination catalogue: (dst_ip, dst_port, sni, app)
_BENIGN_DESTS = [
    ("142.250.72.14", 443, "www.google.com", "google"),
    ("157.240.22.35", 443, "www.facebook.com", "facebook"),
    ("104.16.85.20", 443, "www.cloudflare.com", "web-tls"),
    ("52.84.150.10", 443, "d1.netflix.com", "netflix"),
    ("140.82.113.4", 443, "github.com", "github"),
    ("13.107.42.14", 443, "www.microsoft.com", "microsoft"),
    ("8.8.8.8", 53, None, "dns"),
    ("1.1.1.1", 53, None, "dns"),
    ("52.223.201.10", 443, "api.whatsapp.com", "whatsapp"),
]

# Known-bad indicators — these MUST match control_plane/ai/malware.py IOCs.
_C2_IPS = [("185.220.101.44", 8443, "cdn-update-check.xyz", "c2-beacon"),
           ("45.133.1.77", 443, "sync.telemetry-node.top", "c2-beacon")]
_EXFIL_DEST = ("91.219.236.10", 443, "backup-store.ru", "exfil")


def _client_hello_len() -> int:
    return _rng.randint(180, 320)


class SyntheticSource:
    """Yields PacketMeta for a bounded number of packets (or forever)."""

    def __init__(self, packets: int = 4000, malicious_ratio: float = 0.06,
                 speed: float = 0.0):
        self.max_packets = packets
        self.malicious_ratio = malicious_ratio
        self.speed = speed  # sleep seconds between packets (0 = as fast as possible)
        self._closed = False

    def close(self) -> None:
        self._closed = True

    # -- flow templates -----------------------------------------------------
    def _benign_flow(self, now: float) -> List[PacketMeta]:
        ue = _rng.choice(_UE_IPS)
        dst_ip, dport, sni, _app = _rng.choice(_BENIGN_DESTS)
        sport = _rng.randint(30000, 60000)
        pkts: List[PacketMeta] = []
        if dport == 53:  # DNS: short UDP request/response
            qname = _rng.choice(["google.com", "netflix.com", "github.com",
                                 "microsoft.com", "cloudflare.com"])
            pkts.append(PacketMeta(now, ue, dst_ip, sport, 53, "UDP", 74,
                                   dns_qname=qname))
            pkts.append(PacketMeta(now + 0.01, dst_ip, ue, 53, sport, "UDP", 190,
                                   dns_qname=qname))
            return pkts
        # TLS: SYN, ClientHello(with SNI), then a realistic data exchange.
        pkts.append(PacketMeta(now, ue, dst_ip, sport, dport, "TCP", 60,
                               tcp_flags=0x02))
        pkts.append(PacketMeta(now + 0.02, ue, dst_ip, sport, dport, "TCP",
                               _client_hello_len(), tcp_flags=0x18, sni=sni,
                               ja3="769,47-53-5-10,0-11-10,23-24,0"))
        n = _rng.randint(6, 40)
        t = now + 0.05
        for _ in range(n):
            t += _rng.uniform(0.001, 0.03)
            # download-heavy
            pkts.append(PacketMeta(t, dst_ip, ue, dport, sport, "TCP",
                                   _rng.randint(500, 1500), tcp_flags=0x10))
            if _rng.random() < 0.4:
                pkts.append(PacketMeta(t, ue, dst_ip, sport, dport, "TCP",
                                       _rng.randint(60, 200), tcp_flags=0x10))
        return pkts

    def _c2_beacon(self, now: float) -> List[PacketMeta]:
        """Periodic, low-volume, regular-interval beacon to a bad host."""
        ue = _rng.choice(_UE_IPS)
        dst_ip, dport, sni, _ = _rng.choice(_C2_IPS)
        sport = _rng.randint(30000, 60000)
        pkts = [PacketMeta(now, ue, dst_ip, sport, dport, "TCP", 60,
                           tcp_flags=0x02),
                PacketMeta(now + 0.02, ue, dst_ip, sport, dport, "TCP", 200,
                           tcp_flags=0x18, sni=sni,
                           ja3="771,4865-4866,0-23-65281,29-23,0")]
        # small, fixed-size, evenly spaced exchanges — beacon signature.
        t = now + 0.05
        for _ in range(_rng.randint(3, 6)):
            t += 1.0  # very regular
            pkts.append(PacketMeta(t, ue, dst_ip, sport, dport, "TCP", 120,
                                   tcp_flags=0x18))
            pkts.append(PacketMeta(t + 0.05, dst_ip, ue, dport, sport, "TCP",
                                   120, tcp_flags=0x18))
        return pkts

    def _port_scan(self, now: float) -> List[PacketMeta]:
        """One UE hammering many ports on one dest — SYN flood-ish scan."""
        ue = _rng.choice(_UE_IPS)
        dst_ip = "203.0.113.55"
        pkts = []
        t = now
        for p in range(_rng.randint(20, 40)):
            t += 0.001
            pkts.append(PacketMeta(t, ue, dst_ip, _rng.randint(40000, 60000),
                                   20 + p, "TCP", 60, tcp_flags=0x02))
        return pkts

    def _exfil(self, now: float) -> List[PacketMeta]:
        """Large sustained UPLOAD to a suspicious host — data exfil."""
        ue = _rng.choice(_UE_IPS)
        dst_ip, dport, sni, _ = _EXFIL_DEST
        sport = _rng.randint(30000, 60000)
        pkts = [PacketMeta(now, ue, dst_ip, sport, dport, "TCP", 60,
                           tcp_flags=0x02),
                PacketMeta(now + 0.02, ue, dst_ip, sport, dport, "TCP", 240,
                           tcp_flags=0x18, sni=sni,
                           ja3="771,4865,0-23,29,0")]
        t = now + 0.05
        for _ in range(_rng.randint(60, 120)):
            t += _rng.uniform(0.001, 0.01)
            pkts.append(PacketMeta(t, ue, dst_ip, sport, dport, "TCP",
                                   _rng.randint(1200, 1500), tcp_flags=0x18))
        return pkts

    def packets(self) -> Iterator[PacketMeta]:
        emitted = 0
        now = time.time()
        while emitted < self.max_packets and not self._closed:
            r = _rng.random()
            if r < self.malicious_ratio * 0.5:
                flow = self._c2_beacon(now)
            elif r < self.malicious_ratio * 0.75:
                flow = self._port_scan(now)
            elif r < self.malicious_ratio:
                flow = self._exfil(now)
            else:
                flow = self._benign_flow(now)
            for pkt in flow:
                yield pkt
                emitted += 1
                if self.speed:
                    time.sleep(self.speed)
            now += _rng.uniform(0.05, 0.4)
