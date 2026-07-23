"""Shared data schemas used across capture, DPI, AI, steering and the API."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Verdict(str, Enum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


class SteeringAction(str, Enum):
    ALLOW = "allow"
    RATE_LIMIT = "rate_limit"
    REDIRECT_INSPECT = "redirect_inspect"
    BLOCK = "block"


@dataclass
class PacketMeta:
    """One packet as produced by any capture Source (datapath-agnostic)."""
    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str          # "TCP" | "UDP" | "OTHER"
    length: int
    tcp_flags: int = 0
    # First TLS ClientHello SNI, if this packet carried one (App-ID signal):
    sni: Optional[str] = None
    ja3: Optional[str] = None
    # DNS query name, if present (App-ID / IOC signal):
    dns_qname: Optional[str] = None


@dataclass
class FlowKey:
    ip_a: str
    ip_b: str
    port_a: int
    port_b: int
    proto: str

    def as_tuple(self) -> tuple:
        return (self.ip_a, self.ip_b, self.port_a, self.port_b, self.proto)


@dataclass
class FlowRecord:
    """A bidirectional flow accumulated from packets."""
    key: FlowKey
    first_ts: float
    last_ts: float
    # a = the UE side (subscriber) once identified; b = data-network side.
    ue_ip: str = ""
    dn_ip: str = ""
    ue_port: int = 0
    dn_port: int = 0
    pkts_up: int = 0        # UE -> DN
    pkts_down: int = 0      # DN -> UE
    bytes_up: int = 0
    bytes_down: int = 0
    tcp_flags: int = 0
    sni: Optional[str] = None
    ja3: Optional[str] = None
    dns_qname: Optional[str] = None
    inter_arrivals: list = field(default_factory=list)

    # Enriched / classified fields (filled by the pipeline):
    imsi: Optional[str] = None
    supi: Optional[str] = None
    subscriber_name: Optional[str] = None
    app: Optional[str] = None
    app_confidence: float = 0.0
    anomaly_score: float = 0.0
    malware_score: float = 0.0
    verdict: Verdict = Verdict.BENIGN
    reasons: list = field(default_factory=list)
    steering: Optional[SteeringAction] = None

    @property
    def duration(self) -> float:
        return max(self.last_ts - self.first_ts, 1e-6)

    @property
    def total_bytes(self) -> int:
        return self.bytes_up + self.bytes_down

    @property
    def total_pkts(self) -> int:
        return self.pkts_up + self.pkts_down

    def flow_id(self) -> str:
        t = self.key.as_tuple()
        return f"{t[0]}:{t[2]}-{t[1]}:{t[3]}/{t[4]}"
