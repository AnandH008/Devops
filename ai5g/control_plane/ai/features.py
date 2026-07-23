"""Per-flow feature engineering shared by App-ID ML, anomaly and malware models.

Features are deliberately transport-level (work on encrypted traffic): volume,
directionality, packet-rate, timing regularity, and port hints. Keep the order
stable — models are trained against this exact vector.
"""
from __future__ import annotations

import math
from typing import List

from ..platform.models import FlowRecord

FEATURE_NAMES: List[str] = [
    "log_total_bytes",
    "log_total_pkts",
    "duration",
    "bytes_per_pkt",
    "pkts_per_sec",
    "up_down_ratio",       # upload bytes / (download bytes) — exfil signal
    "down_up_pkt_ratio",
    "mean_iat",            # mean inter-arrival time
    "std_iat",             # jitter
    "iat_regularity",      # 1/(1+std/mean) — high for beacons
    "is_tcp",
    "dn_port_wellknown",   # dest port < 1024
    "dn_port",             # raw-ish (scaled) dest port
    "distinct_ports_hint", # heuristic scan signal proxy
]


def _safe_div(a: float, b: float) -> float:
    return a / b if b else 0.0


def feature_vector(flow: FlowRecord) -> List[float]:
    tot_b = flow.total_bytes
    tot_p = flow.total_pkts
    dur = flow.duration
    iats = [x for x in flow.inter_arrivals if x >= 0]
    mean_iat = sum(iats) / len(iats) if iats else 0.0
    if len(iats) > 1:
        var = sum((x - mean_iat) ** 2 for x in iats) / len(iats)
        std_iat = math.sqrt(var)
    else:
        std_iat = 0.0
    regularity = _safe_div(1.0, 1.0 + _safe_div(std_iat, mean_iat)) if mean_iat else 0.0

    return [
        math.log1p(tot_b),
        math.log1p(tot_p),
        dur,
        _safe_div(tot_b, tot_p),
        _safe_div(tot_p, dur),
        _safe_div(flow.bytes_up, max(flow.bytes_down, 1)),
        _safe_div(flow.pkts_down, max(flow.pkts_up, 1)),
        mean_iat,
        std_iat,
        regularity,
        1.0 if flow.key.proto == "TCP" else 0.0,
        1.0 if flow.dn_port < 1024 else 0.0,
        flow.dn_port / 65535.0,
        # proxy for scan: many tiny SYN-only pkts, little payload
        1.0 if (tot_p >= 15 and _safe_div(tot_b, tot_p) < 80) else 0.0,
    ]
