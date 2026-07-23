"""In-memory rolling state that the API and dashboard read from.

Thread-safe enough for a single writer (pipeline) + many readers (API). Keeps
recent flows, active alerts, per-app / per-subscriber aggregates and rolling
counters. In production this is ClickHouse + Prometheus; here it is a bounded
deque so the demo has zero external dependencies.
"""
from __future__ import annotations

import threading
import time
from collections import Counter, deque
from dataclasses import asdict
from typing import Dict, List

from .models import FlowRecord, SteeringAction, Verdict


class Store:
    def __init__(self, max_flows: int = 500, max_alerts: int = 200):
        self._lock = threading.Lock()
        self.flows: deque = deque(maxlen=max_flows)
        self.alerts: deque = deque(maxlen=max_alerts)
        self.app_counts: Counter = Counter()
        self.verdict_counts: Counter = Counter()
        self.steering_counts: Counter = Counter()
        self.subscriber_bytes: Counter = Counter()
        self.subscriber_alerts: Counter = Counter()
        self.total_flows = 0
        self.total_bytes = 0
        self.total_packets = 0
        self.started = time.time()

    def record_flow(self, flow: FlowRecord) -> None:
        with self._lock:
            self.total_flows += 1
            self.total_bytes += flow.total_bytes
            self.total_packets += flow.total_pkts
            self.app_counts[flow.app or "unknown"] += 1
            self.verdict_counts[flow.verdict.value] += 1
            if flow.steering:
                self.steering_counts[flow.steering.value] += 1
            label = flow.subscriber_name or flow.imsi or flow.ue_ip
            self.subscriber_bytes[label] += flow.total_bytes

            self.flows.appendleft(self._flow_view(flow))
            if flow.verdict != Verdict.BENIGN:
                self.subscriber_alerts[label] += 1
                self.alerts.appendleft(self._alert_view(flow))

    @staticmethod
    def _flow_view(f: FlowRecord) -> dict:
        return {
            "flow_id": f.flow_id(),
            "ts": f.last_ts,
            "ue_ip": f.ue_ip,
            "dn_ip": f.dn_ip,
            "dn_port": f.dn_port,
            "proto": f.key.proto,
            "imsi": f.imsi,
            "subscriber": f.subscriber_name,
            "app": f.app,
            "app_confidence": round(f.app_confidence, 2),
            "bytes": f.total_bytes,
            "pkts": f.total_pkts,
            "sni": f.sni,
            "anomaly": round(f.anomaly_score, 2),
            "malware": round(f.malware_score, 2),
            "verdict": f.verdict.value,
            "steering": f.steering.value if f.steering else None,
            "reasons": f.reasons,
        }

    @staticmethod
    def _alert_view(f: FlowRecord) -> dict:
        return {
            "flow_id": f.flow_id(),
            "ts": f.last_ts,
            "subscriber": f.subscriber_name,
            "imsi": f.imsi,
            "ue_ip": f.ue_ip,
            "dn_ip": f.dn_ip,
            "app": f.app,
            "verdict": f.verdict.value,
            "malware": round(f.malware_score, 2),
            "anomaly": round(f.anomaly_score, 2),
            "steering": f.steering.value if f.steering else None,
            "reasons": f.reasons,
        }

    def snapshot(self) -> Dict:
        with self._lock:
            uptime = max(time.time() - self.started, 1e-6)
            return {
                "uptime_sec": round(uptime, 1),
                "total_flows": self.total_flows,
                "total_bytes": self.total_bytes,
                "total_packets": self.total_packets,
                "flows_per_sec": round(self.total_flows / uptime, 2),
                "mbps": round(self.total_bytes * 8 / 1e6 / uptime, 3),
                "apps": self.app_counts.most_common(10),
                "verdicts": dict(self.verdict_counts),
                "steering": dict(self.steering_counts),
                "top_talkers": self.subscriber_bytes.most_common(8),
                "top_alerting": self.subscriber_alerts.most_common(8),
                "active_alerts": len(self.alerts),
            }

    def recent_flows(self, limit: int = 50) -> List[dict]:
        with self._lock:
            return list(self.flows)[:limit]

    def recent_alerts(self, limit: int = 50) -> List[dict]:
        with self._lock:
            return list(self.alerts)[:limit]
