"""The orchestration pipeline: source -> DPI -> NEF enrich -> AI -> steer -> store.

Runs in a background thread so the API/dashboard serve concurrently. Each
completed flow is classified end to end and recorded. This is the heart of the
platform — everything else feeds or reads it.
"""
from __future__ import annotations

import threading
import time
from typing import Optional

from ..ai.anomaly import AnomalyDetector
from ..ai.malware import MalwareDetector
from ..config import (ANOMALY_ALERT_THRESHOLD, APPID_MODEL_PATH,
                      MALWARE_ALERT_THRESHOLD, SCALER_PATH)
from ..dpi.app_id import AppIdentifier
from ..dpi.flow import FlowTable
from ..nef.client import NefClient
from ..steering.engine import SteeringEnforcer, decide
from .models import FlowRecord, Verdict
from .store import Store


def _load_appid() -> AppIdentifier:
    model = scaler = None
    try:
        import joblib
        if APPID_MODEL_PATH.exists():
            model = joblib.load(APPID_MODEL_PATH)
        if SCALER_PATH.exists():
            scaler = joblib.load(SCALER_PATH)
    except Exception:
        pass
    return AppIdentifier(ml_model=model, scaler=scaler)


class Pipeline:
    def __init__(self, source, store: Store, steer: bool = True,
                 idle_timeout: float = 3.0):
        self.source = source
        self.store = store
        self.flow_table = FlowTable(idle_timeout=idle_timeout)
        self.nef = NefClient()
        self.appid = _load_appid()
        self.anomaly = AnomalyDetector.load()
        self.malware = MalwareDetector()
        self.enforcer = SteeringEnforcer(enabled=steer)
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self.done = False

    # -- classification of one completed flow ------------------------------
    def classify(self, flow: FlowRecord) -> FlowRecord:
        # 1) NEF enrichment (IP -> IMSI)
        ident = self.nef.resolve(flow.ue_ip)
        if ident:
            flow.imsi = ident.imsi
            flow.supi = ident.supi
            flow.subscriber_name = ident.name
            flow.__dict__["_policy"] = ident.policy

        # 2) App-ID
        flow.app, flow.app_confidence = self.appid.identify(flow)

        # 3) AI security
        flow.anomaly_score = self.anomaly.score(flow)
        flow.malware_score, mreasons = self.malware.score(flow)
        flow.reasons = list(mreasons)
        if flow.anomaly_score >= ANOMALY_ALERT_THRESHOLD:
            flow.reasons.append(
                f"Anomaly: flow deviates from baseline (score "
                f"{flow.anomaly_score:.2f})")

        # 4) Verdict fusion
        if flow.malware_score >= MALWARE_ALERT_THRESHOLD:
            flow.verdict = Verdict.MALICIOUS
        elif (flow.anomaly_score >= ANOMALY_ALERT_THRESHOLD
              or flow.malware_score >= 0.4):
            flow.verdict = Verdict.SUSPICIOUS
        else:
            flow.verdict = Verdict.BENIGN

        # 5) Steering
        flow.steering = decide(flow)
        if flow.verdict != Verdict.BENIGN:
            self.enforcer.apply(flow, flow.steering,
                                reason="; ".join(flow.reasons)[:200])
        return flow

    def _run(self) -> None:
        last_expire = time.time()
        try:
            for pkt in self.source.packets():
                if self._stop.is_set():
                    break
                self.flow_table.update(pkt)
                now = time.time()
                if now - last_expire > 0.5:
                    for flow in self.flow_table.expire(now=pkt.ts):
                        self.store.record_flow(self.classify(flow))
                    last_expire = now
        finally:
            for flow in self.flow_table.flush():
                self.store.record_flow(self.classify(flow))
            self.done = True

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name="ai5g-pipeline")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self.source.close()
        except Exception:
            pass

    def join(self, timeout: Optional[float] = None) -> None:
        if self._thread:
            self._thread.join(timeout)
