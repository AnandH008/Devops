"""Train + persist the AI models from a synthetic benign baseline.

Produces three artifacts in data/models/:
  * feature_scaler.joblib  — StandardScaler over the flow feature vector
  * anomaly_iforest.joblib — IsolationForest for unsupervised anomaly scoring
  * appid_clf.joblib       — RandomForest for App-ID on (mostly) benign traffic

Run:  python -m control_plane.ai.train
"""
from __future__ import annotations

import sys

import numpy as np

from ..capture.synthetic import SyntheticSource
from ..config import (ANOMALY_MODEL_PATH, APPID_MODEL_PATH, SCALER_PATH)
from ..dpi.app_id import _PORT_APP, _match_domain
from ..dpi.flow import FlowTable
from .features import feature_vector


def _label_flow(flow) -> str:
    """Weak label for App-ID training, derived from SNI/DNS/port (like the
    rule-based identifier) so the ML model learns to agree on encrypted flows."""
    if flow.sni:
        app = _match_domain(flow.sni)
        if app:
            return app
    if flow.dns_qname:
        app = _match_domain(flow.dns_qname)
        if app:
            return app
    return _PORT_APP.get(flow.dn_port, "unknown")


def build_training_flows(n_packets: int = 20000):
    """Assemble benign-baseline flows from the synthetic generator."""
    src = SyntheticSource(packets=n_packets, malicious_ratio=0.0)
    ft = FlowTable(idle_timeout=2.0)
    for pkt in src.packets():
        ft.update(pkt)
    return ft.flush()


def main() -> int:
    try:
        import joblib
        from sklearn.ensemble import IsolationForest, RandomForestClassifier
        from sklearn.preprocessing import StandardScaler
    except Exception as exc:
        print(f"[train] scikit-learn/joblib required: {exc}", file=sys.stderr)
        return 1

    print("[train] generating synthetic benign baseline flows...")
    flows = build_training_flows()
    flows = [f for f in flows if f.total_pkts >= 2]
    print(f"[train] {len(flows)} flows")

    X = np.array([feature_vector(f) for f in flows])
    y = np.array([_label_flow(f) for f in flows])

    scaler = StandardScaler().fit(X)
    Xs = scaler.transform(X)

    print("[train] fitting IsolationForest (anomaly)...")
    iforest = IsolationForest(
        n_estimators=200, contamination=0.02, random_state=42).fit(Xs)

    print("[train] fitting RandomForest (App-ID)...")
    # Only train on labels with enough samples.
    from collections import Counter
    counts = Counter(y)
    keep = {lbl for lbl, c in counts.items() if c >= 5 and lbl != "unknown"}
    mask = np.array([lbl in keep for lbl in y])
    appid = None
    if mask.sum() >= 20 and len(keep) >= 2:
        appid = RandomForestClassifier(
            n_estimators=150, random_state=42).fit(Xs[mask], y[mask])
        print(f"[train] App-ID classes: {sorted(keep)}")
    else:
        print("[train] not enough labelled data for App-ID ML (skipping)")

    joblib.dump(scaler, SCALER_PATH)
    joblib.dump(iforest, ANOMALY_MODEL_PATH)
    if appid is not None:
        joblib.dump(appid, APPID_MODEL_PATH)

    print(f"[train] saved:\n  {SCALER_PATH}\n  {ANOMALY_MODEL_PATH}"
          + (f"\n  {APPID_MODEL_PATH}" if appid is not None else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
