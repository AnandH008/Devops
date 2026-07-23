"""Unsupervised anomaly detection on flow features.

Wraps a scikit-learn IsolationForest trained on a benign baseline. Converts the
raw decision-function output into a stable 0..1 anomaly score (higher = more
anomalous). Gracefully returns 0 if no model is loaded so the pipeline still
runs on IOC/heuristic detection alone.
"""
from __future__ import annotations

from typing import Optional

from ..config import ANOMALY_MODEL_PATH, SCALER_PATH
from ..platform.models import FlowRecord
from .features import feature_vector


class AnomalyDetector:
    def __init__(self, model=None, scaler=None):
        self.model = model
        self.scaler = scaler

    @classmethod
    def load(cls) -> "AnomalyDetector":
        model = scaler = None
        try:
            import joblib
            if ANOMALY_MODEL_PATH.exists():
                model = joblib.load(ANOMALY_MODEL_PATH)
            if SCALER_PATH.exists():
                scaler = joblib.load(SCALER_PATH)
        except Exception:
            pass
        return cls(model=model, scaler=scaler)

    def score(self, flow: FlowRecord) -> float:
        if self.model is None:
            return 0.0
        try:
            import numpy as np
            x = np.array([feature_vector(flow)])
            if self.scaler is not None:
                x = self.scaler.transform(x)
            # decision_function: higher = more normal. Map to 0..1 anomaly.
            raw = float(self.model.decision_function(x)[0])
            # Squash: typical raw in ~[-0.3, 0.3]. Center at 0.
            score = 1.0 / (1.0 + np.exp(12.0 * raw))
            return float(min(max(score, 0.0), 1.0))
        except Exception:
            return 0.0
