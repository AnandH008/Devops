"""Central configuration. Env-overridable so the same code targets the mock
5G Core in the demo or a real Open5GS core in production."""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
MODEL_DIR = DATA_DIR / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

# --- Network / captive-5G assumptions -------------------------------------
# The UE subnet: N6 traffic whose source (or dest) IP is in this range is the
# subscriber side and gets NEF identity enrichment. Everything else is the
# data-network / internet side.
UE_SUBNET = os.getenv("AI5G_UE_SUBNET", "10.45.0.0/16")

# --- Mock 5G Core endpoints (swap for real NEF/UPF in prod) ----------------
NEF_BASE_URL = os.getenv("AI5G_NEF_URL", "http://127.0.0.1:8091")
UPF_BASE_URL = os.getenv("AI5G_UPF_URL", "http://127.0.0.1:8092")
NEF_CACHE_TTL = float(os.getenv("AI5G_NEF_TTL", "300"))  # seconds

# --- Platform API ----------------------------------------------------------
API_HOST = os.getenv("AI5G_API_HOST", "127.0.0.1")
API_PORT = int(os.getenv("AI5G_API_PORT", "8080"))

# --- Model paths -----------------------------------------------------------
ANOMALY_MODEL_PATH = MODEL_DIR / "anomaly_iforest.joblib"
APPID_MODEL_PATH = MODEL_DIR / "appid_clf.joblib"
SCALER_PATH = MODEL_DIR / "feature_scaler.joblib"

# --- Detection thresholds --------------------------------------------------
ANOMALY_ALERT_THRESHOLD = float(os.getenv("AI5G_ANOMALY_THRESH", "0.65"))
MALWARE_ALERT_THRESHOLD = float(os.getenv("AI5G_MALWARE_THRESH", "0.6"))
