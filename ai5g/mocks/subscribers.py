"""Shared subscriber database for the mock 5G Core.

Maps UE IP -> subscriber identity (IMSI/SUPI + friendly name + policy). In a
real captive 5G network this data lives in the UDM/UDR and is exposed to
authorized AFs via the NEF. The UE IPs line up with the synthetic generator.
"""
from __future__ import annotations

# IMSI format: MCC(3)+MNC(2)+MSIN(10). 999/99 = test PLMN (captive network).
_BASE_IMSI = "99999"

SUBSCRIBERS = {}
_NAMES = [
    "factory-plc-01", "factory-plc-02", "agv-robot-07", "hmi-terminal-03",
    "cctv-cam-11", "cctv-cam-12", "handheld-scanner-21", "engineer-laptop-05",
    "guest-byod-31", "sensor-gw-42", "quality-cam-08", "forklift-tablet-14",
    "maintenance-phone-09", "visitor-phone-33", "iot-gateway-50", "admin-ws-01",
]

for i, ip_last in enumerate(range(10, 26)):
    ip = f"10.45.0.{ip_last}"
    msin = f"{1000000000 + i:010d}"
    policy = "restricted" if _NAMES[i].startswith(("guest", "visitor")) \
        else ("critical" if _NAMES[i].startswith(("factory", "agv", "hmi"))
              else "standard")
    SUBSCRIBERS[ip] = {
        "ip": ip,
        "imsi": _BASE_IMSI + msin,
        "supi": f"imsi-{_BASE_IMSI}{msin}",
        "name": _NAMES[i],
        "policy": policy,
    }


def lookup(ip: str):
    return SUBSCRIBERS.get(ip)
