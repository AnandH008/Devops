"""Mock UPF steering-enforcement API.

Accepts traffic-steering rules from the control plane and records them as if it
were programming forwarding/QoS on the User Plane Function. In production these
map to PFCP-installed FARs/QERs on the real UPF, or to an N6 firewall / SDN
controller. Keeps a small in-memory log the dashboard can display.

Run standalone:  python -m mocks.upf_mock   (serves on :8092)
"""
from __future__ import annotations

import time
from collections import deque

from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="Mock UPF Steering", version="0.1.0")

_RULES = deque(maxlen=500)


class SteeringRule(BaseModel):
    flow_id: str
    ue_ip: str
    imsi: str | None = None
    action: str          # allow | rate_limit | redirect_inspect | block
    reason: str = ""


@app.get("/health")
def health():
    return {"status": "ok", "service": "upf-mock", "rules": len(_RULES)}


@app.post("/upf/v1/steering-rules")
def install_rule(rule: SteeringRule):
    entry = rule.model_dump()
    entry["installed_at"] = time.time()
    _RULES.append(entry)
    return {"result": "installed", "action": rule.action, "flow_id": rule.flow_id}


@app.get("/upf/v1/steering-rules")
def list_rules(limit: int = 50):
    return list(_RULES)[-limit:]


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8092, log_level="warning")
