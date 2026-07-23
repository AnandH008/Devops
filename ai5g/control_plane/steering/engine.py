"""Traffic-steering decision engine.

Maps (security verdict, app, per-subscriber policy) to a steering action and
pushes it to the UPF enforcement API. Encodes captive-5G intent: 'critical'
subscribers (PLCs, robots, HMIs) get the tightest treatment on anything
suspicious; 'restricted' guests are steered to inspection more readily.
"""
from __future__ import annotations

import json
import urllib.request
from typing import Optional

from ..config import UPF_BASE_URL
from ..platform.models import FlowRecord, SteeringAction, Verdict


def decide(flow: FlowRecord) -> SteeringAction:
    policy = (flow.__dict__.get("_policy") or "standard")
    v = flow.verdict

    if v == Verdict.MALICIOUS:
        # Critical assets: hard block. Others: divert to inspection.
        return SteeringAction.BLOCK if policy == "critical" \
            else SteeringAction.REDIRECT_INSPECT

    if v == Verdict.SUSPICIOUS:
        if policy == "critical":
            return SteeringAction.REDIRECT_INSPECT
        if policy == "restricted":
            return SteeringAction.REDIRECT_INSPECT
        return SteeringAction.RATE_LIMIT

    return SteeringAction.ALLOW


class SteeringEnforcer:
    def __init__(self, upf_url: str = UPF_BASE_URL, enabled: bool = True):
        self.upf_url = upf_url.rstrip("/")
        self.enabled = enabled

    def apply(self, flow: FlowRecord, action: SteeringAction,
              reason: str = "") -> bool:
        """Program the steering action on the (mock) UPF. Returns success."""
        if not self.enabled:
            return False
        payload = json.dumps({
            "flow_id": flow.flow_id(),
            "ue_ip": flow.ue_ip,
            "imsi": flow.imsi,
            "action": action.value,
            "reason": reason,
        }).encode()
        req = urllib.request.Request(
            f"{self.upf_url}/upf/v1/steering-rules", data=payload,
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                return resp.status == 200
        except Exception:
            return False
