"""Application Identification.

Layered strategy, most-specific first:
  1. SNI host match  (TLS ClientHello Server Name)  -> exact app
  2. DNS query name match                            -> exact app
  3. Well-known destination port map                 -> coarse app
  4. ML classifier on flow features (optional)       -> encrypted-traffic guess

Returns (app_label, confidence). The SNI/port maps make the demo legible; the
ML classifier is what generalizes to encrypted traffic with no SNI.
"""
from __future__ import annotations

import re
from typing import Optional, Tuple

from ..platform.models import FlowRecord

# SNI/domain -> application. Ordered; first regex that matches wins.
_DOMAIN_APP = [
    (re.compile(r"(^|\.)youtube\.com$|googlevideo"), "youtube"),
    (re.compile(r"(^|\.)netflix\.com$|nflxvideo"), "netflix"),
    (re.compile(r"(^|\.)google\.com$|gstatic|googleapis"), "google"),
    (re.compile(r"(^|\.)facebook\.com$|fbcdn"), "facebook"),
    (re.compile(r"(^|\.)whatsapp\.(com|net)$"), "whatsapp"),
    (re.compile(r"(^|\.)github\.com$"), "github"),
    (re.compile(r"(^|\.)microsoft\.com$|windows|office"), "microsoft"),
    (re.compile(r"(^|\.)cloudflare\.com$"), "web-tls"),
]

_PORT_APP = {
    53: "dns", 443: "web-tls", 80: "web", 22: "ssh", 123: "ntp",
    3478: "webrtc", 5060: "sip", 993: "imaps", 995: "pop3s",
}


def _match_domain(host: str) -> Optional[str]:
    host = host.lower().rstrip(".")
    for rx, app in _DOMAIN_APP:
        if rx.search(host):
            return app
    return None


class AppIdentifier:
    def __init__(self, ml_model=None, scaler=None):
        self.ml_model = ml_model
        self.scaler = scaler

    def identify(self, flow: FlowRecord) -> Tuple[str, float]:
        # 1) SNI
        if flow.sni:
            app = _match_domain(flow.sni)
            if app:
                return app, 0.98
            # Unknown but we have a hostname — label by registrable-ish name.
            return f"tls:{flow.sni}", 0.8
        # 2) DNS
        if flow.dns_qname:
            app = _match_domain(flow.dns_qname)
            if app:
                return app, 0.9
            return "dns", 0.85
        # 3) Port
        port_app = _PORT_APP.get(flow.dn_port)
        if port_app:
            conf = 0.75 if flow.dn_port in (443, 80, 53) else 0.85
            # 4) refine encrypted 443 with ML if available
            if port_app == "web-tls" and self.ml_model is not None:
                ml_app, ml_conf = self._ml_guess(flow)
                if ml_app and ml_conf >= 0.5:
                    return ml_app, ml_conf
            return port_app, conf
        # Scan-like flows (many tiny SYN-only packets, no payload/SNI/DNS) carry
        # no application signal — don't let the ML fabricate a confident label.
        bytes_per_pkt = flow.total_bytes / max(flow.total_pkts, 1)
        if flow.total_pkts >= 10 and bytes_per_pkt < 80:
            return "scan/probe", 0.3

        # 4) ML fallback
        if self.ml_model is not None:
            ml_app, ml_conf = self._ml_guess(flow)
            if ml_app:
                return ml_app, ml_conf
        return "unknown", 0.2

    def _ml_guess(self, flow: FlowRecord) -> Tuple[Optional[str], float]:
        try:
            from ..ai.features import feature_vector
            import numpy as np
            x = np.array([feature_vector(flow)])
            if self.scaler is not None:
                x = self.scaler.transform(x)
            proba = self.ml_model.predict_proba(x)[0]
            idx = int(proba.argmax())
            return str(self.ml_model.classes_[idx]), float(proba[idx])
        except Exception:
            return None, 0.0
