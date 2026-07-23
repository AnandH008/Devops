"""End-to-end and unit tests for the AI-5G platform.

These run with zero network / 5G dependencies (NEF client falls back to the
local subscriber DB). Run: python -m pytest tests/ -q
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from control_plane.capture.base import is_ue_ip
from control_plane.capture.synthetic import SyntheticSource
from control_plane.dpi.app_id import AppIdentifier
from control_plane.dpi.flow import FlowTable
from control_plane.ai.malware import MalwareDetector
from control_plane.ai.features import feature_vector, FEATURE_NAMES
from control_plane.nef.client import NefClient
from control_plane.platform.models import FlowRecord, FlowKey, Verdict
from control_plane.platform.pipeline import Pipeline
from control_plane.platform.store import Store


def _mk_flow(**kw) -> FlowRecord:
    key = FlowKey(kw.get("ue_ip", "10.45.0.10"), kw.get("dn_ip", "8.8.8.8"),
                  kw.get("ue_port", 40000), kw.get("dn_port", 443), "TCP")
    f = FlowRecord(key=key, first_ts=0.0, last_ts=1.0)
    f.ue_ip = kw.get("ue_ip", "10.45.0.10")
    f.dn_ip = kw.get("dn_ip", "8.8.8.8")
    f.dn_port = kw.get("dn_port", 443)
    f.ue_port = kw.get("ue_port", 40000)
    f.bytes_up = kw.get("bytes_up", 1000)
    f.bytes_down = kw.get("bytes_down", 8000)
    f.pkts_up = kw.get("pkts_up", 5)
    f.pkts_down = kw.get("pkts_down", 10)
    f.sni = kw.get("sni")
    f.dns_qname = kw.get("dns_qname")
    f.ja3 = kw.get("ja3")
    f.inter_arrivals = kw.get("inter_arrivals", [0.01, 0.02, 0.01])
    return f


def test_ue_subnet_membership():
    assert is_ue_ip("10.45.0.10")
    assert not is_ue_ip("8.8.8.8")


def test_feature_vector_length_stable():
    f = _mk_flow()
    fv = feature_vector(f)
    assert len(fv) == len(FEATURE_NAMES)
    assert all(isinstance(x, float) for x in fv)


def test_flow_table_direction_and_counts():
    ft = FlowTable(idle_timeout=100)
    for pkt in SyntheticSource(packets=200, malicious_ratio=0.0).packets():
        ft.update(pkt)
    flows = ft.flush()
    assert flows, "expected some flows"
    # UE side must always be a UE-subnet IP.
    for f in flows:
        assert is_ue_ip(f.ue_ip)
        assert f.total_pkts >= 1


def test_app_id_sni():
    app_id = AppIdentifier()
    f = _mk_flow(sni="www.google.com")
    app, conf = app_id.identify(f)
    assert app == "google" and conf > 0.9


def test_app_id_dns_port():
    app_id = AppIdentifier()
    f = _mk_flow(dn_port=53, sni=None)
    app, _ = app_id.identify(f)
    assert app == "dns"


def test_malware_ioc_bad_ip():
    det = MalwareDetector()
    f = _mk_flow(dn_ip="185.220.101.44")
    score, reasons = det.score(f)
    assert score >= 0.6 and reasons


def test_malware_exfil_behaviour():
    det = MalwareDetector()
    f = _mk_flow(dn_ip="203.0.113.9", bytes_up=200000, bytes_down=5000,
                 pkts_up=120, pkts_down=10)
    score, reasons = det.score(f)
    assert score >= 0.6
    assert any("exfil" in r.lower() for r in reasons)


def test_nef_local_fallback_resolves_imsi():
    # No NEF server running -> client falls back to local subscriber DB.
    nef = NefClient(base_url="http://127.0.0.1:1")  # unreachable
    ident = nef.resolve("10.45.0.10")
    assert ident is not None
    assert ident.imsi and ident.imsi.startswith("99999")


def test_pipeline_end_to_end_detects_threats():
    src = SyntheticSource(packets=3000, malicious_ratio=0.12)
    store = Store()
    pipe = Pipeline(src, store, steer=False, idle_timeout=1.0)
    # run synchronously
    pipe._run()
    snap = store.snapshot()
    assert snap["total_flows"] > 0
    # With injected malicious traffic we expect at least one non-benign verdict.
    non_benign = snap["verdicts"].get("malicious", 0) + \
        snap["verdicts"].get("suspicious", 0)
    assert non_benign > 0, f"expected detections, got {snap['verdicts']}"


def test_verdict_enum_values():
    assert Verdict.MALICIOUS.value == "malicious"
