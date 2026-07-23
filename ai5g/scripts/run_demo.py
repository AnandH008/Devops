"""End-to-end demo runner.

Starts the mock NEF + mock UPF (in-process), launches the classification
pipeline against a chosen capture source, and serves the observability API +
dashboard. One command, no external services.

    python -m scripts.run_demo                       # synthetic traffic
    python -m scripts.run_demo --source pcap --pcap data/sample.pcap
    python -m scripts.run_demo --source ebpf --iface n6

Open http://127.0.0.1:8080/ in a browser.
"""
from __future__ import annotations

import argparse
import threading
import time

import uvicorn

from control_plane.capture.factory import make_source
from control_plane.config import API_HOST, API_PORT
from control_plane.platform.api import create_app
from control_plane.platform.pipeline import Pipeline
from control_plane.platform.store import Store


def _serve(app, host, port):
    uvicorn.run(app, host=host, port=port, log_level="warning")


def _serve_mock(module_attr, port):
    import uvicorn as uv
    mod, attr = module_attr
    uv.run(getattr(__import__(mod, fromlist=[attr]), attr),
           host="127.0.0.1", port=port, log_level="warning")


def main() -> int:
    ap = argparse.ArgumentParser(description="AI-5G platform demo")
    ap.add_argument("--source", default="synthetic",
                    choices=["synthetic", "pcap", "ebpf"])
    ap.add_argument("--pcap", default=None, help="pcap path (source=pcap)")
    ap.add_argument("--iface", default="n6", help="interface (source=ebpf)")
    ap.add_argument("--packets", type=int, default=6000,
                    help="synthetic packet budget")
    ap.add_argument("--speed", type=float, default=0.0008,
                    help="synthetic inter-packet delay (s) for a live feel")
    ap.add_argument("--no-mocks", action="store_true",
                    help="don't start in-process NEF/UPF mocks")
    ap.add_argument("--no-steer", action="store_true",
                    help="disable pushing steering rules to UPF")
    args = ap.parse_args()

    # 1) Mock 5G Core (NEF + UPF) in background threads.
    if not args.no_mocks:
        threading.Thread(target=_serve_mock, args=(("mocks.nef_mock", "app"), 8091),
                         daemon=True).start()
        threading.Thread(target=_serve_mock, args=(("mocks.upf_mock", "app"), 8092),
                         daemon=True).start()
        time.sleep(1.0)  # let them bind
        print("[demo] mock NEF :8091  mock UPF :8092")

    # 2) Capture source
    if args.source == "synthetic":
        source = make_source("synthetic", packets=args.packets, speed=args.speed)
    elif args.source == "pcap":
        source = make_source("pcap", path=args.pcap)
    else:
        source = make_source("ebpf", iface=args.iface)
    print(f"[demo] capture source: {args.source}")

    # 3) Pipeline
    store = Store()
    pipe = Pipeline(source, store, steer=not args.no_steer)
    pipe.start()
    print("[demo] pipeline started")

    # 4) API + dashboard (foreground)
    app = create_app(store)
    print(f"[demo] dashboard  ->  http://{API_HOST}:{API_PORT}/")
    try:
        _serve(app, API_HOST, API_PORT)
    except KeyboardInterrupt:
        pass
    finally:
        pipe.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
