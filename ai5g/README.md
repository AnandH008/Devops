# AI-Driven Network Observability & Cybersecurity Platform for Captive 5G

**PS02 — Domain: Cybersecurity · Reference industry: Niral Networks**

A runnable proof-of-concept for an AI-powered observability and cybersecurity
platform that performs **Deep Packet Inspection (DPI) on the N6 interface**
(the SGi/N6 data network segment *after* the 5G UPF), enriches every flow with
**subscriber identity (IP → IMSI) fetched via the NEF**, and drives
**real-time Application Identification, Malware/Anomaly Detection, and Traffic
Steering** — purpose-built for **captive / private 5G** deployments.

> **Scope of this PoC.** This is a self-contained demo. The 5G Core (NEF, UPF)
> is **mocked with 3GPP-shaped APIs** so it is swappable for a real
> Open5GS/free5GC core later. The DPI datapath is **hybrid**: a real
> **eBPF/XDP** program for line-rate feature extraction on a live N6 interface,
> plus a **PCAP / synthetic** source so the platform runs anywhere (including
> CI and laptops with no 5G hardware). See `docs/ARCHITECTURE.md`.

---

## Where this maps to PS02

| PS02 requirement | Component |
|---|---|
| DPI on the N6 interface after the 5G UPF | `datapath/` (eBPF/XDP) + `control_plane/dpi/` |
| Real-time Application Identification | `control_plane/dpi/app_id.py` |
| Malware Detection | `control_plane/ai/malware.py` |
| Traffic Steering | `control_plane/steering/` + `mocks/upf_mock.py` |
| NEF → Subscriber IP-to-IMSI mapping | `control_plane/nef/` + `mocks/nef_mock.py` |
| AI-powered observability platform | `control_plane/platform/` + dashboard |
| Captive 5G focus | Subscriber-centric enrichment, per-IMSI policy |

---

## Architecture at a glance

```
              ┌──────────── 5G Core (MOCKED, 3GPP-shaped) ─────────────┐
              │   NEF (IP→IMSI)          UPF steering enforcement API   │
              └───────▲───────────────────────────▲────────────────────┘
                      │ enrich                     │ enforce
   N6 traffic         │                            │
  ───────────►  ┌─────┴─────┐   flows   ┌──────────┴───────────┐
  (after UPF)   │  DATAPATH │──────────►│    CONTROL / AI PLANE │
                │ eBPF/XDP  │  features │  DPI · App-ID · AI    │──► Observability
                │  or PCAP/ │           │  Anomaly · Malware    │     API + Dashboard
                │ synthetic │           │  Steering decisions   │
                └───────────┘           └──────────────────────┘
```

---

## Quick start (no 5G hardware needed)

```bash
cd ai5g
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 1) Train the AI models on synthetic baseline traffic (writes data/models/)
python -m control_plane.ai.train

# 2) Run the full platform: mock NEF + UPF + pipeline + API + dashboard
python -m scripts.run_demo
```

Then open the dashboard at **http://127.0.0.1:8080/** — you'll see live flows,
per-IMSI attribution, detected applications, anomaly/malware alerts, and
steering actions as the synthetic generator streams N6 traffic.

Run the tests:

```bash
python -m pytest tests/ -q
```

## Running against a real N6 interface (optional, Linux)

```bash
# Build the eBPF/XDP datapath (needs clang, libbpf-dev)
make -C datapath

# Point the pipeline at a live interface instead of synthetic traffic
python -m scripts.run_demo --source ebpf --iface n6
# or replay a capture:
python -m scripts.run_demo --source pcap --pcap data/sample.pcap
```

See `docs/ARCHITECTURE.md` for the full design, the swap-in path for a real
Open5GS NEF, and the production hardening notes.
