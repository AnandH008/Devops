# Architecture — AI-Driven N6 Observability & Cybersecurity Platform

## 1. Problem framing (PS02)

In a captive/private 5G network, user-plane traffic exits the **UPF** onto the
**N6 interface** toward the data network. N6 is the correct vantage point for
DPI because it carries the *decapsulated* subscriber IP traffic (GTP-U has
already been stripped by the UPF). The challenge unique to 5G — versus a plain
enterprise IDS — is **identity attribution**: an N6 packet only carries a UE IP
address, not *who* the subscriber is. The **NEF** (Network Exposure Function)
is the standards-defined way for an external Application Function to resolve a
UE IP address to a subscriber identity (IMSI/SUPI). This platform closes that
loop: DPI on N6 + NEF enrichment → per-subscriber security and steering.

## 2. Component model

```
control_plane/
  capture/     Packet/flow ingestion. One Source interface, three backends:
               - EbpfSource   : reads flow records from the eBPF ring buffer
               - PcapSource   : replays a .pcap via scapy
               - SyntheticSource : generates realistic 5G N6 flows (demo/CI)
  dpi/
    flow.py    : 5-tuple flow table, reassembly, flow lifecycle & stats
    app_id.py  : Application Identification (port map + SNI/JA3 + ML classifier)
  ai/
    features.py: per-flow feature vector (bytes, pkts, timing, entropy, ports)
    anomaly.py : unsupervised anomaly scoring (IsolationForest)
    malware.py : IOC matching (bad IPs/domains/JA3) + supervised risk score
    train.py   : trains + persists models from a synthetic baseline
  nef/
    client.py  : NEF client (3GPP Nnef_* shaped) — talks to mock or real NEF
  steering/
    engine.py  : maps (app, verdict, subscriber policy) -> steering action
  platform/
    pipeline.py: orchestrates source -> DPI -> enrich -> AI -> steer -> store
    store.py   : in-memory rolling state for the API/dashboard
    api.py     : FastAPI app; REST + dashboard + SSE live stream
    models.py  : pydantic schemas shared across the platform
datapath/        eBPF/XDP C program + Makefile (the line-rate N6 tap)
mocks/           nef_mock.py (IP->IMSI), upf_mock.py (steering enforcement)
scripts/         run_demo.py, gen_pcap.py
```

## 3. Data flow

1. **Ingest.** A `Source` yields `PacketMeta` (5-tuple, length, TCP flags, TLS
   ClientHello bytes when present, timestamp).
2. **Flow assembly.** `FlowTable` aggregates packets into bidirectional flows
   keyed by the normalized 5-tuple, tracking byte/packet counts, inter-arrival
   timing, TCP flags, and the first TLS ClientHello.
3. **Enrich.** The UE-side IP of each flow is resolved to an **IMSI** via the
   NEF client. Result is cached per IP with a TTL (mirrors NEF subscription).
4. **App-ID.** `app_id` classifies the flow: exact well-known port → SNI host
   match → JA3 fingerprint → ML fallback on flow features.
5. **AI security.** `anomaly` scores the flow against the learned baseline;
   `malware` checks IOCs and produces a supervised risk score. Combined into a
   `verdict` (benign / suspicious / malicious).
6. **Steer.** `steering.engine` decides an action (allow / rate-limit /
   redirect-to-inspection / block) from the verdict + per-IMSI policy, and
   pushes it to the **UPF mock** enforcement API.
7. **Observe.** Everything lands in `store` and streams to the dashboard.

## 4. Why "hybrid" datapath

- **eBPF/XDP** (`datapath/n6_dpi.bpf.c`) runs in-kernel at the NIC driver hook,
  parses L3/L4, and pushes compact per-packet/flow records to userspace over a
  `BPF_MAP_TYPE_RINGBUF`. This is the path that scales to multi-Gbps N6 links
  without copying every packet to userspace. It is the *production datapath*.
- **PCAP / synthetic** sources implement the identical `Source` interface, so
  the entire control/AI plane is developed, tested, and demoed with no kernel
  privileges or 5G hardware. This is what CI and the laptop demo use.

The control plane never knows which datapath produced a record — it consumes
`PacketMeta`/`FlowRecord` either way.

## 5. Swapping the mock 5G Core for a real one

- **NEF.** `nef/client.py` speaks a minimal `Nnef_...`-style REST contract. To
  target Open5GS, point `NEF_BASE_URL` at the real NEF's
  `AF -> NEF` northbound endpoint and adjust the response mapping. The rest of
  the platform is unchanged.
- **UPF steering.** `mocks/upf_mock.py` accepts steering rules. In production
  these become PFCP-driven forwarding/QoS rules on the real UPF (or an SDN
  controller / N6 firewall). The `steering.engine` output schema already
  matches that intent.

## 6. Production hardening (out of PoC scope, documented for completeness)

- Datapath: DPDK or XDP-offload, per-CPU maps, flow eviction to userspace.
- App-ID: integrate nDPI for breadth; keep ML for encrypted-traffic inference.
- AI: online/streaming retraining, drift detection, feedback from analysts.
- Scale-out: shard flows by subscriber; Kafka between datapath and AI plane.
- Storage: ClickHouse/Elasticsearch for flow records; Prometheus for metrics.
- Security & privacy: IMSI is PII — encrypt at rest, access-control, retention.
```
