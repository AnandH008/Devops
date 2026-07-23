// SPDX-License-Identifier: GPL-2.0
//
// n6_dpi.bpf.c — eBPF/XDP datapath for the 5G N6 interface.
//
// Attached to the N6 NIC (the link carrying decapsulated subscriber traffic
// AFTER the UPF). It parses L3/L4 in-kernel at the XDP hook and emits a compact
// per-packet record to userspace over a ring buffer. The Python control plane
// (control_plane/capture/ebpf_source.py) reads these records and assembles
// flows — identical downstream processing to the PCAP/synthetic sources.
//
// This is the *line-rate* datapath: no packet copy to userspace, only a small
// fixed-size metadata record per packet. Build with `make -C datapath`.
//
// NOTE: this file requires clang + libbpf (vmlinux.h). It is the production
// datapath; the platform runs fully without it via the PCAP/synthetic sources.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define ETH_P_IP 0x0800

// Compact per-packet record pushed to userspace.
struct pkt_record {
    __u64 ts_ns;
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u16 length;
    __u8  proto;     // IPPROTO_TCP / IPPROTO_UDP
    __u8  tcp_flags; // raw TCP flags byte
};

// 16 MiB ring buffer: kernel producer -> userspace consumer.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024);
} pkt_ringbuf SEC(".maps");

// Simple packet/byte counters, readable from userspace for stats.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);   // [0]=packets, [1]=bytes
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

static __always_inline void bump(__u32 idx, __u64 v)
{
    __u64 *c = bpf_map_lookup_elem(&stats, &idx);
    if (c)
        __sync_fetch_and_add(c, v);
}

SEC("xdp")
int n6_dpi(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    __u16 tot_len = bpf_ntohs(ip->tot_len);
    bump(0, 1);
    bump(1, tot_len);

    __u16 sport = 0, dport = 0;
    __u8 tcp_flags = 0;
    __u32 ihl = ip->ihl * 4;
    void *l4 = (void *)ip + ihl;

    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) > data_end)
            return XDP_PASS;
        sport = bpf_ntohs(tcp->source);
        dport = bpf_ntohs(tcp->dest);
        // Reconstruct the flags byte (fin,syn,rst,psh,ack,urg).
        tcp_flags = (tcp->fin) | (tcp->syn << 1) | (tcp->rst << 2) |
                    (tcp->psh << 3) | (tcp->ack << 4) | (tcp->urg << 5);
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) > data_end)
            return XDP_PASS;
        sport = bpf_ntohs(udp->source);
        dport = bpf_ntohs(udp->dest);
    } else {
        return XDP_PASS; // control plane only cares about TCP/UDP on N6
    }

    struct pkt_record *rec =
        bpf_ringbuf_reserve(&pkt_ringbuf, sizeof(*rec), 0);
    if (!rec)
        return XDP_PASS; // ring full: drop the *record*, not the packet

    rec->ts_ns = bpf_ktime_get_ns();
    rec->src_ip = ip->saddr;
    rec->dst_ip = ip->daddr;
    rec->src_port = sport;
    rec->dst_port = dport;
    rec->length = tot_len;
    rec->proto = ip->protocol;
    rec->tcp_flags = tcp_flags;
    bpf_ringbuf_submit(rec, 0);

    // Observability tap: never drop subscriber traffic, just mirror metadata.
    return XDP_PASS;
}
