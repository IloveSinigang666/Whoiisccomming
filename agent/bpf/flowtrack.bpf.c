// NetScope eBPF/XDP flow tracker (kernel side)
// Parses every ingress packet at the NIC driver level, aggregates per-flow
// counters in an LRU map. Userspace (loader/main.go) polls and exports.
// Full frame bytes are counted (L2 payload included).

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/pkt_cls.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define MAX_FLOWS 262144 // ~262k concurrent flows (LRU evicts oldest)
#define MAX_BLOCKS 65536 // firewall blocklist entries (IPs + /24 subnets)

struct flow_key {
    __be32 src_ip;
    __be32 dst_ip;
    __be16 src_port;
    __be16 dst_port;
    __u8   proto;
} __attribute__((packed)); // 13 bytes

// LPM trie key: prefixlen (host order) + address (network order)
struct block_key {
    __u32  prefixlen;
    __be32 addr;
};

struct flow_val {
    __u64 bytes;
    __u64 packets;
    __u64 first_ns;
    __u64 last_ns;
} __attribute__((packed)); // 32 bytes

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_FLOWS);
    __type(key, struct flow_key);
    __type(value, struct flow_val);
} flows SEC(".maps");

// Firewall blocklist synced from the dashboard's Action Panel.
// /32 entries = blocked IPs, /24 entries = blocked subnets.
// Longest-prefix-match: a /24 entry drops all 256 addresses in that subnet.
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, MAX_BLOCKS);
    __type(key, struct block_key);
    __type(value, __u8); // 1 = blocked
} blocklist SEC(".maps");

// opt-in filter: if set (non-zero), only export flows whose dst_ip matches
// (i.e. traffic addressed TO this host/WAN). 0 = export everything seen.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __be32);
} cfg_wan_ip SEC(".maps");

// R13 quarantine: when non-zero, drop all NEW inbound TCP connections
// (SYN without ACK) kernel-side. Established flows keep flowing.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} cfg_quarantine SEC(".maps");

SEC("xdp")
int xdp_flowtrack(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // ---- L2: Ethernet ----
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS; // IPv4 only for now

    // ---- L3: IPv4 ----
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)ip + sizeof(*ip) > data_end)
        return XDP_PASS;
    if (ip->version != 4)
        return XDP_PASS;
    if (ip->ihl < 5)
        return XDP_PASS;

    // ---- firewall: drop blocked sources at kernel level (Phase 6) ----
    // Checked before any L4 parsing — cheapest possible exit for bad actors.
    struct block_key bk = { .prefixlen = 32, .addr = ip->saddr };
    __u8 *blocked = bpf_map_lookup_elem(&blocklist, &bk);
    if (blocked)
        return XDP_DROP;

    // R13 quarantine: drop NEW inbound connections (SYN, no ACK) while active
    __u32 qzero = 0;
    __u8 *q = bpf_map_lookup_elem(&cfg_quarantine, &qzero);
    if (q && *q && ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcpq = (void *)ip + ip->ihl * 4;
        if ((void *)tcpq + sizeof(*tcpq) <= data_end) {
            if (tcpq->syn && !tcpq->ack)
                return XDP_DROP;
        }
    }

    struct flow_key key = {};
    key.src_ip  = ip->saddr;
    key.dst_ip  = ip->daddr;
    key.proto   = ip->protocol;

    // ---- L4 ----
    void *l4 = (void *)ip + ip->ihl * 4;

    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)tcp + sizeof(*tcp) > data_end)
            return XDP_PASS;
        key.src_port = tcp->source;
        key.dst_port = tcp->dest;
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = l4;
        if ((void *)udp + sizeof(*udp) > data_end)
            return XDP_PASS;
        key.src_port = udp->source;
        key.dst_port = udp->dest;
    } else {
        key.src_port = 0;
        key.dst_port = 0; // ICMP etc: port-less
    }

    // ---- WAN-IP focus filter (optional) ----
    __u32 zero = 0;
    __be32 *wan = bpf_map_lookup_elem(&cfg_wan_ip, &zero);
    if (wan && *wan != 0 && key.dst_ip != *wan)
        return XDP_PASS;

    // ---- aggregate ----
    __u64 pkt_len = data_end - data;
    __u64 now = bpf_ktime_get_ns();

    struct flow_val *v = bpf_map_lookup_elem(&flows, &key);
    if (v) {
        __sync_fetch_and_add(&v->bytes, pkt_len);
        __sync_fetch_and_add(&v->packets, 1);
        v->last_ns = now;
    } else {
        struct flow_val init = {
            .bytes = pkt_len,
            .packets = 1,
            .first_ns = now,
            .last_ns = now,
        };
        bpf_map_update_elem(&flows, &key, &init, BPF_ANY);
    }

    return XDP_PASS; // observe-only: never drop/modify
}

char LICENSE[] SEC("license") = "GPL";
